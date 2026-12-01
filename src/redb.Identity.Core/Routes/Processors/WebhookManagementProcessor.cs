using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Identity.Contracts.Common;
using redb.Identity.Contracts.Routes;
using redb.Identity.Contracts.Webhooks;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Identity.Core.Module;
using redb.Route.Abstractions;
using redb.Route.RedbCore.Extensions;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// W1 — admin CRUD for outbound webhook subscriptions. Operations:
///   list / get / create / update / delete / rotate-secret.
///
/// HMAC secret is included ONLY on the create + rotate-secret responses.
/// All other responses omit it; the existence flag <c>HasHmacSecret</c>
/// surfaces presence without leaking the value.
/// </summary>
internal sealed class WebhookManagementProcessor : IProcessor
{
    private readonly IRouteContext _context;
    private readonly string? _redbName;
    private readonly ILogger<WebhookManagementProcessor> _logger;
    private readonly redb.Identity.Core.Events.WebhookSubscriptionCache? _cache;

    public WebhookManagementProcessor(IRouteContext context, string? redbName, ILogger<WebhookManagementProcessor> logger,
        redb.Identity.Core.Events.WebhookSubscriptionCache? cache = null)
    {
        _context = context;
        _redbName = redbName;
        _cache = cache;
        _logger = logger;
    }

    public async Task Process(IExchange exchange, CancellationToken ct = default)
    {
        var operation = exchange.In.GetHeader<string>("operation") ?? "";
        var redb = _context.GetRedbService(_redbName, exchange);
        var svc = new WebhookSubscriptionService(redb);

        switch (operation)
        {
            case "list":           await List(svc, exchange, ct); break;
            case "get":            await Get(svc, exchange, ct); break;
            case "create":         await Create(svc, exchange, ct); break;
            case "update":         await Update(svc, exchange, ct); break;
            case "delete":         await Delete(svc, exchange, ct); break;
            case "rotate-secret":  await RotateSecret(svc, exchange, ct); break;
            case "list-deliveries": await ListDeliveries(redb, exchange, ct); break;
            case "redeliver":      await Redeliver(redb, exchange, ct); break;
            default:
                SetError(exchange, "invalid_operation", $"Unknown operation: {operation}");
                break;
        }

        // Events read the enabled subscriptions from a cache; a change made here must reach them at
        // once on this node (other nodes within Delivery.SubscriptionCache).
        if (operation is "create" or "update" or "delete" or "rotate-secret")
            _cache?.Invalidate();
    }

    private async Task List(WebhookSubscriptionService svc, IExchange exchange, CancellationToken ct)
    {
        var request = exchange.In.Body as ListRequest ?? new ListRequest();
        var offset = Math.Max(0, request.Offset);
        var count = Math.Clamp(request.Count, 1, 200);

        var items = await svc.ListAsync(offset, count, ct).ConfigureAwait(false);
        var total = await svc.CountAsync(ct).ConfigureAwait(false);

        exchange.Out ??= new redb.Route.Core.Message();
        exchange.Out.Body = new PagedResult<WebhookSubscriptionResponse>
        {
            Items = items.Select(o => MapToResponse(o, includeSecret: false)).ToList(),
            Total = total,
            Offset = offset,
            Count = count
        };
    }

    private async Task Get(WebhookSubscriptionService svc, IExchange exchange, CancellationToken ct)
    {
        var id = ExtractLongFromBody(exchange, "id");
        if (id is null) { SetError(exchange, "validation_error", "id is required"); return; }
        var obj = await svc.GetAsync(id.Value, ct).ConfigureAwait(false);
        if (obj is null) { SetError(exchange, "not_found", $"Webhook {id} not found"); return; }

        exchange.Out ??= new redb.Route.Core.Message();
        exchange.Out.Body = MapToResponse(obj, includeSecret: false);
    }

    private async Task Create(WebhookSubscriptionService svc, IExchange exchange, CancellationToken ct)
    {
        if (exchange.In.Body is not CreateWebhookSubscriptionRequest request)
        {
            SetError(exchange, "validation_error", "Body must be a CreateWebhookSubscriptionRequest");
            return;
        }

        try
        {
            var created = await svc.CreateAsync(
                url: request.Url,
                displayName: request.DisplayName,
                description: request.Description,
                eventTypeFilter: request.EventTypeFilter,
                enabled: request.Enabled ?? true,
                timeoutMs: request.TimeoutMs ?? 5000,
                maxAttempts: request.MaxAttempts ?? 3,
                retryBackoffMs: request.RetryBackoffMs ?? 500,
                extraHeaders: request.ExtraHeaders,
                hmacSecret: request.HmacSecret,
                ct: ct).ConfigureAwait(false);

            exchange.Out ??= new redb.Route.Core.Message();
            exchange.Out.Body = MapToResponse(created, includeSecret: true);

            exchange.Properties["identity-event-type"] = IdentityAuditEventIds.WebhookSubscriptionCreated;
            exchange.Properties["identity-event-data"] = new { WebhookId = created.Id, Url = created.Props.Url };
        }
        catch (ArgumentException ex)
        {
            SetError(exchange, "validation_error", ex.Message);
        }
    }

    private async Task Update(WebhookSubscriptionService svc, IExchange exchange, CancellationToken ct)
    {
        var id = ExtractLongFromBody(exchange, "id");
        if (id is null) { SetError(exchange, "validation_error", "id is required"); return; }

        // The management controller forwards the update as a dictionary (the id from the path next to
        // the fields of the body); the fields are read from it. Requiring a typed request here refused
        // every update that came over HTTP.
        if (exchange.In.Body is not Dictionary<string, object?> fields)
        {
            SetError(exchange, "validation_error", "Body is required");
            return;
        }
        var request = new UpdateWebhookSubscriptionRequest
        {
            DisplayName = fields.GetValueOrDefault("displayName") as string,
            Description = fields.GetValueOrDefault("description") as string,
            Url = fields.GetValueOrDefault("url") as string,
            EventTypeFilter = fields.GetValueOrDefault("eventTypeFilter") as string,
            Enabled = fields.GetValueOrDefault("enabled") as bool?,
            TimeoutMs = fields.GetValueOrDefault("timeoutMs") as int?,
            MaxAttempts = fields.GetValueOrDefault("maxAttempts") as int?,
            RetryBackoffMs = fields.GetValueOrDefault("retryBackoffMs") as int?,
            ExtraHeaders = fields.GetValueOrDefault("extraHeaders") as Dictionary<string, string>,
        };

        try
        {
            await svc.UpdateAsync(
                id.Value,
                request.DisplayName, request.Description, request.Url, request.EventTypeFilter,
                request.Enabled, request.TimeoutMs, request.MaxAttempts, request.RetryBackoffMs,
                request.ExtraHeaders,
                ct).ConfigureAwait(false);

            exchange.Out ??= new redb.Route.Core.Message();
            exchange.Out.Body = new SuccessResponse();

            exchange.Properties["identity-event-type"] = IdentityAuditEventIds.WebhookSubscriptionUpdated;
            exchange.Properties["identity-event-data"] = new { WebhookId = id.Value };
        }
        catch (ArgumentException ex)
        {
            SetError(exchange, "validation_error", ex.Message);
        }
        catch (InvalidOperationException ex)
        {
            SetError(exchange, "not_found", ex.Message);
        }
    }

    private async Task Delete(WebhookSubscriptionService svc, IExchange exchange, CancellationToken ct)
    {
        var id = ExtractLongFromBody(exchange, "id");
        if (id is null) { SetError(exchange, "validation_error", "id is required"); return; }
        await svc.DeleteAsync(id.Value, ct).ConfigureAwait(false);

        exchange.Out ??= new redb.Route.Core.Message();
        exchange.Out.Body = new SuccessResponse();

        exchange.Properties["identity-event-type"] = IdentityAuditEventIds.WebhookSubscriptionDeleted;
        exchange.Properties["identity-event-data"] = new { WebhookId = id.Value };
    }

    private async Task RotateSecret(WebhookSubscriptionService svc, IExchange exchange, CancellationToken ct)
    {
        var id = ExtractLongFromBody(exchange, "id");
        if (id is null) { SetError(exchange, "validation_error", "id is required"); return; }
        try
        {
            var newSecret = await svc.RotateSecretAsync(id.Value, ct).ConfigureAwait(false);
            var obj = await svc.GetAsync(id.Value, ct).ConfigureAwait(false);
            exchange.Out ??= new redb.Route.Core.Message();
            exchange.Out.Body = obj is null
                ? new WebhookSecretRotatedResponse { HmacSecret = newSecret }
                : MapToResponse(obj, includeSecret: true);

            exchange.Properties["identity-event-type"] = IdentityAuditEventIds.WebhookSubscriptionSecretRotated;
            exchange.Properties["identity-event-data"] = new { WebhookId = id.Value };
        }
        catch (InvalidOperationException ex)
        {
            SetError(exchange, "not_found", ex.Message);
        }
    }

    /// <summary>
    /// The rows of the delivery outbox (webhooks and audit targets), newest first, without their payload.
    /// Filters: <c>status</c>, <c>kind</c>, <c>destination</c> (a subscription id or an audit target name).
    /// </summary>
    private async Task ListDeliveries(IRedbService redb, IExchange exchange, CancellationToken ct)
    {
        var body = exchange.In.Body as Dictionary<string, object?> ?? new Dictionary<string, object?>();
        var offset = Math.Max(0, ExtractInt(body, "offset") ?? 0);
        var count = Math.Clamp(ExtractInt(body, "count") ?? 25, 1, 200);
        var status = body.GetValueOrDefault("status")?.ToString() ?? "";
        var kind = body.GetValueOrDefault("kind")?.ToString() ?? "";
        var destination = body.GetValueOrDefault("destination")?.ToString() ?? "";

        var items = await Store(redb, exchange).ListAsync(status, kind, destination, count, offset, ct).ConfigureAwait(false);
        exchange.Out ??= new redb.Route.Core.Message();
        exchange.Out.Body = new WebhookDeliveryPage
        {
            Items = items.Select(d => new WebhookDeliveryItem
            {
                Id = d.Id,
                DeliveryId = Text(d.DeliveryId),
                EventId = Text(d.EventId),
                Kind = d.Kind,
                Destination = d.Destination,
                EventType = d.EventType,
                Status = d.Status,
                Attempts = d.Attempts,
                LastError = d.LastError,
                CreatedAt = d.CreatedAt,
                NextAttemptAt = d.NextAttemptAt,
                FinishedAt = d.FinishedAt,
            }).ToList(),
            Offset = offset,
            Count = count,
        };
    }

    /// <summary>
    /// A failed or cancelled delivery is sent again from its first attempt: 404 for an unknown id, 409 for a
    /// row that is pending or delivered. A webhook to a subscription that is gone, or an audit target no
    /// longer configured, ends cancelled again. A redelivery raises
    /// <see cref="IdentityAuditEventIds.WebhookDeliveryRedelivered"/>; a refused one raises nothing.
    /// </summary>
    private async Task Redeliver(IRedbService redb, IExchange exchange, CancellationToken ct)
    {
        var id = ExtractLongFromBody(exchange, "id");
        if (id is null) { SetError(exchange, "validation_error", "id is required"); return; }

        var store = Store(redb, exchange);
        if (await store.RedeliverAsync(id.Value, ct).ConfigureAwait(false))
        {
            exchange.Out ??= new redb.Route.Core.Message();
            exchange.Out.Body = new SuccessResponse();
            exchange.Properties["identity-event-type"] = IdentityAuditEventIds.WebhookDeliveryRedelivered;
            exchange.Properties["identity-event-data"] = new { OutboxId = id.Value };
            return;
        }
        var status = await store.StatusOfAsync(id.Value, ct).ConfigureAwait(false);
        if (status is null) SetError(exchange, "not_found", $"Delivery {id} not found");
        else SetError(exchange, "conflict", $"Delivery {id} is {status}; only a failed or cancelled delivery is sent again");
    }

    private redb.Identity.Core.Events.IdentityEventStore Store(IRedbService redb, IExchange exchange)
        => new(redb, _context.GetIdentityService<redb.Core.Query.ISqlDialect>(exchange));

    private static string? Text(object? id) => id switch
    {
        null => null,
        Guid g => g.ToString("D"),
        _ => id.ToString(),
    };

    private static int? ExtractInt(Dictionary<string, object?> dict, string field)
        => dict.TryGetValue(field, out var v) && v is not null && int.TryParse(v.ToString(), out var parsed) ? parsed : null;

    private static long? ExtractLongFromBody(IExchange exchange, string field)
    {
        if (exchange.In.Body is not Dictionary<string, object?> dict) return null;
        if (!dict.TryGetValue(field, out var v) || v is null) return null;
        return long.TryParse(v.ToString(), out var parsed) ? parsed : null;
    }

    private static WebhookSubscriptionResponse MapToResponse(
        redb.Core.Models.Entities.RedbObject<WebhookSubscriptionProps> obj, bool includeSecret) => new()
    {
        Id = obj.Id,
        DisplayName = obj.Props.DisplayName,
        Description = obj.Props.Description,
        Url = obj.Props.Url,
        EventTypeFilter = obj.Props.EventTypeFilter,
        Enabled = obj.Props.Enabled,
        TimeoutMs = obj.Props.TimeoutMs,
        MaxAttempts = obj.Props.MaxAttempts,
        RetryBackoffMs = obj.Props.RetryBackoffMs,
        ExtraHeaders = obj.Props.ExtraHeaders,
        HmacSecret = includeSecret ? obj.Props.HmacSecret : null,
        HasHmacSecret = !string.IsNullOrEmpty(obj.Props.HmacSecret),
        CreatedAt = obj.date_create,
        ModifiedAt = obj.date_modify
    };

    private static void SetError(IExchange exchange, string code, string description)
    {
        exchange.Out ??= new redb.Route.Core.Message();
        exchange.Out.Body = new ErrorResponse { Error = code, ErrorDescription = description };
    }
}
