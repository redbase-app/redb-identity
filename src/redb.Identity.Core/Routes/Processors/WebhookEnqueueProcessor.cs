using System.Text.Json;
using Microsoft.Extensions.Logging;
using redb.Core.Query;
using redb.Identity.Contracts.Events;
using redb.Identity.Contracts.Routes;
using redb.Identity.Core.Events;
using redb.Identity.Core.Metrics;
using redb.Identity.Core.Module;
using redb.Identity.Core.Services;
using redb.Route.Abstractions;
using redb.Route.RedbCore.Extensions;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// Puts an event into the delivery outbox for every enabled webhook subscription that wants it. Runs
/// in the events route after the audit row is written, and sends nothing itself: the delivery worker
/// does, with its own bounded parallelism, leases and retries.
/// <para>
/// An event nobody subscribed to costs no statement here: the subscriptions come from
/// <see cref="WebhookSubscriptionCache"/>, and with no match there is no insert. A failure to write the
/// outbox rows is logged and counted; the audit row is already written and the event goes on.
/// </para>
/// </summary>
internal sealed class WebhookEnqueueProcessor : IProcessor
{
    internal const string Kind = "webhook";

    private readonly IRouteContext _context;
    private readonly string? _redbName;
    private readonly WebhookSubscriptionCache _cache;
    private readonly ILogger _logger;

    public WebhookEnqueueProcessor(IRouteContext context, string? redbName, WebhookSubscriptionCache cache, ILogger logger)
    {
        _context = context;
        _redbName = redbName;
        _cache = cache;
        _logger = logger;
    }

    public async Task Process(IExchange exchange, CancellationToken ct = default)
    {
        if (exchange.In.Body is not IdentityEvent evt) return;

        var redb = _context.GetRedbService(_redbName, exchange);
        IReadOnlyList<redb.Core.Models.Entities.RedbObject<Models.WebhookSubscriptionProps>> subscriptions;
        try
        {
            subscriptions = await _cache.GetEnabledAsync(redb, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Webhook delivery: could not read the subscriptions for event {EventType}; nothing enqueued.", evt.EventType);
            Count(exchange, evt.EventType);
            return;
        }
        if (subscriptions.Count == 0) return;

        var category = IdentityAuditEventIds.CategoryOf(evt.EventType);
        var matching = subscriptions.Where(s => WebhookSubscriptionService.Matches(s.Props, evt.EventType, category)).ToList();
        if (matching.Count == 0) return;

        var payload = JsonSerializer.Serialize(evt);
        var eventId = Guid.TryParse(evt.EventId, out var parsed) ? parsed : Guid.NewGuid();
        var entries = matching
            .Select(s => new OutboxEntry(Guid.NewGuid(), eventId, Kind, s.Id.ToString(), evt.EventType, payload))
            .ToList();

        try
        {
            var dialect = _context.GetIdentityService<ISqlDialect>(exchange);
            await new IdentityEventStore(redb, dialect).InsertOutboxAsync(entries, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Webhook delivery: could not enqueue event {EventType} for {Count} subscription(s); the audit row is written, these deliveries are lost.",
                evt.EventType, entries.Count);
            Count(exchange, evt.EventType);
        }
    }

    private void Count(IExchange exchange, string eventType)
        => _context.GetIdentityServiceOrDefault<IdentityMetrics>(exchange)?.DeliveryEnqueueFailures.Add(
            1, new KeyValuePair<string, object?>("event_type", eventType));
}
