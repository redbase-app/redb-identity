using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Query;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Events;
using redb.Identity.Core.Metrics;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Route.Abstractions;
using redb.Route.Core;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// Sends the due deliveries of the outbox: webhooks to their subscriptions and events to the external
/// audit targets (<c>Identity:Audit:Targets</c>). Runs on a timer route marked <c>.Cluster(true)</c>, so
/// under a Tsak cluster only the leader sends; every row is also claimed with a lease by one conditional
/// UPDATE that uses the database clock, so a leader change or a host with several nodes and no cluster
/// policy never sends one row from two nodes at once.
/// <para>
/// Fairness: one pass takes at most <see cref="DeliveryOptions.MaxParallelPerDestination"/> rows of one
/// subscription and at most <see cref="DeliveryOptions.MaxParallel"/> in all, counting what is still in
/// flight from earlier passes; a subscriber that hangs holds its own slots and no more, and a pass
/// starts its deliveries without waiting for them.
/// </para>
/// <para>
/// The payload is the event; the signature is computed here from the subscription's current secret, so
/// no secret is stored in the outbox. A subscription deleted or disabled before its delivery is not sent
/// to: the row ends as <c>cancelled</c>, not <c>failed</c>.
/// </para>
/// </summary>
internal sealed class WebhookDeliveryWorker : IProcessor
{
    private readonly IServiceProvider _sp;
    private readonly IRouteContext _context;
    private readonly DeliveryOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly string _node;
    private readonly object _gate = new();
    private readonly Dictionary<string, int> _inFlightByDestination = new(StringComparer.Ordinal);
    private int _inFlight;
    private readonly HashSet<Task> _running = new();
    private IProducerTemplate? _producer;
    private readonly IReadOnlyDictionary<string, AuditTarget> _auditTargets;

    public WebhookDeliveryWorker(
        IServiceProvider sp, IRouteContext context, DeliveryOptions options, TimeProvider time, ILogger logger,
        string? node = null, IReadOnlyList<AuditTarget>? auditTargets = null)
    {
        _auditTargets = (auditTargets ?? []).ToDictionary(t => t.Name, StringComparer.Ordinal);
        _sp = sp;
        _context = context;
        _options = options;
        _time = time;
        _logger = logger;
        _node = node ?? $"{Environment.MachineName}:{Environment.ProcessId}:{Guid.NewGuid().ToString("N")[..8]}";
    }

    public Task Process(IExchange exchange, CancellationToken ct = default) => RunOnceAsync(ct);

    /// <summary>
    /// One pass: read due rows, pick fairly within what is still in flight, and start their deliveries.
    /// It does not wait for them: a subscriber that hangs until its timeout must not hold back the next
    /// pass, or every other subscriber would wait with it. Returns the number of deliveries started.
    /// </summary>
    internal async Task<int> RunOnceAsync(CancellationToken ct = default)
    {
        List<OutboxRow> due;
        await using (var scope = _sp.CreateAsyncScope())
        {
            due = await Store(scope.ServiceProvider).DueAsync(Math.Max(1, _options.BatchSize), ct).ConfigureAwait(false);
        }
        if (due.Count == 0) return 0;

        var picked = Pick(due.Where(r => r.Kind is WebhookEnqueueProcessor.Kind or AuditTargetEnqueueProcessor.Kind).ToList());
        foreach (var row in picked)
        {
            var task = RunTrackedAsync(row);
            lock (_gate) _running.Add(task);
        }
        return picked.Count;
    }

    /// <summary>Waits for every delivery this worker has started; for tests and orderly shutdown.</summary>
    internal async Task DrainAsync()
    {
        Task[] running;
        lock (_gate) running = _running.ToArray();
        await Task.WhenAll(running).ConfigureAwait(false);
    }

    private async Task RunTrackedAsync(OutboxRow row)
    {
        try
        {
            await DeliverOneAsync(row, CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                _inFlight--;
                var key = Key(row);
                if (--_inFlightByDestination[key] == 0) _inFlightByDestination.Remove(key);
                _running.RemoveWhere(t => t.IsCompleted);
            }
        }
    }

    /// <summary>Round-robin over destinations, within the per-destination and the total limits.</summary>
    private List<OutboxRow> Pick(List<OutboxRow> due)
    {
        var picked = new List<OutboxRow>();
        var queues = due.GroupBy(Key).Select(g => new Queue<OutboxRow>(g)).ToList();
        lock (_gate)
        {
            var progress = true;
            while (progress && _inFlight < Math.Max(1, _options.MaxParallel))
            {
                progress = false;
                foreach (var q in queues)
                {
                    if (q.Count == 0 || _inFlight >= Math.Max(1, _options.MaxParallel)) continue;
                    var destination = Key(q.Peek());
                    _inFlightByDestination.TryGetValue(destination, out var busy);
                    if (busy >= Math.Max(1, _options.MaxParallelPerDestination)) continue;

                    picked.Add(q.Dequeue());
                    _inFlightByDestination[destination] = busy + 1;
                    _inFlight++;
                    progress = true;
                }
            }
        }
        return picked;
    }

    private async Task DeliverOneAsync(OutboxRow row, CancellationToken ct)
    {
        await using var scope = _sp.CreateAsyncScope();
        var store = Store(scope.ServiceProvider);
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var metrics = scope.ServiceProvider.GetService<IdentityMetrics>();

        try
        {
            var target = await ResolveAsync(redb, row, ct).ConfigureAwait(false);

            var lease = (int)Math.Ceiling(Math.Max(_options.Lease.TotalSeconds, ((target.Send?.TimeoutMs ?? 0) / 1000.0) + 10));
            if (!await store.TryClaimAsync(row.Id, row.Attempts, lease, _node, ct).ConfigureAwait(false))
                return; // another node holds it, it is no longer due, or another pass made an attempt since it was read

            if (target.Send is not { } send)
            {
                await store.MarkCancelledAsync(row.Id, _node, target.CancelReason!, ct).ConfigureAwait(false);
                Count(metrics, row.Kind, "cancelled");
                return;
            }

            var attempt = row.Attempts + 1;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromMilliseconds(send.TimeoutMs));
                var exchange = new Exchange(send.Message(attempt));
                try
                {
                    await GetProducer().SendAsync(send.Uri, exchange, timeout.Token).ConfigureAwait(false);
                }
                finally
                {
                    await exchange.DisposeAsync().ConfigureAwait(false);
                }

                await store.MarkDeliveredAsync(row.Id, _node, CancellationToken.None).ConfigureAwait(false);
                Count(metrics, row.Kind, "delivered");
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                var error = $"{ex.GetType().Name}: {ex.Message}";
                if (attempt >= send.MaxAttempts)
                {
                    await store.MarkFailedAsync(row.Id, _node, error, CancellationToken.None).ConfigureAwait(false);
                    Count(metrics, row.Kind, "failed");
                    _logger.LogError(ex, "Delivery {Delivery} ({Kind} {Destination}) failed for good after {Attempts} attempt(s).",
                        row.DeliveryIdText, row.Kind, row.Destination, attempt);
                }
                else
                {
                    var delay = (int)Math.Min(send.RetryBackoffMs * Math.Pow(2, attempt - 1), send.MaxBackoffMs);
                    await store.ScheduleRetryAsync(row.Id, _node, delay, error, CancellationToken.None).ConfigureAwait(false);
                    Count(metrics, row.Kind, "retry");
                    _logger.LogWarning("Delivery {Delivery} ({Kind} {Destination}): attempt {Attempt} of {Max} failed ({Error}); next in {Delay} ms.",
                        row.DeliveryIdText, row.Kind, row.Destination, attempt, send.MaxAttempts, error, delay);
                }
            }
        }
        catch (Exception ex)
        {
            // The row stays leased until the lease runs out and is then taken again: never lost.
            _logger.LogError(ex, "Delivery {Delivery} ({Kind}): could not process the outbox row; it is retried when its lease ends.",
                row.DeliveryIdText, row.Kind);
        }
    }

    /// <summary>Where and how one row goes, or why it does not go at all.</summary>
    private sealed record Target(SendPlan? Send, string? CancelReason);

    private sealed record SendPlan(string Uri, int TimeoutMs, int MaxAttempts, int RetryBackoffMs, int MaxBackoffMs, Func<int, IMessage> Message);

    private async Task<Target> ResolveAsync(IRedbService redb, OutboxRow row, CancellationToken ct)
    {
        if (row.Kind == AuditTargetEnqueueProcessor.Kind)
        {
            // The configuration of this process decides: a target removed or disabled since the event is
            // the operator's own act, like a deleted subscription.
            if (!_auditTargets.TryGetValue(row.Destination, out var t))
                return new Target(null, "audit target no longer configured or disabled");
            return new Target(new SendPlan(t.Uri, t.TimeoutMs, t.MaxAttempts, t.RetryBackoffMs, 60_000,
                _ => AuditTargetMessage.Build(row.Payload)), null);
        }

        var subscription = long.TryParse(row.Destination, out var subscriptionId)
            ? await new WebhookSubscriptionService(redb).GetAsync(subscriptionId, ct).ConfigureAwait(false)
            : null;
        if (subscription is null) return new Target(null, "subscription deleted");
        if (!subscription.Props.Enabled) return new Target(null, "subscription disabled");
        var sub = subscription.Props;
        return new Target(new SendPlan(sub.Url, sub.TimeoutMs, sub.MaxAttempts, sub.RetryBackoffMs, 30_000,
            attempt => BuildMessage(sub, row, attempt)), null);
    }

    private IdentityEventStore Store(IServiceProvider sp)
        => new(sp.GetRequiredService<IRedbService>(), sp.GetRequiredService<ISqlDialect>());

    // A webhook subscription id and an audit target name share one column; the kind keeps them apart.
    private static string Key(OutboxRow row) => row.Kind + ":" + row.Destination;

    private static void Count(IdentityMetrics? metrics, string kind, string result)
        => metrics?.DeliveryAttempts.Add(1,
            new KeyValuePair<string, object?>("kind", kind),
            new KeyValuePair<string, object?>("result", result));

    private IProducerTemplate GetProducer()
    {
        if (_producer is not null) return _producer;
        lock (_gate)
        {
            if (_producer is null)
            {
                var t = new ProducerTemplate(_context);
                t.Start();
                _producer = t;
            }
        }
        return _producer;
    }

    /// <summary>The request: the event as stored, signed now with the subscription's current secret.</summary>
    private IMessage BuildMessage(WebhookSubscriptionProps sub, OutboxRow row, int attempt)
    {
        var body = Encoding.UTF8.GetBytes(row.Payload);
        var message = new Message(body) { ContentType = "application/json" };
        message.Headers["redbHttp.Method"] = "POST";
        message.Headers["X-RedbIdentity-Signature"] = $"sha256={Sign(sub.HmacSecret, body)}";
        message.Headers["X-RedbIdentity-Timestamp"] = _time.GetUtcNow().ToString("O");
        message.Headers["X-RedbIdentity-Delivery"] = row.DeliveryIdText;
        message.Headers["X-RedbIdentity-EventType"] = row.EventType;
        message.Headers["X-RedbIdentity-Attempt"] = attempt.ToString();

        if (sub.ExtraHeaders is { Count: > 0 } operatorHeaders)
        {
            foreach (var (k, v) in operatorHeaders)
            {
                if (k.StartsWith("X-RedbIdentity-", StringComparison.OrdinalIgnoreCase)) continue;
                message.Headers[k] = v;
            }
        }
        return message;
    }

    private static string Sign(string secret, byte[] body)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToHexString(hmac.ComputeHash(body)).ToLowerInvariant();
    }
}
