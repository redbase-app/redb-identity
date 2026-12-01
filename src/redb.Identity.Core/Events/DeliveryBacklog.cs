using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Query;

namespace redb.Identity.Core.Events;

/// <summary>
/// The backlog of the delivery outbox (pending rows, age of the oldest), read from the database at most
/// once per <see cref="MaxAge"/> and shared by the health check and the metric gauges
/// <c>identity.delivery.pending</c> and <c>identity.delivery.oldest_pending_age</c>. Every node reads the
/// same table, so every node reports the same backlog, whichever of them runs the worker.
/// </summary>
public sealed class DeliveryBacklog
{
    /// <summary>How long one reading is reused.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(15);

    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _time;
    private readonly ILogger<DeliveryBacklog> _logger;
    private readonly SemaphoreSlim _refresh = new(1, 1);
    private OutboxStats? _current;
    private DateTimeOffset _readAt = DateTimeOffset.MinValue;

    public DeliveryBacklog(IServiceScopeFactory scopes, TimeProvider time, ILogger<DeliveryBacklog> logger)
    {
        _scopes = scopes;
        _time = time;
        _logger = logger;
    }

    /// <summary>The last reading, or null before the first one. Starts a new reading in the background when stale.</summary>
    public OutboxStats? Current
    {
        get
        {
            if (Stale) _ = Task.Run(() => GetAsync(CancellationToken.None));
            return _current;
        }
    }

    /// <summary>A reading no older than <see cref="MaxAge"/>; null when the table cannot be read.</summary>
    public async Task<OutboxStats?> GetAsync(CancellationToken ct)
    {
        if (!Stale) return _current;
        await _refresh.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!Stale) return _current;
            await using var scope = _scopes.CreateAsyncScope();
            var store = new IdentityEventStore(
                scope.ServiceProvider.GetRequiredService<IRedbService>(),
                scope.ServiceProvider.GetRequiredService<ISqlDialect>());
            _current = await store.StatsAsync(ct).ConfigureAwait(false);
            _readAt = _time.GetUtcNow();
            return _current;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Delivery backlog: the outbox could not be read.");
            return null;
        }
        finally
        {
            _refresh.Release();
        }
    }

    private bool Stale => _time.GetUtcNow() - _readAt > MaxAge;
}
