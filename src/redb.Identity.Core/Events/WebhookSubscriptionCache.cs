using redb.Core;
using redb.Core.Models.Entities;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;

namespace redb.Identity.Core.Events;

/// <summary>
/// The enabled webhook subscriptions, kept in memory for <c>Delivery.SubscriptionCache</c>. Every event
/// asks which subscriptions it goes to; without the cache that is one database read per event, token
/// issuance included. The webhook management processor drops the cached list on every change, so this
/// node sees a change at once and other nodes within the cache time.
/// <para>
/// Events that find no list while a read is already running wait for that read instead of starting their
/// own, so a burst of events costs one read. A read that fails answers the events waiting for it with its
/// error and is not kept; the next event reads again.
/// </para>
/// <para>
/// A read that was already running when the list was dropped may have missed the change: its result
/// answers the events that waited for it but is not kept, and events after the drop do not join it, so
/// the next event reads the list again.
/// </para>
/// </summary>
public sealed class WebhookSubscriptionCache
{
    private readonly TimeProvider _time;
    private readonly TimeSpan _ttl;
    private readonly object _gate = new();
    private (IReadOnlyList<RedbObject<WebhookSubscriptionProps>> Items, DateTimeOffset LoadedAt)? _current;
    private TaskCompletionSource<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>>? _loading;
    private long _generation;

    public WebhookSubscriptionCache(TimeProvider time, TimeSpan ttl)
    {
        _time = time;
        _ttl = ttl;
    }

    /// <summary>
    /// Number of reads of the list from the database, counted when a read starts, failed reads included;
    /// for tests and diagnostics.
    /// </summary>
    public int Loads { get; private set; }

    /// <summary>
    /// The enabled subscriptions, read through <paramref name="redb"/>'s database. The read is shared by every
    /// event waiting for it, so it runs on a scope of its own, never on the scope of the event that started it:
    /// that scope ends with its exchange, which may finish (its wait cancelled) while others still wait. A service
    /// built without a container has no scope to end and is read directly.
    /// </summary>
    public Task<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>> GetEnabledAsync(
        IRedbService redb, CancellationToken ct = default)
        => GetEnabledAsync(async token =>
        {
            if (!redb.CanCreateScope)
                return await new WebhookSubscriptionService(redb).ListEnabledAsync(token).ConfigureAwait(false);
            await using var scope = redb.CreateScope();
            return await new WebhookSubscriptionService(scope.Service).ListEnabledAsync(token).ConfigureAwait(false);
        }, ct);

    /// <summary>
    /// The cached list, or the result of the read that is running, or of a new read. The read itself is
    /// shared by every event waiting for it, so it is not cancelled by one of them; <paramref name="ct"/>
    /// only stops this caller's wait.
    /// </summary>
    internal async Task<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>> GetEnabledAsync(
        Func<CancellationToken, Task<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>>> load, CancellationToken ct = default)
    {
        TaskCompletionSource<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>> loading;
        long generation = 0;
        var starts = false;
        lock (_gate)
        {
            if (_current is { } c && _time.GetUtcNow() - c.LoadedAt < _ttl)
                return c.Items;
            if (_loading is { } running)
            {
                loading = running;
            }
            else
            {
                loading = _loading = new(TaskCreationOptions.RunContinuationsAsynchronously);
                // Every waiter may have left by its token before a failed read ends: observe the error here.
                _ = loading.Task.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                generation = _generation;
                starts = true;
                Loads++;
            }
        }

        // LoadAsync never throws: the outcome of the read goes to the waiters through the completion source.
        if (starts) _ = LoadAsync(load, loading, generation);
        return await loading.Task.WaitAsync(ct).ConfigureAwait(false);
    }

    private async Task LoadAsync(
        Func<CancellationToken, Task<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>>> load,
        TaskCompletionSource<IReadOnlyList<RedbObject<WebhookSubscriptionProps>>> loading,
        long generation)
    {
        IReadOnlyList<RedbObject<WebhookSubscriptionProps>> items;
        try
        {
            items = await load(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                if (ReferenceEquals(_loading, loading)) _loading = null;
            }
            loading.SetException(ex);
            return;
        }

        lock (_gate)
        {
            if (ReferenceEquals(_loading, loading)) _loading = null;
            if (generation == _generation) _current = (items, _time.GetUtcNow());
        }
        loading.SetResult(items);
    }

    /// <summary>Drops the cached list; the next event reads it again, without joining a read already running.</summary>
    public void Invalidate()
    {
        lock (_gate)
        {
            _current = null;
            _loading = null;
            _generation++;
        }
    }
}
