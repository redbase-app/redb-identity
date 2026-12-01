using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Query;
using redb.Identity.Core.Events;
using redb.Route.Abstractions;

namespace redb.Identity.Core.Module;

/// <summary>
/// Creates the delivery outbox table <c>identity_delivery_outbox</c> and its indexes when they are
/// missing (idempotent DDL per dialect, <c>sql/events/*.sql</c>, section <c>create_outbox</c>). A failure
/// is logged and does not stop the start: events are still audited, their webhook deliveries fail to
/// enqueue and are counted until the table exists.
/// </summary>
internal sealed class IdentityDeliveryOutboxInitListener : IRouteLifecycleListener
{
    private readonly IServiceProvider _sp;

    public IdentityDeliveryOutboxInitListener(IServiceProvider sp) => _sp = sp;

    public async Task OnContextStarting(IRouteContext context, CancellationToken ct)
    {
        await using var scope = _sp.CreateAsyncScope();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>()
            .CreateLogger<IdentityDeliveryOutboxInitListener>();
        try
        {
            var store = new IdentityEventStore(
                scope.ServiceProvider.GetRequiredService<IRedbService>(),
                scope.ServiceProvider.GetRequiredService<ISqlDialect>());
            await store.EnsureOutboxAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "redb.Identity: could not ensure identity_delivery_outbox; webhook deliveries cannot be enqueued until it exists.");
        }
    }
}
