using Microsoft.Extensions.Logging;
using redb.Route.Abstractions;
using redb.Route.Core;

namespace redb.Identity.Core.Module;

/// <summary>
/// Whether the redb schema step of the current context start succeeded. Set by
/// <see cref="IdentitySchemaInitListener"/>; read by every Identity start step registered after it.
/// <para>
/// The route context runs all start listeners even when one of them fails and reports the
/// failures together at the end. Without this gate, a redb refusal (a database module older than
/// the package with <c>AutoApplyDatabaseUpgrades=false</c>, or a newer module that does not serve
/// this package) was followed by Identity's own DDL and seed writes on the very database redb had
/// refused to touch.
/// </para>
/// </summary>
internal sealed class IdentityStartupGate
{
    private volatile bool _schemaReady;

    /// <summary>True once the schema step of the current start has completed.</summary>
    public bool SchemaReady => _schemaReady;

    /// <summary>Called by the schema step when it begins: a restart of the context asks again.</summary>
    public void SchemaStarting() => _schemaReady = false;

    /// <summary>Called by the schema step when the redb schema and every Identity scheme are in place.</summary>
    public void SchemaReadyNow() => _schemaReady = true;
}

/// <summary>
/// Runs the start step of an Identity listener only when the redb schema step of the same start
/// succeeded; otherwise logs one line naming the skipped step and leaves the database as it is.
/// Every other lifecycle event goes to the wrapped listener unchanged.
/// </summary>
internal sealed class SchemaGatedListener : IRouteLifecycleListener
{
    private readonly IRouteLifecycleListener _inner;
    private readonly IdentityStartupGate _gate;
    private readonly ILogger _logger;

    public SchemaGatedListener(IRouteLifecycleListener inner, IdentityStartupGate gate, ILogger logger)
    {
        _inner = inner;
        _gate = gate;
        _logger = logger;
    }

    public Task OnContextStarting(IRouteContext context, CancellationToken ct)
    {
        if (_gate.SchemaReady)
            return _inner.OnContextStarting(context, ct);

        _logger.LogWarning(
            "redb.Identity: start step {Step} skipped: the redb schema step failed at this start, so Identity " +
            "leaves the database as it is. The schema step's error names the cause.",
            _inner.GetType().Name);
        return Task.CompletedTask;
    }

    public Task OnContextStarted(IRouteContext context, CancellationToken ct) => _inner.OnContextStarted(context, ct);
    public Task OnContextStopping(IRouteContext context, CancellationToken ct) => _inner.OnContextStopping(context, ct);
    public Task OnContextStopped(IRouteContext context, CancellationToken ct) => _inner.OnContextStopped(context, ct);
    public Task OnRouteStarted(string routeId, CancellationToken ct) => _inner.OnRouteStarted(routeId, ct);
    public Task OnRouteStopped(string routeId, CancellationToken ct) => _inner.OnRouteStopped(routeId, ct);
    public Task OnRouteSuspending(string routeId, CancellationToken ct) => _inner.OnRouteSuspending(routeId, ct);
    public Task OnRouteErrored(string routeId, Exception ex, CancellationToken ct) => _inner.OnRouteErrored(routeId, ex, ct);
    public Task OnExchangeTimedOut(string routeId, string exchangeId, TimeSpan elapsed, CancellationToken ct)
        => _inner.OnExchangeTimedOut(routeId, exchangeId, elapsed, ct);
    public Task OnConnectionEvent(ConnectionEvent connectionEvent, CancellationToken ct) => _inner.OnConnectionEvent(connectionEvent, ct);
    public Task OnExchangeReceived(string routeId, IExchange exchange, CancellationToken ct) => _inner.OnExchangeReceived(routeId, exchange, ct);
    public Task OnExchangeCompleted(string routeId, IExchange exchange, CancellationToken ct) => _inner.OnExchangeCompleted(routeId, exchange, ct);
    public Task OnExchangeFailed(string routeId, IExchange exchange, Exception exception, CancellationToken ct)
        => _inner.OnExchangeFailed(routeId, exchange, exception, ct);
}
