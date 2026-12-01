using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Query;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Events;
using redb.Route.Abstractions;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// Deletes finished outbox rows past their retention (<see cref="DeliveryOptions.DeliveredRetention"/>,
/// <see cref="DeliveryOptions.FailedRetention"/>) in batches of <see cref="DeliveryOptions.CleanupBatchSize"/>.
/// Runs on a timer route marked <c>.Cluster(true)</c>. A pending row is never deleted, however old.
/// </summary>
internal sealed class OutboxCleanupProcessor : IProcessor
{
    // A run stops after this many batches; what is left goes at the next run.
    private const int MaxBatchesPerRun = 100;

    private readonly IServiceProvider _sp;
    private readonly DeliveryOptions _options;
    private readonly ILogger _logger;

    public OutboxCleanupProcessor(IServiceProvider sp, DeliveryOptions options, ILogger logger)
    {
        _sp = sp;
        _options = options;
        _logger = logger;
    }

    public Task Process(IExchange exchange, CancellationToken ct = default) => RunAsync(ct);

    /// <summary>One cleanup run; returns the number of rows deleted.</summary>
    internal async Task<int> RunAsync(CancellationToken ct = default)
    {
        var batch = Math.Max(1, _options.CleanupBatchSize);
        var total = 0;
        try
        {
            for (var i = 0; i < MaxBatchesPerRun; i++)
            {
                await using var scope = _sp.CreateAsyncScope();
                var store = new IdentityEventStore(
                    scope.ServiceProvider.GetRequiredService<IRedbService>(),
                    scope.ServiceProvider.GetRequiredService<ISqlDialect>());
                var deleted = await store.CleanupAsync(_options.DeliveredRetention, _options.FailedRetention, batch, ct)
                    .ConfigureAwait(false);
                total += deleted;
                if (deleted < batch) break;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Outbox cleanup stopped after {Deleted} row(s); it continues at the next run.", total);
        }
        if (total > 0)
            _logger.LogInformation("Outbox cleanup deleted {Deleted} finished row(s).", total);
        return total;
    }
}
