using Microsoft.Extensions.Logging;
using redb.Core.Query;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Route.Abstractions;
using redb.Route.Core;
using redb.Route.RedbCore.Extensions;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// Pepper rotation: tells the operator when a previous pepper can go. Recovery codes have no expiry, so a value in
/// <see cref="Configuration.RedbIdentityOptions.RecoveryCodePreviousPeppers"/> stays needed while users hold codes
/// hashed with it. Logs, per previous pepper id, how many users hold such codes, and how many hold codes without a
/// pepper id (issued before 4.8.0, pepper unknown). Only ids and counts, never a pepper value or a user.
/// Runs on the leader once after start and then daily; registered only while previous peppers are configured.
/// </summary>
internal sealed class PepperUsageReportProcessor : IProcessor
{
    private readonly IRouteContext _context;
    private readonly string? _redbName;
    private readonly Func<RecoveryCodePepperProvider> _peppers;
    private readonly ILogger _logger;

    public PepperUsageReportProcessor(
        IRouteContext context, string? redbName, Func<RecoveryCodePepperProvider> peppers, ILogger logger)
    {
        _context = context;
        _redbName = redbName;
        _peppers = peppers;
        _logger = logger;
    }

    public async Task Process(IExchange exchange, CancellationToken ct = default)
    {
        var redb = _context.GetRedbService(_redbName, exchange);

        foreach (var id in _peppers().PreviousPepperIds)
        {
            var users = await redb.Query<MfaProps>()
                .Where(p => p.RecoveryCodesPepperId == id && p.RecoveryCodes!.Any())
                .CountAsync();
            _logger.LogInformation(
                "Pepper rotation: {Users} user(s) hold recovery codes hashed with previous pepper {PepperId}.",
                users, id);
        }

        var unknown = await redb.Query<MfaProps>()
            .Where(p => p.RecoveryCodesPepperId == null && p.RecoveryCodes!.Any())
            .CountAsync();
        _logger.LogInformation(
            "Pepper rotation: {Users} user(s) hold recovery codes issued before 4.8.0, without a pepper id; they are " +
            "checked with the current pepper, then the previous ones.",
            unknown);
    }
}
