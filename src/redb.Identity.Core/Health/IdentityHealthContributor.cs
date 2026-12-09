using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using redb.Core;
using redb.Tsak.Contracts;

namespace redb.Identity.Core.Health;

/// <summary>
/// Per-module health probe for redb.Identity. Surfaces the module under
/// <c>module:identity</c> in the aggregated <c>/api/health/{startup,live,ready}</c>
/// endpoints exposed by <c>redb.Tsak</c>.
/// <para>
/// Probes (worst status wins):
/// <list type="bullet">
///   <item><b>db</b> — <see cref="IRedbService.GetDbVersionAsync"/> returns a non-empty
///   string. Failure → <see cref="HealthStatus.Unhealthy"/>.</item>
///   <item><b>signing-keys</b> — at least one signing credential is registered with the
///   OpenIddict server. Empty → <see cref="HealthStatus.Unhealthy"/> (token issuance
///   would fail).</item>
///   <item><b>data-protection</b> — the active key-ring exposes at least one key.
///   Empty → <see cref="HealthStatus.Degraded"/> (cookie / state protection still works
///   on the in-memory bootstrap key, but nothing is persisted yet).</item>
/// </list>
/// </para>
/// <remarks>
/// Registered as a singleton in <c>AddRedbIdentityServer</c>. Resolves
/// <see cref="IRedbService"/> through a transient scope to honour its scoped lifetime.
/// All exceptions are caught locally so a misbehaving probe cannot crash the health
/// endpoint (Tsak additionally guards via <see cref="HealthStatus.Unhealthy"/> fallback).
/// </remarks>
/// </summary>
public sealed class IdentityHealthContributor : IModuleHealthContributor
{
    private readonly IServiceProvider _serviceProvider;
    private readonly ILogger<IdentityHealthContributor> _logger;

    public IdentityHealthContributor(
        IServiceProvider serviceProvider,
        ILogger<IdentityHealthContributor> logger)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public string ModuleName => "identity";

    /// <inheritdoc />
    public async Task<HealthStatus> CheckHealthAsync(CancellationToken ct)
    {
        var dbOk = await CheckDatabaseAsync(ct).ConfigureAwait(false);
        var signingOk = CheckSigningKeys();
        var dataProtectionOk = CheckDataProtection();

        if (!dbOk || !signingOk)
            return HealthStatus.Unhealthy;

        if (!dataProtectionOk)
            return HealthStatus.Degraded;

        if (!await CheckDeliveryBacklogAsync(ct).ConfigureAwait(false))
            return HealthStatus.Degraded;

        if (!CheckRotationWindow())
            return HealthStatus.Degraded;

        return HealthStatus.Healthy;
    }

    /// <summary>
    /// With automatic rotation on, an explicit <c>SigningKeyRotation:RotateBefore</c> must cover the longest token
    /// lifetime plus skew, PublishAhead and CheckInterval. Shorter means tokens issued in the uncovered tail before
    /// a rotation stop validating when the old key ends (refresh tokens lost, users sign in again): nothing stops
    /// working, so Degraded with the reason in the log.
    /// </summary>
    private bool CheckRotationWindow()
    {
        var options = _serviceProvider.GetService<IOptions<redb.Identity.Core.Configuration.RedbIdentityOptions>>()?.Value;
        if (RotationWindowShortfall(options) is not { } shortfall) return true;

        _logger.LogWarning(
            "Identity health: SigningKeyRotation.RotateBefore ({RotateBefore}) is shorter than the {Required} the token lifetimes need " +
            "(longest token lifetime + 5 min skew + PublishAhead + CheckInterval); tokens issued in the last {Shortfall} before a rotation " +
            "stop validating when the old key ends. Raise RotateBefore or leave it unset to derive it.",
            shortfall.RotateBefore, shortfall.Required, shortfall.Required - shortfall.RotateBefore);
        return false;
    }

    /// <summary>The configured and the required rotation window when the configured one falls short; otherwise null.</summary>
    internal static (TimeSpan RotateBefore, TimeSpan Required)? RotationWindowShortfall(
        redb.Identity.Core.Configuration.RedbIdentityOptions? options)
    {
        if (options is null || !options.UsePropsSigningKeyStore) return null;
        var rotation = options.SigningKeyRotation;
        if (!rotation.Enabled || rotation.RotateBefore is not { } rotateBefore) return null;
        var required = rotation.RequiredRotateBefore(options);
        return rotateBefore < required ? (rotateBefore, required) : null;
    }

    /// <summary>
    /// The oldest undelivered outbox row (webhooks, audit targets) is younger than
    /// <c>Identity:Delivery:DegradedAfter</c>. Older means the worker is not running or a destination has
    /// been failing that long: deliveries wait, nothing is lost, so Degraded and not Unhealthy. A table that
    /// cannot be read counts as fine here; the database probe reports that.
    /// </summary>
    private async Task<bool> CheckDeliveryBacklogAsync(CancellationToken ct)
    {
        var backlog = _serviceProvider.GetService<redb.Identity.Core.Events.DeliveryBacklog>();
        var options = _serviceProvider.GetService<IOptions<redb.Identity.Core.Configuration.RedbIdentityOptions>>();
        if (backlog is null || options is null) return true;

        var stats = await backlog.GetAsync(ct).ConfigureAwait(false);
        var limit = options.Value.Delivery.DegradedAfter;
        if (BacklogWithin(stats, limit)) return true;

        _logger.LogWarning(
            "Identity health: {Pending} outbox row(s) undelivered, the oldest for {Age:N0} s (limit {Limit:N0} s).",
            stats!.Pending, stats.OldestSeconds, limit.TotalSeconds);
        return false;
    }

    /// <summary>The health rule: no reading, nothing pending, or the oldest pending row within the limit.</summary>
    internal static bool BacklogWithin(redb.Identity.Core.Events.OutboxStats? stats, TimeSpan limit)
        => stats is null || stats.Pending == 0 || stats.OldestSeconds <= limit.TotalSeconds;

    private async Task<bool> CheckDatabaseAsync(CancellationToken ct)
    {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
            var version = await redb.GetDbVersionAsync(ct).ConfigureAwait(false);
            return !string.IsNullOrWhiteSpace(version);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Identity health: database probe failed");
            return false;
        }
    }

    private bool CheckSigningKeys()
    {
        try
        {
            var monitor = _serviceProvider.GetService<IOptionsMonitor<OpenIddictServerOptions>>();
            if (monitor is null)
                return false;
            return monitor.CurrentValue.SigningCredentials.Count > 0;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Identity health: signing-key probe failed");
            return false;
        }
    }

    private bool CheckDataProtection()
    {
        try
        {
            var keyManager = _serviceProvider.GetService<IKeyManager>();
            if (keyManager is null)
            {
                // DataProtection not wired (atypical) — degraded rather than unhealthy:
                // session cookies / state protectors will fail later but other Identity
                // surfaces (token issuance) can still serve.
                return false;
            }

            // GetAllKeys is cached — single-digit ms even on hot key-rings.
            var keys = keyManager.GetAllKeys();
            return keys.Count > 0;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Identity health: data-protection probe failed");
            return false;
        }
    }
}
