using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation;

namespace redb.Identity.Core.Keys;

/// <summary>
/// Drops this node's cached OpenIddict options when the first key they were built with leaves its validity
/// window, so the next read rebuilds them from the store as it is then.
/// <para>
/// The options are cached until something invalidates them, and only a rotate or retire on the same node
/// did. A node that stayed up past a key's <c>NotAfter</c> therefore kept signing with the lapsed key while
/// the live JWKS no longer published it. <see cref="PropsSigningKeyStoreOpenIddictPostConfigure"/> arms this
/// watch at the earliest <c>NotAfter</c> of the keys it loads; the rebuild that follows finds the lapsed key
/// gone and, when no active key of a kind is left, runs <see cref="ISigningKeyStore.EnsureBootstrappedAsync"/>.
/// The rebuild is lazy, on the next options read, exactly as after <see cref="ISigningKeyStore.RotateAsync"/>.
/// </para>
/// <para>
/// Not a rotation policy: nothing is minted ahead of time. It only ends the node's use of a key at the
/// moment the store stops trusting it.
/// </para>
/// </summary>
internal sealed class SigningKeyWindowWatch : IDisposable
{
    // CancelAfter accepts at most uint.MaxValue - 1 milliseconds (~49.7 days); a key lives 90. A watch that
    // fires early only causes a rebuild, which arms the next one.
    private static readonly TimeSpan MaxDelay = TimeSpan.FromDays(30);

    private readonly IServiceProvider _services;
    private readonly ILogger<SigningKeyWindowWatch> _logger;
    private readonly object _gate = new();
    private CancellationTokenSource? _cts;
    private DateTimeOffset? _armedFor;

    public SigningKeyWindowWatch(IServiceProvider services, ILogger<SigningKeyWindowWatch> logger)
    {
        _services = services;
        _logger = logger;
    }

    /// <summary>Arms the watch for <paramref name="notAfter"/>, replacing any earlier arming.</summary>
    public void Arm(DateTimeOffset notAfter)
    {
        lock (_gate)
        {
            if (_armedFor == notAfter) return;

            _cts?.Dispose();
            var delay = notAfter - DateTimeOffset.UtcNow;
            if (delay < TimeSpan.Zero) delay = TimeSpan.Zero;
            if (delay > MaxDelay) delay = MaxDelay;

            var cts = new CancellationTokenSource();
            cts.Token.Register(Expire);
            cts.CancelAfter(delay);
            _cts = cts;
            _armedFor = notAfter;
        }
    }

    private void Expire()
    {
        lock (_gate)
        {
            _armedFor = null;
        }
        try
        {
            _services.GetService<IOptionsMonitorCache<OpenIddictServerOptions>>()?.TryRemove(Options.DefaultName);
            _services.GetService<IOptionsMonitorCache<OpenIddictValidationOptions>>()?.TryRemove(Options.DefaultName);
            _logger.LogDebug("redb.Identity: a signing key reached NotAfter; OpenIddict options will be rebuilt on next read");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "redb.Identity: dropping the OpenIddict options at key expiry failed");
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _cts?.Dispose();
            _cts = null;
        }
    }
}
