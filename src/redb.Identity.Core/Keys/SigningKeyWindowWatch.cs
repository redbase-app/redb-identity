using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation;

namespace redb.Identity.Core.Keys;

/// <summary>
/// Drops this node's cached OpenIddict options when the key set they were built with stops being the right
/// one, so the next read rebuilds them from the store as it is then.
/// <para>
/// The options are cached until something invalidates them, and only a rotate or retire on the same node
/// did. <see cref="PropsSigningKeyStoreOpenIddictPostConfigure"/> arms this watch on every build with two
/// things. The next key moment: the earliest <c>NotAfter</c> of the keys it loaded, or the earliest
/// <c>NotBefore</c> of a successor published ahead of use - at that moment the options are dropped. And,
/// when automatic rotation is on, a re-check interval: in between, the watch compares the kids the store
/// holds with the kids the options were built from (one query, no decryption) and drops the options only on
/// a difference. That bounds how long a key minted on another node, by the rotation job or by an explicit
/// rotation, stays unknown on this one. The rebuild itself is lazy, on the next options read.
/// </para>
/// <para>
/// Not a rotation policy: nothing is minted here.
/// </para>
/// </summary>
internal sealed class SigningKeyWindowWatch : IDisposable
{
    // Timer accepts at most uint.MaxValue - 1 milliseconds (~49.7 days); a key lives 90 days by default. A
    // watch that fires early only re-arms or causes a rebuild.
    private static readonly TimeSpan MaxDelay = TimeSpan.FromDays(30);

    private readonly IServiceProvider _services;
    private readonly ILogger<SigningKeyWindowWatch> _logger;
    private readonly object _gate = new();
    private Timer? _timer;
    private DateTimeOffset _keyMoment;
    private IReadOnlySet<string> _builtKids = new HashSet<string>();
    private TimeSpan? _recheck;
    private int _generation;

    public SigningKeyWindowWatch(IServiceProvider services, ILogger<SigningKeyWindowWatch> logger)
    {
        _services = services;
        _logger = logger;
    }

    /// <summary>
    /// Arms the watch for <paramref name="keyMoment"/>, replacing any earlier arming. With
    /// <paramref name="recheck"/> set, the stored kids are compared with <paramref name="builtKids"/> at that
    /// interval until the key moment comes.
    /// </summary>
    public void Arm(DateTimeOffset keyMoment, IReadOnlySet<string>? builtKids = null, TimeSpan? recheck = null)
    {
        lock (_gate)
        {
            _keyMoment = keyMoment;
            _builtKids = builtKids ?? new HashSet<string>();
            _recheck = recheck is { } r && r > TimeSpan.Zero ? r : null;
            _generation++;
            ScheduleLocked();
        }
    }

    private void ScheduleLocked()
    {
        var delay = _keyMoment - DateTimeOffset.UtcNow;
        if (_recheck is { } r && r < delay) delay = r;
        if (delay < TimeSpan.Zero) delay = TimeSpan.Zero;
        if (delay > MaxDelay) delay = MaxDelay;

        var generation = _generation;
        _timer?.Dispose();
        _timer = new Timer(_ => _ = FireAsync(generation), null, delay, Timeout.InfiniteTimeSpan);
    }

    private async Task FireAsync(int generation)
    {
        IReadOnlySet<string> builtKids;
        lock (_gate)
        {
            if (generation != _generation) return;
            if (DateTimeOffset.UtcNow >= _keyMoment)
            {
                Expire("a key reached NotAfter or a published successor reached NotBefore");
                return;
            }
            if (_recheck is null)
            {
                ScheduleLocked();
                return;
            }
            builtKids = _builtKids;
        }

        try
        {
            if (_services.GetService<ISigningKeyStore>() is PropsSigningKeyStore store)
            {
                var stored = await store.ListLiveKidsAsync().ConfigureAwait(false);
                if (!stored.SetEquals(builtKids))
                {
                    lock (_gate)
                    {
                        if (generation == _generation)
                            Expire("the stored key set changed on another node");
                    }
                    return;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "redb.Identity: the signing-key re-check failed; trying again at the next interval");
        }

        lock (_gate)
        {
            if (generation == _generation)
                ScheduleLocked();
        }
    }

    private void Expire(string reason)
    {
        _generation++;
        _timer?.Dispose();
        _timer = null;
        try
        {
            _services.GetService<IOptionsMonitorCache<OpenIddictServerOptions>>()?.TryRemove(Options.DefaultName);
            _services.GetService<IOptionsMonitorCache<OpenIddictValidationOptions>>()?.TryRemove(Options.DefaultName);
            _logger.LogDebug("redb.Identity: {Reason}; OpenIddict options will be rebuilt on next read", reason);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "redb.Identity: dropping the OpenIddict options failed");
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _generation++;
            _timer?.Dispose();
            _timer = null;
        }
    }
}
