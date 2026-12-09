using Microsoft.Extensions.Logging;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Keys;
using redb.Route.Abstractions;
using redb.Route.Core;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// The automatic rotation of the props signing-key store, one tick of the leader-only timer
/// <c>identity-signing-key-rotation</c>: for each kind of key, a successor is minted when the active key has
/// less than <see cref="SigningKeyRotationOptions.RotateBefore"/> left (see
/// <see cref="PropsSigningKeyStore"/>, <c>RotateIfDueAsync</c>). A store of another type is left alone.
/// </summary>
internal sealed class SigningKeyRotationProcessor : IProcessor
{
    private static readonly string[] Kinds = ["signing", "encryption"];

    private readonly ISigningKeyStore _store;
    private readonly RedbIdentityOptions _options;
    private readonly ILogger _logger;
    private int _foreignStoreLogged;

    public SigningKeyRotationProcessor(ISigningKeyStore store, RedbIdentityOptions options, ILogger logger)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task Process(IExchange exchange, CancellationToken ct = default)
    {
        if (_store is not PropsSigningKeyStore store)
        {
            if (Interlocked.Exchange(ref _foreignStoreLogged, 1) == 0)
                _logger.LogInformation(
                    "redb.Identity: automatic signing-key rotation skipped: the registered ISigningKeyStore ({Type}) is not the props store",
                    _store.GetType().FullName);
            return;
        }

        var rotation = _options.SigningKeyRotation;
        var rotateBefore = rotation.EffectiveRotateBefore(_options);
        foreach (var kind in Kinds)
        {
            ct.ThrowIfCancellationRequested();
            await store.RotateIfDueAsync(kind, rotateBefore, rotation.PublishAhead, ct).ConfigureAwait(false);
        }
    }
}
