using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using OpenIddict.Validation;
using redb.Core;
using redb.Core.Exceptions;
using redb.Core.Models.Entities;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Models;

namespace redb.Identity.Core.Keys;

/// <summary>
/// PROPS-backed implementation of <see cref="ISigningKeyStore"/>. Singleton; resolves
/// <see cref="IRedbService"/> and <see cref="IDataProtectionProvider"/> through a fresh DI
/// scope (<see cref="IServiceScopeFactory"/>) per operation to avoid captive-scoped-into-
/// singleton traps (identical lifetime pattern to <c>RedbXmlRepository</c>, A1).
/// <para>
/// Private keys are stored as DataProtection-encrypted base64 PEM bytes with the purpose
/// string <c>redb.identity.signing-keys.v1</c>. The DataProtection key ring is itself
/// bootstrapped from PROPS (<c>RedbXmlRepository</c>), therefore <c>RedbXmlRepositoryInitListener</c>
/// MUST execute before <c>SigningKeyInitListener</c> in <c>InitRoute.main</c>.
/// </para>
/// </summary>
public sealed class PropsSigningKeyStore : ISigningKeyStore
{
    internal const string ProtectorPurpose = "redb.identity.signing-keys.v1";
    private static readonly TimeSpan DefaultKeyLifetime = TimeSpan.FromDays(90);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<PropsSigningKeyStore> _logger;

    public PropsSigningKeyStore(
        IServiceScopeFactory scopeFactory,
        ILogger<PropsSigningKeyStore> logger)
    {
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<ImmutableArray<SigningKeyMaterial>> GetAllAsync(CancellationToken ct = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var protector = scope.ServiceProvider
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(ProtectorPurpose);

        // Server-side filter: only keys still inside their validity window. Expired
        // rotations stay in the table for audit but never enter the working set, so
        // we do not waste a DataProtection.Unprotect call on them. A fresh deployment
        // typically has 1–2 rows here per kind (active + grace overlap).
        var now = DateTimeOffset.UtcNow;
        var rows = await redb.Query<SigningKeyProps>()
            .Where(k => k.NotAfter > now)
            .OrderByDescendingRedb(o => o.DateCreate)
            .ToListAsync()
            .ConfigureAwait(false);
        var builder = ImmutableArray.CreateBuilder<SigningKeyMaterial>(rows.Count);
        foreach (var row in rows)
        {
            var p = row.Props;
            SecurityKey? key;
            try
            {
                var protectedBytes = Convert.FromBase64String(p.EncryptedPem);
                var pemBytes = protector.Unprotect(protectedBytes);
                key = ParsePem(pemBytes, p.Algorithm);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex,
                    "redb.Identity: failed to decrypt signing key kid={Kid} kind={Kind}; skipping",
                    p.Kid, p.KeyKind);
                continue;
            }
            builder.Add(new SigningKeyMaterial(
                p.Kid, p.KeyKind, p.Algorithm, key,
                p.NotBefore, p.NotAfter, p.IsActive));
        }
        return builder.ToImmutable();
    }

    public async Task<ImmutableArray<SigningKeyMaterial>> ListAllIncludingRetiredAsync(CancellationToken ct = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var protector = scope.ServiceProvider
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(ProtectorPurpose);

        // List = every row, no NotAfter filter. The admin endpoint surfaces retired keys
        // for audit; the JWKS endpoint uses GetAllAsync so retired keys do not leak.
        var rows = await redb.Query<SigningKeyProps>()
            .OrderByDescendingRedb(o => o.DateCreate)
            .ToListAsync()
            .ConfigureAwait(false);
        var builder = ImmutableArray.CreateBuilder<SigningKeyMaterial>(rows.Count);
        foreach (var row in rows)
        {
            var p = row.Props;
            SecurityKey? key;
            try
            {
                var protectedBytes = Convert.FromBase64String(p.EncryptedPem);
                var pemBytes = protector.Unprotect(protectedBytes);
                key = ParsePem(pemBytes, p.Algorithm);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex,
                    "redb.Identity: failed to decrypt signing key kid={Kid} kind={Kind} during list; skipping",
                    p.Kid, p.KeyKind);
                continue;
            }
            builder.Add(new SigningKeyMaterial(
                p.Kid, p.KeyKind, p.Algorithm, key,
                p.NotBefore, p.NotAfter, p.IsActive));
        }
        return builder.ToImmutable();
    }

    public async Task<SigningKeyMaterial> RotateAsync(string keyKind, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyKind);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var protector = scope.ServiceProvider
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(ProtectorPurpose);

        // The new key is written first, under the succession key, and only the writer that got in demotes the
        // previously active keys. The demoted keys stay in the JWKS and in OpenIddict's credentials until their
        // own NotAfter passes - the handover for relying parties that cached the JWKS. RetireAsync is the explicit
        // "stop trusting it now" step. Two rotations at once (or a rotation racing the heal or the rotation job)
        // end with one active key: the loser mints nothing and returns the winner's key.
        var newest = await NewestAsync(redb, keyKind).ConfigureAwait(false);
        var minted = await MintSuccessorAsync(scope.ServiceProvider, redb, protector, keyKind, DateTimeOffset.UtcNow, newest)
            .ConfigureAwait(false);
        if (!minted.Won)
        {
            _logger.LogInformation(
                "redb.Identity: a concurrent rotation of the {Kind} key won; returning its key kid={Kid}",
                keyKind, minted.Row.Props.Kid);
        }
        else
        {
            _logger.LogDebug(
                "redb.Identity: rotated signing key kind={Kind} new_kid={Kid} demoted={Demoted} algorithm={Alg}",
                keyKind, minted.Row.Props.Kid, minted.Demoted, minted.Row.Props.Algorithm);
        }

        var p = minted.Row.Props;
        var pemBytes = protector.Unprotect(Convert.FromBase64String(p.EncryptedPem));
        return new SigningKeyMaterial(
            p.Kid, p.KeyKind, p.Algorithm,
            ParsePem(pemBytes, p.Algorithm),
            p.NotBefore, p.NotAfter, p.IsActive);
    }

    public async Task<bool> RetireAsync(string kid, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(kid);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();

        // Identity stamps the row's `name` to the kid at creation time, so the
        // simple WHERE on Kid hits the same value either way.
        var row = await redb.Query<SigningKeyProps>()
            .Where(k => k.Kid == kid)
            .FirstOrDefaultAsync()
            .ConfigureAwait(false);
        if (row is null) return false;

        var now = DateTimeOffset.UtcNow;
        var retired = await UpdateLockedAsync(redb, row.Id, p =>
        {
            // Already retired: idempotent no-op.
            if (p.NotAfter <= now) return false;
            p.NotAfter = now;
            p.IsActive = false;
            return true;
        }).ConfigureAwait(false);
        if (!retired)
            return true;

        InvalidateOpenIddictOptionsCache(scope.ServiceProvider);

        _logger.LogDebug("redb.Identity: retired signing key kid={Kid} (NotAfter set to now)", kid);
        return true;
    }

    /// <summary>
    /// Batch 12 diagnostic mode: invalidates BOTH the server and validation
    /// IOptionsMonitor caches so the next options read re-runs every PostConfigure.
    /// </summary>
    private void InvalidateOpenIddictOptionsCache(IServiceProvider sp)
    {
        try
        {
            var serverCache = sp.GetService<IOptionsMonitorCache<OpenIddictServerOptions>>();
            serverCache?.TryRemove(Options.DefaultName);

            var validationCache = sp.GetService<IOptionsMonitorCache<OpenIddictValidationOptions>>();
            validationCache?.TryRemove(Options.DefaultName);

            _logger.LogDebug(
                "redb.Identity: OpenIddict options cache invalidated (server={Server}, validation={Validation})",
                serverCache is not null, validationCache is not null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "redb.Identity: cache invalidation failed");
        }
    }

    public async Task EnsureBootstrappedAsync(string keyKind, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyKind);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var protector = scope.ServiceProvider
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(ProtectorPurpose);

        // A key counts only while it is active AND inside its validity window. Asking only "is there an
        // active row" let a store whose active key had lapsed look bootstrapped: nothing was minted, the
        // working set (GetAllAsync) was empty, and OpenIddict could neither sign nor build its options.
        // A successor the rotation job published ahead of use is active with its window still to come; it
        // counts, so the heal never mints next to it. The newest row is read before that check: a successor
        // another node writes after it makes this one's write lose (MintSuccessorAsync).
        var newest = await NewestAsync(redb, keyKind).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var hasUsable = await redb.Query<SigningKeyProps>()
            .Where(k => k.KeyKind == keyKind && k.IsActive && k.NotAfter > now)
            .AnyAsync()
            .ConfigureAwait(false);
        if (hasUsable)
            return;

        var minted = await MintSuccessorAsync(scope.ServiceProvider, redb, protector, keyKind, now, newest).ConfigureAwait(false);
        if (!minted.Won)
        {
            _logger.LogInformation(
                "redb.Identity: another node minted the {Kind} key that succeeds {Predecessor}; continuing with it",
                keyKind, minted.PredecessorKid ?? "(none)");
            return;
        }

        if (minted.PredecessorKid is null)
            _logger.LogInformation(
                "redb.Identity: bootstrapped signing key kind={Kind} kid={Kid} algorithm={Alg}",
                keyKind, minted.Row.Props.Kid, minted.Row.Props.Algorithm);
        else
            _logger.LogWarning(
                "redb.Identity: no active {Kind} key was inside its validity window; minted kid={Kid} algorithm={Alg} and demoted {Demoted} lapsed key(s). Rotate before NotAfter to avoid this gap",
                keyKind, minted.Row.Props.Kid, minted.Row.Props.Algorithm, minted.Demoted);
    }

    /// <summary>
    /// The rotation job's step for one kind: when the active key has less than <paramref name="rotateBefore"/>
    /// left, mints a successor whose window starts <paramref name="publishAhead"/> from now and demotes the
    /// current key, which keeps signing until then. Returns the successor, or <c>null</c> when nothing was due,
    /// when no active key exists (the heal's case), or when another writer minted the successor first.
    /// </summary>
    internal async Task<SigningKeyMaterial?> RotateIfDueAsync(
        string keyKind, TimeSpan rotateBefore, TimeSpan publishAhead, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyKind);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var protector = scope.ServiceProvider
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(ProtectorPurpose);

        // The newest row is read before the active key is found due: a successor another node writes after this
        // read makes this node's write lose, so the due key gets one successor however many nodes find it due.
        var newest = await NewestAsync(redb, keyKind).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var active = (await redb.Query<SigningKeyProps>()
                .Where(k => k.KeyKind == keyKind && k.IsActive && k.NotAfter > now)
                .ToListAsync()
                .ConfigureAwait(false))
            .OrderByDescending(r => r.Props.NotAfter)
            .FirstOrDefault();
        if (active is null || active.Props.NotAfter - now >= rotateBefore)
            return null;

        // The successor takes over when PublishAhead has passed, or when the current key ends, whichever comes
        // first: a key found with less than PublishAhead left (the first start after an upgrade) must not leave
        // a gap in which no key is in its window.
        var takeOver = now + publishAhead;
        if (active.Props.NotAfter < takeOver) takeOver = active.Props.NotAfter;

        var minted = await MintSuccessorAsync(scope.ServiceProvider, redb, protector, keyKind, takeOver, newest)
            .ConfigureAwait(false);
        if (!minted.Won)
            return null;

        var p = minted.Row.Props;
        _logger.LogInformation(
            "redb.Identity: {Kind} key rotation: next kid={Kid} published now, used from {NotBefore:o}, valid until {NotAfter:o}; current kid={Current} keeps signing until then and validates until {CurrentNotAfter:o}",
            keyKind, p.Kid, p.NotBefore, p.NotAfter, active.Props.Kid, active.Props.NotAfter);

        var pemBytes = protector.Unprotect(Convert.FromBase64String(p.EncryptedPem));
        return new SigningKeyMaterial(p.Kid, p.KeyKind, p.Algorithm, ParsePem(pemBytes, p.Algorithm),
            p.NotBefore, p.NotAfter, p.IsActive);
    }

    /// <summary>
    /// The kids of every stored key still inside or ahead of its window. One query, no decryption: what a node
    /// compares with the set its token options were built from.
    /// </summary>
    internal async Task<IReadOnlySet<string>> ListLiveKidsAsync(CancellationToken ct = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var now = DateTimeOffset.UtcNow;
        var rows = await redb.Query<SigningKeyProps>()
            .Where(k => k.NotAfter > now)
            .ToListAsync()
            .ConfigureAwait(false);
        return rows.Select(r => r.Props.Kid).ToHashSet(StringComparer.Ordinal);
    }

    internal sealed record MintResult(bool Won, RedbObject<SigningKeyProps> Row, string? PredecessorKid, int Demoted);

    /// <summary>
    /// Writes a new active key of <paramref name="keyKind"/> whose window starts at <paramref name="notBefore"/>,
    /// then demotes every other active key of the kind.
    /// <para>
    /// The conditional write: the new row's object key names the row it succeeds - <paramref name="newest"/>, the
    /// newest row of the kind as the caller read it before deciding to mint, or none in an empty store - so every
    /// writer that decided on the same state writes the same key and the database lets exactly one in. The caller
    /// reads it before its decision, never after: a writer that read it after another node's successor landed
    /// would name that successor, get in, and leave a second successor of the same key.
    /// A writer that loses mints nothing and demotes nothing; it gets the winner's
    /// row back. The heal, an explicit rotation and the rotation job all write through here, so none of them,
    /// on any number of nodes, can leave two active keys of a kind.
    /// </para>
    /// </summary>
    internal async Task<MintResult> MintSuccessorAsync(
        IServiceProvider services, IRedbService redb, IDataProtector protector, string keyKind, DateTimeOffset notBefore,
        RedbObject<SigningKeyProps>? newest)
    {
        var succession = $"signing-key:{keyKind}:after:{newest?.Props.Kid ?? "none"}";
        var lifetime = services.GetService<IOptions<RedbIdentityOptions>>()?.Value.SigningKeyRotation.KeyLifetime
            ?? DefaultKeyLifetime;

        var (algorithm, pemBytes) = GenerateKey(keyKind);
        var kid = "k_" + Guid.NewGuid().ToString("N");
        var obj = new RedbObject<SigningKeyProps>(new SigningKeyProps
        {
            Kid = kid,
            KeyKind = keyKind,
            Algorithm = algorithm,
            EncryptedPem = Convert.ToBase64String(protector.Protect(pemBytes)),
            NotBefore = notBefore,
            NotAfter = notBefore + lifetime,
            IsActive = true,
        });
        obj.name = kid;
        obj.value_unique = succession;

        try
        {
            await redb.SaveAsync(obj).ConfigureAwait(false);
        }
        catch (RedbUniqueViolationException ex) when (ex.Kind == RedbUniqueViolationKind.ObjectKey)
        {
            var winner = await NewestAsync(redb, keyKind).ConfigureAwait(false)
                ?? throw new InvalidOperationException(
                    $"The {keyKind} key that succeeds {newest?.Props.Kid ?? "(none)"} was written by another node but cannot be read.", ex);
            return new MintResult(false, winner, newest?.Props.Kid, 0);
        }

        var others = await redb.Query<SigningKeyProps>()
            .Where(k => k.KeyKind == keyKind && k.IsActive && k.Kid != kid)
            .ToListAsync()
            .ConfigureAwait(false);
        var demoted = await DemoteAsync(redb, others.Select(r => r.Id)).ConfigureAwait(false);

        InvalidateOpenIddictOptionsCache(services);
        return new MintResult(true, obj, newest?.Props.Kid, demoted);
    }

    /// <summary>
    /// Demotes the key rows <paramref name="ids"/> that are still active, each under its row lock. The rows the
    /// caller read are not written back: a retirement that landed after that read keeps its end. Returns how many
    /// rows it demoted.
    /// </summary>
    internal static async Task<int> DemoteAsync(IRedbService redb, IEnumerable<long> ids)
    {
        var demoted = 0;
        foreach (var id in ids)
        {
            var changed = await UpdateLockedAsync(redb, id, p =>
            {
                if (!p.IsActive) return false;
                p.IsActive = false;
                return true;
            }).ConfigureAwait(false);
            if (changed) demoted++;
        }
        return demoted;
    }

    /// <summary>
    /// Changes one key row in a transaction of its own: the row is locked, read again, changed by
    /// <paramref name="change"/> and saved. The save writes the object as it is in memory, so an object read before
    /// another writer's change would put that writer's values back (a retired key's end, for one); read after the
    /// lock, it carries them. <paramref name="change"/> returns false
    /// when there is nothing to change; nothing is written then. Returns whether the row was changed.
    /// </summary>
    private static async Task<bool> UpdateLockedAsync(IRedbService redb, long id, Func<SigningKeyProps, bool> change)
    {
        await using var tx = await redb.Context.BeginTransactionAsync().ConfigureAwait(false);
        await redb.LockForUpdateAsync(id).ConfigureAwait(false);
        var row = await redb.Query<SigningKeyProps>()
            .WhereRedb(o => o.Id == id)
            .FirstOrDefaultAsync()
            .ConfigureAwait(false);
        if (row is null || !change(row.Props))
        {
            await tx.RollbackAsync().ConfigureAwait(false);
            return false;
        }
        await redb.SaveAsync(row).ConfigureAwait(false);
        await tx.CommitAsync().ConfigureAwait(false);
        return true;
    }

    private static Task<RedbObject<SigningKeyProps>?> NewestAsync(IRedbService redb, string keyKind)
        => redb.Query<SigningKeyProps>()
            .Where(k => k.KeyKind == keyKind)
            .OrderByDescendingRedb(o => o.DateCreate)
            .FirstOrDefaultAsync();

    private static (string Algorithm, byte[] PemBytes) GenerateKey(string keyKind)
    {
        if (string.Equals(keyKind, "signing", StringComparison.OrdinalIgnoreCase))
        {
            using var rsa = RSA.Create(2048);
            var pem = rsa.ExportRSAPrivateKeyPem();
            return ("RS256", Encoding.UTF8.GetBytes(pem));
        }
        if (string.Equals(keyKind, "encryption", StringComparison.OrdinalIgnoreCase))
        {
            using var rsa = RSA.Create(2048);
            var pem = rsa.ExportRSAPrivateKeyPem();
            return ("RSA-OAEP", Encoding.UTF8.GetBytes(pem));
        }
        throw new ArgumentOutOfRangeException(nameof(keyKind), keyKind,
            "Supported kinds are 'signing' and 'encryption'.");
    }

    private static SecurityKey ParsePem(byte[] pemBytes, string algorithm)
    {
        var pem = Encoding.UTF8.GetString(pemBytes);
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return new RsaSecurityKey(rsa);
    }
}
