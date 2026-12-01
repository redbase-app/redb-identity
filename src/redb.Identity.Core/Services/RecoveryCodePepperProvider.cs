using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using redb.Identity.Core.Configuration;

namespace redb.Identity.Core.Services;

/// <summary>
/// Provides the server-wide pepper applied during MFA recovery-code hashing
/// (B4 — defence-in-depth on top of per-user salt + PBKDF2) and to the hashes of the
/// password-reset, e-mail-verification and change-e-mail tokens.
/// <para>
/// The current pepper (<see cref="RedbIdentityOptions.RecoveryCodePepper"/>) hashes everything new; the previous ones
/// (<see cref="RedbIdentityOptions.RecoveryCodePreviousPeppers"/>) are only tried on verification, so a rotation keeps
/// what was issued under them. Every pepper has an id (<see cref="ComputeId"/>) that stored hashes record, so a
/// record is checked against exactly its pepper.
/// </para>
/// Singleton lifetime: pepper bytes are decoded once at construction so every
/// <see cref="MfaService"/> instance shares the same value.
/// </summary>
public sealed class RecoveryCodePepperProvider
{
    private static readonly byte[] IdLabel = Encoding.ASCII.GetBytes("redb.identity.pepper-id");

    private readonly IReadOnlyList<(string Id, byte[] Pepper)> _previous;

    /// <summary>Raw pepper bytes (configured or ephemeral). Never empty.</summary>
    public byte[] Pepper { get; }

    /// <summary>Id of the current pepper, recorded with every hash made from it.</summary>
    public string PepperId { get; }

    /// <summary>True if the pepper was generated at startup (development fallback).</summary>
    public bool IsEphemeral { get; }

    /// <summary>Ids of the previous peppers, in configured order.</summary>
    public IReadOnlyList<string> PreviousPepperIds { get; }

    public RecoveryCodePepperProvider(
        IOptions<RedbIdentityOptions> options,
        ILogger<RecoveryCodePepperProvider> logger)
    {
        var configured = options.Value.RecoveryCodePepper;

        if (!string.IsNullOrEmpty(configured))
        {
            Pepper = Decode(configured, "RedbIdentityOptions.RecoveryCodePepper");
            IsEphemeral = false;
        }
        else if (!options.Value.AllowEphemeralKeys)
        {
            throw new InvalidOperationException(
                "RedbIdentityOptions.RecoveryCodePepper is not configured. " +
                "Set AllowEphemeralKeys=true in development, or provide a stable base64-encoded " +
                "pepper (16+ bytes) loaded from a secret store in production.");
        }
        else
        {
            Pepper = RandomNumberGenerator.GetBytes(32);
            IsEphemeral = true;
            logger.LogWarning(
                "MFA recovery-code pepper is ephemeral: codes generated in this process cannot be " +
                "verified after restart. Set RedbIdentityOptions.RecoveryCodePepper for production.");
        }

        PepperId = ComputeId(Pepper);

        var previous = new List<(string, byte[])>();
        var values = options.Value.RecoveryCodePreviousPeppers ?? [];
        for (var i = 0; i < values.Length; i++)
        {
            var name = $"RedbIdentityOptions.RecoveryCodePreviousPeppers[{i}]";
            if (string.IsNullOrEmpty(values[i]))
                throw new InvalidOperationException($"{name} is empty.");
            var bytes = Decode(values[i], name);
            var id = ComputeId(bytes);
            if (id == PepperId)
                throw new InvalidOperationException($"{name} is the current RecoveryCodePepper.");
            if (previous.Any(p => p.Item1 == id))
                throw new InvalidOperationException($"{name} repeats an earlier entry.");
            previous.Add((id, bytes));
        }
        _previous = previous;
        PreviousPepperIds = previous.Select(p => p.Item1).ToArray();
    }

    private RecoveryCodePepperProvider(byte[] pepper, bool isEphemeral, IEnumerable<byte[]> previous)
    {
        Pepper = pepper;
        IsEphemeral = isEphemeral;
        PepperId = ComputeId(pepper);
        _previous = previous.Select(p => (ComputeId(p), p)).ToArray();
        PreviousPepperIds = _previous.Select(p => p.Id).ToArray();
    }

    /// <summary>
    /// The peppers a stored hash is checked against. A hash with an id gets exactly its pepper, or none when that
    /// pepper is no longer configured; a hash without an id (written before 4.8.0) gets the current pepper, then the
    /// previous ones in order.
    /// </summary>
    public IReadOnlyList<byte[]> PeppersFor(string? pepperId)
    {
        if (string.IsNullOrEmpty(pepperId))
            return [Pepper, .. _previous.Select(p => p.Pepper)];
        if (pepperId == PepperId) return [Pepper];
        foreach (var (id, pepper) in _previous)
            if (id == pepperId) return [pepper];
        return [];
    }

    /// <summary>
    /// The id of a pepper: the first 8 bytes of HMAC-SHA256(pepper, "redb.identity.pepper-id"), lowercase hex. It
    /// tells peppers apart and reveals nothing usable about the value.
    /// </summary>
    public static string ComputeId(byte[] pepper) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(pepper, IdLabel).AsSpan(0, 8));

    /// <summary><c>sha256(pepper || token)</c>, lowercase hex: the stored form of the one-time link tokens.</summary>
    public static string PepperedSha256Hex(byte[] pepper, string token)
    {
        var tokenBytes = Encoding.UTF8.GetBytes(token);
        var input = new byte[pepper.Length + tokenBytes.Length];
        Buffer.BlockCopy(pepper, 0, input, 0, pepper.Length);
        Buffer.BlockCopy(tokenBytes, 0, input, pepper.Length, tokenBytes.Length);
        return Convert.ToHexStringLower(SHA256.HashData(input));
    }

    /// <summary>
    /// Checks a one-time link token against its stored hash with the peppers <see cref="PeppersFor"/> gives for the
    /// stored pepper id. Every candidate is compared, in constant time.
    /// </summary>
    public bool MatchesTokenHash(string token, string storedHash, string? pepperId)
    {
        var stored = Encoding.ASCII.GetBytes(storedHash);
        var match = false;
        foreach (var pepper in PeppersFor(pepperId))
            match |= CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(PepperedSha256Hex(pepper, token)), stored);
        return match;
    }

    private static byte[] Decode(string value, string name)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(value);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"{name} must be a valid base64 string.", ex);
        }
        if (bytes.Length < 16)
            throw new InvalidOperationException($"{name} must decode to at least 16 bytes; got {bytes.Length}.");
        return bytes;
    }

    /// <summary>
    /// Test-only factory: builds a provider with a fixed (or random 32-byte) pepper, and optional previous peppers,
    /// without going through configuration validation. Use exclusively in unit / integration tests.
    /// </summary>
    public static RecoveryCodePepperProvider ForTesting(byte[]? pepper = null, params byte[][] previous) =>
        new(pepper ?? RandomNumberGenerator.GetBytes(32), isEphemeral: pepper is null, previous);
}
