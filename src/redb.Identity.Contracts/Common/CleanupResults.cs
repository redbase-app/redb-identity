using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Common;

/// <summary>The answer of the MFA one-time-code cleanup: <c>{"prunedMfaOtp":3}</c>.</summary>
public sealed class MfaOtpPruneResult
{
    [JsonPropertyName("prunedMfaOtp")]
    public int PrunedMfaOtp { get; init; }
}

/// <summary>The answer of the revoked session id (sid) cleanup: <c>{"prunedRevokedSids":3}</c>.</summary>
public sealed class RevokedSidsPruneResult
{
    [JsonPropertyName("prunedRevokedSids")]
    public int PrunedRevokedSids { get; init; }
}

/// <summary>The answer of the cleanup of consumed WebAuthn challenges: <c>{"prunedWebAuthnChallenges":3}</c>.</summary>
public sealed class WebAuthnChallengePruneResult
{
    [JsonPropertyName("prunedWebAuthnChallenges")]
    public int PrunedWebAuthnChallenges { get; init; }
}

/// <summary>The answer of the cleanup of expired idempotency records: <c>{"prunedIdempotencyRecords":3}</c>.</summary>
public sealed class IdempotencyRecordPruneResult
{
    [JsonPropertyName("prunedIdempotencyRecords")]
    public int PrunedIdempotencyRecords { get; init; }
}

/// <summary>
/// The answer of the idempotency record cleanup asked as a dry run: how many expired records a run would remove now,
/// with nothing removed.
/// </summary>
public sealed class IdempotencyRecordPrunePreview
{
    /// <summary>Always <c>true</c>: marks the answer as a preview.</summary>
    [JsonPropertyName("dryRun")]
    public bool DryRun { get; init; } = true;

    /// <summary>Expired idempotency records a run would remove.</summary>
    [JsonPropertyName("wouldPruneIdempotencyRecords")]
    public int WouldPruneIdempotencyRecords { get; init; }

    /// <summary>Records whose time to live ended before this moment are expired.</summary>
    [JsonPropertyName("threshold")]
    public DateTimeOffset Threshold { get; init; }
}
