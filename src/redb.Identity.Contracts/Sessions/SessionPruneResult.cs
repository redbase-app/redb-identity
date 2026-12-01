using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Sessions;

/// <summary>
/// The answer of the session cleanup: <c>{"prunedSessions":4,"expiredActiveSessions":1}</c>.
/// </summary>
public sealed class SessionPruneResult
{
    /// <summary>Revoked sessions past the retention window, removed.</summary>
    [JsonPropertyName("prunedSessions")]
    public int PrunedSessions { get; init; }

    /// <summary>Sessions still marked active whose lifetime had run out, marked revoked by this pass.</summary>
    [JsonPropertyName("expiredActiveSessions")]
    public int ExpiredActiveSessions { get; init; }
}
