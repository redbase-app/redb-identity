using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Sessions;

/// <summary>A page of the active sessions of all users, answered by the admin-wide session list.</summary>
public sealed class SessionPage
{
    [JsonPropertyName("items")]
    public required List<SessionResponse> Items { get; init; }

    /// <summary>Active sessions in all.</summary>
    [JsonPropertyName("total")]
    public required int Total { get; init; }

    [JsonPropertyName("offset")]
    public required int Offset { get; init; }

    /// <summary>The page size asked for.</summary>
    [JsonPropertyName("count")]
    public required int Count { get; init; }
}

/// <summary>
/// The answer of revoking all sessions of a user with <c>dryRun</c>: how many would be revoked and the ids of the
/// first of them. Nothing is revoked.
/// </summary>
public sealed class SessionRevokePreview
{
    /// <summary>Always <c>true</c>.</summary>
    [JsonPropertyName("success")]
    public bool Success { get; } = true;

    /// <summary>Always <c>true</c>: this is the preview, not the revocation.</summary>
    [JsonPropertyName("dryRun")]
    public bool DryRun { get; } = true;

    [JsonPropertyName("wouldRevoke")]
    public required int WouldRevoke { get; init; }

    [JsonPropertyName("sampleSessionIds")]
    public required IReadOnlyList<long> SampleSessionIds { get; init; }
}
