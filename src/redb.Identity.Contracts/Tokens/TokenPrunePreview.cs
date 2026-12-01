using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Tokens;

/// <summary>
/// The answer of a token prune asked as a dry run: what a prune would remove now, with nothing removed.
/// </summary>
public sealed class TokenPrunePreview
{
    /// <summary>Always <c>true</c>: marks the answer as a preview.</summary>
    [JsonPropertyName("dryRun")]
    public bool DryRun { get; init; } = true;

    /// <summary>Tokens a prune would remove.</summary>
    [JsonPropertyName("wouldPruneTokens")]
    public int WouldPruneTokens { get; init; }

    /// <summary>Authorizations a prune would remove.</summary>
    [JsonPropertyName("wouldPruneAuthorizations")]
    public int WouldPruneAuthorizations { get; init; }

    /// <summary>Tokens created before this moment are past the retention window.</summary>
    [JsonPropertyName("threshold")]
    public DateTimeOffset Threshold { get; init; }
}
