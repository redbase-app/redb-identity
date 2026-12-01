using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Tokens;

/// <summary>
/// The answer of a token prune: <c>{"prunedTokens":12,"prunedAuthorizations":3}</c>. Tokens past the retention
/// window are removed, and so are authorizations no token refers to any more.
/// </summary>
public sealed class TokenPruneResult
{
    /// <summary>Tokens removed.</summary>
    [JsonPropertyName("prunedTokens")]
    public int PrunedTokens { get; init; }

    /// <summary>Authorizations removed because no token refers to them.</summary>
    [JsonPropertyName("prunedAuthorizations")]
    public int PrunedAuthorizations { get; init; }
}
