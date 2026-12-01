using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Tokens;

/// <summary>The answer of revoking all tokens of a subject: <c>{"revokedCount":3}</c>.</summary>
public sealed class RevokedCountResponse
{
    /// <summary>Tokens revoked by the call; 0 when the subject had none.</summary>
    [JsonPropertyName("revokedCount")]
    public int RevokedCount { get; init; }
}
