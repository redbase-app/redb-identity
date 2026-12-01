using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.SigningKeys;

/// <summary>The answer of retiring a signing key: <c>{"success":true,"kid":"..."}</c>.</summary>
public sealed class SigningKeyRetiredResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [JsonPropertyName("kid")]
    public required string Kid { get; init; }
}
