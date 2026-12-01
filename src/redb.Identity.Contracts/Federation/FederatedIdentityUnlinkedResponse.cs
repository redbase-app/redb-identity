using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Federation;

/// <summary>The answer of unlinking an external identity from the caller's account.</summary>
public sealed class FederatedIdentityUnlinkedResponse
{
    [JsonPropertyName("unlinked")]
    public bool Unlinked { get; init; } = true;

    [JsonPropertyName("providerId")]
    public required string ProviderId { get; init; }
}
