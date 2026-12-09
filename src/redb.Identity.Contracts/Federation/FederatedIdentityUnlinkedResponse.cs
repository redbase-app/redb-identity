using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Federation;

/// <summary>The answer of unlinking an external identity from an account (the owner's own unlink or an administrator's removal).</summary>
public sealed class FederatedIdentityUnlinkedResponse
{
    [JsonPropertyName("unlinked")]
    public bool Unlinked { get; init; } = true;

    [JsonPropertyName("providerId")]
    public required string ProviderId { get; init; }
}
