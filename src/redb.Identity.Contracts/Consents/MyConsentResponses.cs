using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Consents;

/// <summary>The answer of granting a consent through the self-service API.</summary>
public sealed class MyConsentGrantedResponse
{
    /// <summary>The authorization the consent is stored as.</summary>
    [JsonPropertyName("id")]
    public long Id { get; init; }

    [JsonPropertyName("userId")]
    public long UserId { get; init; }

    [JsonPropertyName("clientId")]
    public string? ClientId { get; init; }

    [JsonPropertyName("applicationId")]
    public long ApplicationId { get; init; }

    [JsonPropertyName("scopes")]
    public required string[] Scopes { get; init; }
}

/// <summary>The answer of revoking a consent through the self-service API: <c>{"revoked":1}</c>.</summary>
public sealed class MyConsentRevokedResponse
{
    [JsonPropertyName("revoked")]
    public int Revoked { get; init; }
}
