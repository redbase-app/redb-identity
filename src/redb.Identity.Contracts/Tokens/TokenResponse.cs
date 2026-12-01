using System.Text.Json.Serialization;
using redb.Identity.Contracts.Common;

namespace redb.Identity.Contracts.Tokens;

public sealed class TokenResponse
{
    [OneTimeSecret]
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; set; }

    [JsonPropertyName("token_type")]
    public string TokenType { get; set; } = "Bearer";

    [JsonPropertyName("expires_in")]
    public long? ExpiresIn { get; set; }

    [OneTimeSecret]
    [JsonPropertyName("refresh_token")]
    public string? RefreshToken { get; set; }

    [OneTimeSecret]
    [JsonPropertyName("id_token")]
    public string? IdToken { get; set; }

    [JsonPropertyName("scope")]
    public string? Scope { get; set; }
}
