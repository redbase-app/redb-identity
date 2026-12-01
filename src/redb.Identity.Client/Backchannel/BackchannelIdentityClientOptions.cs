namespace redb.Identity.Client.Backchannel;

/// <summary>
/// Configuration for the service-to-service backchannel identity client
/// (W6-0). Holds <c>client_credentials</c> creds for the dedicated service
/// account that publishes/polls revoked-sids on behalf of a Web BFF.
/// </summary>
public sealed class BackchannelIdentityClientOptions
{
    /// <summary>
    /// Base URL of the Identity management API (<c>/api/v1/identity/*</c>). With
    /// <c>IdentityTransport:Http:ManagementPort</c> set it is that port; the token does not come from here.
    /// </summary>
    public Uri BaseUrl { get; set; } = new("https://localhost/");

    /// <summary>
    /// Required. The issuer of the Identity server, for example <c>https://id.example.org</c>. The token is requested
    /// from the <c>token_endpoint</c> that the discovery document at
    /// <c>{Authority}/.well-known/openid-configuration</c> names, and from nowhere else. The document is read at the
    /// first token request, not at start-up, and kept for the life of the client; when the server cannot be reached,
    /// that request fails and the next one reads the document again.
    /// </summary>
    public Uri? Authority { get; set; }

    /// <summary>Client_id of the backchannel service account.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Client_secret of the backchannel service account.</summary>
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>Scopes requested via <c>client_credentials</c>. Defaults to <c>identity:manage</c>.</summary>
    public string[] Scopes { get; set; } = ["identity:manage"];

    /// <summary>Per-request timeout. Default 30s.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(30);
}
