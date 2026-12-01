namespace redb.Identity.Client;

/// <summary>
/// Configuration for <c>redb.Identity.Client</c> typed HttpClient SDK.
/// </summary>
public sealed class IdentityClientOptions
{
    /// <summary>
    /// Base URL of the Identity management API (<c>/api/v1/identity/*</c>, e.g. <c>https://id.example.org</c>). With
    /// <c>IdentityTransport:Http:ManagementPort</c> set it is that port. No protocol endpoint is taken from here.
    /// </summary>
    public Uri BaseUrl { get; set; } = new("https://localhost/");

    /// <summary>
    /// Required. The issuer of the Identity server, for example <c>https://id.example.org</c>; it may be the same
    /// address as <see cref="BaseUrl"/>. Every protocol address the client uses (token, introspection, revocation,
    /// userinfo, discovery, JWKS) comes from the discovery document at
    /// <c>{Authority}/.well-known/openid-configuration</c>, and from nowhere else. The document is read at the first
    /// use, not at start-up, and kept for the life of the client; when the server cannot be reached, that call fails
    /// and the next one reads the document again.
    /// </summary>
    public Uri? Authority { get; set; }

    /// <summary>Optional separate base for SCIM (defaults to <see cref="BaseUrl"/> + "/scim/v2").</summary>
    public Uri? ScimBaseUrl { get; set; }

    /// <summary>Used by <c>ClientCredentialsAccessTokenProvider</c> (CLI / server-to-server).</summary>
    public string? ClientId { get; set; }

    /// <summary>Used by <c>ClientCredentialsAccessTokenProvider</c> (CLI / server-to-server).</summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// Scopes requested by <c>ClientCredentialsAccessTokenProvider</c>. Defaults to <c>identity:manage</c>, the
    /// master management scope: it passes every management endpoint, reads and changes alike. The service account
    /// must be allowed to request it. A client that needs less can set a narrower scope instead, such as
    /// <c>identity:read</c> for read-only access or a resource scope like <c>identity:users:read</c>
    /// (see <c>IdentityScopes</c> in redb.Identity.Contracts).
    /// </summary>
    public string[] Scopes { get; set; } = ["identity:manage"];

    /// <summary>Per-request timeout. Default 30s.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(30);
}
