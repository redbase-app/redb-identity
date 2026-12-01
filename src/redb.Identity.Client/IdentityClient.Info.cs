using System.Text.Json;

namespace redb.Identity.Client;

public partial interface IIdentityClient
{
    /// <summary>OIDC discovery document, read at <c>{Authority}/.well-known/openid-configuration</c>
    /// (<see cref="IdentityClientOptions.Authority"/>) and kept for the life of the client.</summary>
    Task<JsonElement> GetDiscoveryDocumentAsync(CancellationToken ct = default);

    /// <summary>JWKS, read at the <c>jwks_uri</c> the discovery document names.</summary>
    Task<JsonElement> GetJwksAsync(CancellationToken ct = default);
}

public sealed partial class IdentityClient
{
    public Task<JsonElement> GetDiscoveryDocumentAsync(CancellationToken ct = default)
        => _discovery.GetDocumentAsync(ct);

    public async Task<JsonElement> GetJwksAsync(CancellationToken ct = default)
    {
        var jwksUri = await _discovery.GetEndpointAsync("jwks_uri", ct).ConfigureAwait(false);
        using var resp = await _http.GetAsync(jwksUri, ct).ConfigureAwait(false);
        return await resp.ReadJsonAsync<JsonElement>(ct).ConfigureAwait(false);
    }
}
