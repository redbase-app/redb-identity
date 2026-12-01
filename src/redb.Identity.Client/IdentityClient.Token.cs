using System.Net.Http.Headers;
using System.Text.Json;
using redb.Identity.Contracts.Tokens;

namespace redb.Identity.Client;

public partial interface IIdentityClient
{
    /// <summary>OAuth/OIDC token endpoint (RFC 6749 §3.2). Sends form-urlencoded body.</summary>
    Task<TokenResponse> RequestTokenAsync(TokenRequest request, CancellationToken ct = default);

    /// <summary>Token introspection (RFC 7662). Client-authenticated.</summary>
    Task<IntrospectionResponse> IntrospectTokenAsync(string token, string? tokenTypeHint = null, string? clientId = null, string? clientSecret = null, CancellationToken ct = default);

    /// <summary>Token revocation (RFC 7009). Client-authenticated.</summary>
    Task<JsonElement> RevokeOAuthTokenAsync(string token, string? tokenTypeHint = null, string? clientId = null, string? clientSecret = null, CancellationToken ct = default);

    /// <summary>OIDC UserInfo endpoint. Requires Bearer access token with <c>openid</c> scope.</summary>
    Task<JsonElement> GetUserInfoAsync(CancellationToken ct = default);
}

public sealed partial class IdentityClient
{
    // Every endpoint here is the one the discovery document at IdentityClientOptions.Authority names.

    public async Task<TokenResponse> RequestTokenAsync(TokenRequest request, CancellationToken ct = default)
    {
        var form = ToFormFields(request);
        var endpoint = await _discovery.GetEndpointAsync("token_endpoint", ct).ConfigureAwait(false);
        using var resp = await _http.PostAsync(endpoint, new FormUrlEncodedContent(form), ct).ConfigureAwait(false);
        return await resp.ReadJsonAsync<TokenResponse>(ct).ConfigureAwait(false);
    }

    public async Task<IntrospectionResponse> IntrospectTokenAsync(string token, string? tokenTypeHint = null, string? clientId = null, string? clientSecret = null, CancellationToken ct = default)
    {
        var form = new List<KeyValuePair<string, string>> { new("token", token) };
        if (tokenTypeHint is not null) form.Add(new("token_type_hint", tokenTypeHint));
        if (clientId is not null) form.Add(new("client_id", clientId));
        if (clientSecret is not null) form.Add(new("client_secret", clientSecret));

        var endpoint = await _discovery.GetEndpointAsync("introspection_endpoint", ct).ConfigureAwait(false);
        using var resp = await _http.PostAsync(endpoint, new FormUrlEncodedContent(form), ct).ConfigureAwait(false);
        return await resp.ReadJsonAsync<IntrospectionResponse>(ct).ConfigureAwait(false);
    }

    public async Task<JsonElement> RevokeOAuthTokenAsync(string token, string? tokenTypeHint = null, string? clientId = null, string? clientSecret = null, CancellationToken ct = default)
    {
        var form = new List<KeyValuePair<string, string>> { new("token", token) };
        if (tokenTypeHint is not null) form.Add(new("token_type_hint", tokenTypeHint));
        if (clientId is not null) form.Add(new("client_id", clientId));
        if (clientSecret is not null) form.Add(new("client_secret", clientSecret));

        var endpoint = await _discovery.GetEndpointAsync("revocation_endpoint", ct).ConfigureAwait(false);
        using var resp = await _http.PostAsync(endpoint, new FormUrlEncodedContent(form), ct).ConfigureAwait(false);
        return await resp.ReadJsonAsync<JsonElement>(ct).ConfigureAwait(false);
    }

    public async Task<JsonElement> GetUserInfoAsync(CancellationToken ct = default)
    {
        var endpoint = await _discovery.GetEndpointAsync("userinfo_endpoint", ct).ConfigureAwait(false);
        using var req = new HttpRequestMessage(HttpMethod.Get, endpoint);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        return await resp.ReadJsonAsync<JsonElement>(ct).ConfigureAwait(false);
    }

    private static List<KeyValuePair<string, string>> ToFormFields(TokenRequest req)
    {
        var fields = new List<KeyValuePair<string, string>>
        {
            new("grant_type", req.GrantType),
        };
        if (req.ClientId is not null) fields.Add(new("client_id", req.ClientId));
        if (req.ClientSecret is not null) fields.Add(new("client_secret", req.ClientSecret));
        if (req.Scope is not null) fields.Add(new("scope", req.Scope));
        if (req.Code is not null) fields.Add(new("code", req.Code));
        if (req.RedirectUri is not null) fields.Add(new("redirect_uri", req.RedirectUri));
        if (req.RefreshToken is not null) fields.Add(new("refresh_token", req.RefreshToken));
        if (req.CodeVerifier is not null) fields.Add(new("code_verifier", req.CodeVerifier));
        if (req.Username is not null) fields.Add(new("username", req.Username));
        if (req.Password is not null) fields.Add(new("password", req.Password));
        return fields;
    }
}
