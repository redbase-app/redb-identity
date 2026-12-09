using System.Text.Json;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using redb.Identity.Core.Configuration;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace redb.Identity.Core.OpenIddict.Handlers;

/// <summary>
/// Writes the OpenID Connect discovery document response to <see cref="IExchange.Out"/>.
/// Maps to the <c>.well-known/openid-configuration</c> endpoint.
/// </summary>
internal sealed class ApplyDiscoveryResponseHandler
    : IOpenIddictServerHandler<ApplyConfigurationResponseContext>
{
    private readonly RedbIdentityOptions _identityOptions;

    public ApplyDiscoveryResponseHandler(IOptions<RedbIdentityOptions> identityOptions)
    {
        _identityOptions = identityOptions.Value;
    }

    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyConfigurationResponseContext>()
            .UseScopedHandler<ApplyDiscoveryResponseHandler>()
            .SetOrder(int.MaxValue - 50_000)
            .Build();

    public ValueTask HandleAsync(ApplyConfigurationResponseContext context)
    {
        var exchange = context.Transaction.GetRouteExchange();
        if (exchange is null)
            return default;

        // Add end_session_endpoint (logout is handled by LogoutProcessor, not OpenIddict pipeline)
        if (context.Options?.Issuer is not null)
        {
            var issuer = context.Options.Issuer.ToString().TrimEnd('/');
            context.Response["end_session_endpoint"] = $"{issuer}/connect/logout";

            // RFC 9126 §5 — advertise the PAR endpoint URL so clients can locate it without
            // hard-coding the path. OpenIddict's built-in discovery handler does NOT emit
            // `pushed_authorization_request_endpoint` even when PAR is wired (it surfaces
            // only the auth-methods list), so we add the URL here. The companion
            // `require_pushed_authorization_requests` flag is emitted only when the global
            // enforcement is on; per-client enforcement is not advertised globally because
            // it's a property of individual client registrations, not the AS.
            if (_identityOptions.Features.EnablePushedAuthorization)
            {
                context.Response["pushed_authorization_request_endpoint"] = $"{issuer}/connect/par";
                if (_identityOptions.RequirePushedAuthorizationRequests)
                    context.Response["require_pushed_authorization_requests"] = true;
            }
        }

        // OIDC Back-Channel Logout: we support RP-Initiated Logout via end_session_endpoint.
        // frontchannel_logout is NOT advertised — no iframe-based logout endpoint is implemented.
        // Per OIDC Back-Channel Logout 1.0 §3, advertise backchannel_logout_supported when
        // BackchannelLogoutDispatcher is wired (which it always is from C8 onwards). The
        // session-id ('sid') claim is included only when the RP opts in via
        // backchannel_logout_session_required on its client metadata, so we advertise the
        // session_supported flag accordingly.
        context.Response["backchannel_logout_supported"] = true;
        context.Response["backchannel_logout_session_supported"] = true;

        // OIDC Discovery §3 — claim types: we only emit Normal claims (no aggregated/distributed).
        context.Response["claim_types_supported"] =
            JsonSerializer.Deserialize<JsonElement>("[\"normal\"]");

        // OIDC Discovery §3 / Core §5.5 — the `claims` request parameter is honoured at
        // /connect/authorize for both the `userinfo` and `id_token` members, including the
        // `essential`, `value` and `values` qualifiers. OpenIddict does not implement the parameter
        // and hard-codes this flag to false, so RemoveParameter first — otherwise the two values
        // merge and the document ships a contradiction.
        //
        // This flag is a promise a reader can check in ten seconds with a single curl. It says true
        // only because AttachSessionPrincipalHandler + IdentityPrincipalBuilder + this document's
        // own claims_supported list actually deliver on it.
        context.Response.RemoveParameter("claims_parameter_supported");
        context.Response["claims_parameter_supported"] = true;

        // OIDC Core §2 / §5.5.1.1 — advertise the acr values we can actually return.
        // IdentityPrincipalBuilder emits "1" (single-factor / password) or "2" (multi-factor
        // verified). "0" (no authentication) is currently unreachable, so it is not advertised.
        context.Response["acr_values_supported"] =
            JsonSerializer.Deserialize<JsonElement>("[\"1\",\"2\"]");

        // Client authentication methods. OpenIddict's built-in discovery under-reports the set
        // its client-auth pipeline actually accepts (empirically verified: client_secret_basic,
        // client_secret_post and private_key_jwt all succeed at /connect/token, and public
        // clients authenticate with 'none' via PKCE). Declare the real set explicitly so the
        // Basic OP conformance profile — which defaults to client_secret_basic and exercises
        // public/none clients — sees an accurate document.
        //   • token endpoint            : basic + post + private_key_jwt + none
        //   • introspection / revocation: same confidential set WITHOUT 'none' — those
        //     endpoints require an authenticated client (RFC 7662 / RFC 7009).
        context.Response.RemoveParameter("token_endpoint_auth_methods_supported");
        context.Response["token_endpoint_auth_methods_supported"] =
            JsonSerializer.Deserialize<JsonElement>(
                "[\"client_secret_basic\",\"client_secret_post\",\"private_key_jwt\",\"none\"]");

        const string mgmtAuthMethods =
            "[\"client_secret_basic\",\"client_secret_post\",\"private_key_jwt\"]";
        context.Response.RemoveParameter("introspection_endpoint_auth_methods_supported");
        context.Response["introspection_endpoint_auth_methods_supported"] =
            JsonSerializer.Deserialize<JsonElement>(mgmtAuthMethods);
        context.Response.RemoveParameter("revocation_endpoint_auth_methods_supported");
        context.Response["revocation_endpoint_auth_methods_supported"] =
            JsonSerializer.Deserialize<JsonElement>(mgmtAuthMethods);

        // RFC 8414 §2 / RFC 7591 §2 — when the server supports `private_key_jwt`
        // (or `client_secret_jwt`) it SHOULD advertise the JWS signing algorithms
        // it accepts on the JWT-bearer client assertion. OpenIddict 6 validates
        // assertions using its built-in IdentityModel-backed pipeline, which covers
        // RSA / ECDSA / RSA-PSS at standard hash widths. The same list applies to
        // /introspect and /revoke since those endpoints share the auth pipeline.
        var clientAssertionAlgs = JsonSerializer.Deserialize<JsonElement>(
            "[\"RS256\",\"RS384\",\"RS512\",\"PS256\",\"PS384\",\"PS512\",\"ES256\",\"ES384\",\"ES512\"]");
        context.Response.RemoveParameter("token_endpoint_auth_signing_alg_values_supported");
        context.Response["token_endpoint_auth_signing_alg_values_supported"] = clientAssertionAlgs;
        context.Response.RemoveParameter("introspection_endpoint_auth_signing_alg_values_supported");
        context.Response["introspection_endpoint_auth_signing_alg_values_supported"] = clientAssertionAlgs;
        context.Response.RemoveParameter("revocation_endpoint_auth_signing_alg_values_supported");
        context.Response["revocation_endpoint_auth_signing_alg_values_supported"] = clientAssertionAlgs;

        // Z4 (RFC 9449 §5.1): advertise DPoP support and the supported signing algorithms.
        // OpenIddict's built-in discovery handler emits its own short list during the Handle
        // phase ([ES256, ES384, PS256, RS256]); when we set our (typically wider) list here
        // via the indexer, OpenIddictParameter merges array-typed parameters instead of
        // replacing them — producing a duplicated list. RemoveParameter() forces a clean
        // overwrite so discovery shows exactly the configured algorithms.
        if (_identityOptions.Dpop.Enabled && _identityOptions.Dpop.AllowedSigningAlgorithms.Length > 0)
        {
            context.Response.RemoveParameter("dpop_signing_alg_values_supported");
            context.Response["dpop_signing_alg_values_supported"] =
                JsonSerializer.Deserialize<JsonElement>(
                    JsonSerializer.Serialize(_identityOptions.Dpop.AllowedSigningAlgorithms));
        }

        // Z7 (RFC 9101): advertise JAR only when it is actually on. Announcing support the server
        // does not provide is the exact mistake that left oidcc-claims-essential a WARNING
        // (discovery said one thing, the endpoint did another), so this is gated on the same flag
        // the handler checks. request_uri support tracks JarOptions.EnableRequestUri.
        if (_identityOptions.Features.EnableJar)
        {
            context.Response.RemoveParameter("request_parameter_supported");
            context.Response["request_parameter_supported"] = true;

            context.Response.RemoveParameter("request_uri_parameter_supported");
            context.Response["request_uri_parameter_supported"] = _identityOptions.Jar.EnableRequestUri;

            // OIDC Discovery 1.0 §3: whether a request_uri must be pre-registered (request_uris metadata).
            context.Response.RemoveParameter("require_request_uri_registration");
            if (_identityOptions.Jar.EnableRequestUri)
                context.Response["require_request_uri_registration"] = _identityOptions.Jar.RequireRequestUriRegistration;

            var jarAlgs = _identityOptions.Jar.AllowedSigningAlgorithms;
            if (jarAlgs.Length > 0)
            {
                context.Response.RemoveParameter("request_object_signing_alg_values_supported");
                context.Response["request_object_signing_alg_values_supported"] =
                    JsonSerializer.Deserialize<JsonElement>(JsonSerializer.Serialize(jarAlgs));
            }
        }

        // Federation providers (non-standard extension). Skip placeholder entries
        // (ClientId / Authority = REPLACE_ME) so discovery stays consistent with
        // the public-providers list endpoint: an operator should never see a
        // provider id in /.well-known/openid-configuration that the login page
        // refuses to render. The DI registration applies the same filter, so
        // FederationChallengeProcessor returns "Unknown federation provider"
        // for placeholder ids anyway — surfacing them in discovery would be a
        // dead pointer.
        if (_identityOptions.Features.EnableFederation && _identityOptions.FederationProviders.Count > 0)
        {
            static bool IsPlaceholder(string? v)
                => string.IsNullOrWhiteSpace(v)
                   || v.Contains("REPLACE_ME", StringComparison.OrdinalIgnoreCase);

            var issuerBase = context.Options?.Issuer?.ToString().TrimEnd('/');
            var providerList = _identityOptions.FederationProviders
                .Where(p => !IsPlaceholder(p.ClientId) && !IsPlaceholder(p.Authority))
                .Select(p => new
                {
                    id = p.ProviderId,
                    display_name = p.DisplayName,
                    // The challenge route of the HTTP facade (HttpFacadeRouteBuilder); the provider goes in the query.
                    authorization_endpoint = $"{issuerBase}/connect/external-login?provider={Uri.EscapeDataString(p.ProviderId)}"
                })
                .ToList();
            if (providerList.Count > 0)
            {
                context.Response["federation_providers"] = JsonSerializer.Deserialize<JsonElement>(
                    JsonSerializer.Serialize(providerList));
            }
        }

        RedbRouteOpenIddictServerHelpers.WriteResponseToExchange(exchange, context.Response);

        // OpenIddict's default discovery handler appends its own short DPoP-alg list
        // ([ES256, ES384, PS256, RS256]) AFTER our handler runs, even when we call
        // RemoveParameter — the merge happens later in the pipeline. Dedupe here, in
        // the already-materialised Out.Body, so the wire-shape is canonical.
        if (exchange.Out?.Body is Dictionary<string, object?> body)
        {
            // Device authorization and PAR read Basic client credentials as the token endpoint does
            // (ExtractDeviceClientCredentialsHandler, ExtractPushedAuthorizationClientCredentialsHandler);
            // OpenIddict's lists for them leave client_secret_basic out.
            AddToStringArray(body, "device_authorization_endpoint_auth_methods_supported", "client_secret_basic");
            AddToStringArray(body, "pushed_authorization_request_endpoint_auth_methods_supported", "client_secret_basic");

            DedupeStringArray(body, "dpop_signing_alg_values_supported");
            DedupeStringArray(body, "id_token_signing_alg_values_supported");
            DedupeStringArray(body, "code_challenge_methods_supported");
            DedupeStringArray(body, "token_endpoint_auth_methods_supported");
            DedupeStringArray(body, "introspection_endpoint_auth_methods_supported");
            DedupeStringArray(body, "revocation_endpoint_auth_methods_supported");
            DedupeStringArray(body, "device_authorization_endpoint_auth_methods_supported");
            DedupeStringArray(body, "pushed_authorization_request_endpoint_auth_methods_supported");
            DedupeStringArray(body, "grant_types_supported");
            DedupeStringArray(body, "response_types_supported");
            DedupeStringArray(body, "response_modes_supported");
            DedupeStringArray(body, "scopes_supported");
            DedupeStringArray(body, "claims_supported");
            DedupeStringArray(body, "subject_types_supported");
            DedupeStringArray(body, "prompt_values_supported");
        }

        context.HandleRequest();
        return default;
    }

    /// <summary>Puts <paramref name="value"/> first in the string array under <paramref name="key"/> when the array is present.</summary>
    private static void AddToStringArray(Dictionary<string, object?> body, string key, string value)
    {
        if (!body.TryGetValue(key, out var raw) || raw is not System.Collections.IEnumerable items || raw is string)
            return;

        var list = new List<object?> { value };
        foreach (var item in items)
        {
            var s = item?.ToString();
            if (s is not null && s != value)
                list.Add(s);
        }
        body[key] = list;
    }

    private static void DedupeStringArray(Dictionary<string, object?> body, string key)
    {
        if (!body.TryGetValue(key, out var raw) || raw is not List<object?> list || list.Count == 0)
            return;

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var deduped = new List<object?>(list.Count);
        foreach (var item in list)
        {
            var s = item?.ToString();
            if (s is null) continue;
            if (seen.Add(s)) deduped.Add(item);
        }
        if (deduped.Count != list.Count)
            body[key] = deduped;
    }
}
