using redb.Identity.Contracts.Registration;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Services;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// The key and request-object metadata of a dynamic registration (RFC 7591 §2, OIDC Dynamic Client Registration
/// 1.0 §2), read the same way by the registration and by its RFC 7592 update. What this accepts is stored, and the
/// answer is built from what was stored.
/// </summary>
internal static class DcrClientMetadata
{
    /// <summary>The client's keys as registered: an inline set or an address, never both.</summary>
    internal readonly record struct Keys(string? JwksJson, string? JwksUri);

    /// <summary>
    /// Reads <c>jwks</c> and <c>jwks_uri</c>. Both at once are refused (RFC 7591 §2: they MUST NOT both be present).
    /// <c>jwks</c> must be a key set with at least one key; <c>jwks_uri</c> an address the key fetch would accept
    /// under <see cref="ClientKeysOptions"/>, checked here as an early refusal and again before every fetch.
    /// Returns the error text, or null with the keys.
    /// </summary>
    internal static async Task<(string? Error, Keys Keys)> ReadKeysAsync(
        DynamicRegistrationRequest request, ClientKeysOptions options, CancellationToken ct)
    {
        var hasInline = request.JsonWebKeySet is { ValueKind: not System.Text.Json.JsonValueKind.Null };
        var uri = request.JsonWebKeySetUri?.Trim();
        var hasUri = !string.IsNullOrEmpty(uri);

        if (hasInline && hasUri)
            return ("`jwks` and `jwks_uri` must not both be present.", default);

        string? json = null;
        if (hasInline)
        {
            try
            {
                var raw = request.JsonWebKeySet!.Value.GetRawText();
                if (Microsoft.IdentityModel.Tokens.JsonWebKeySet.Create(raw).Keys.Count == 0)
                    return ("`jwks` must contain at least one public key in `keys`.", default);
                json = raw;
            }
            catch (Exception ex)
            {
                return ($"`jwks` is not a valid JSON Web Key Set: {ex.Message}", default);
            }
        }

        if (hasUri)
        {
            if (uri!.Length > IdentityProcessorHelpers.MaxRequestUriLength)
                return ($"`jwks_uri` must have at most {IdentityProcessorHelpers.MaxRequestUriLength} characters.", default);
            var rejection = await OutboundUrlGuard.ValidateAsync(
                uri, options.RequireHttps, options.AllowPrivateNetworkTargets, ct).ConfigureAwait(false);
            if (rejection != OutboundUrlGuard.Rejection.None)
                return ($"`jwks_uri` is not accepted: {OutboundUrlGuard.Describe(rejection)}.", default);
        }

        return (null, new Keys(json, hasUri ? uri : null));
    }

    /// <summary>
    /// Reads <c>request_object_signing_alg</c>: one of <see cref="JarOptions.AllowedSigningAlgorithms"/>
    /// (<c>none</c> is never among them). Returns the error text, or null.
    /// </summary>
    internal static string? ValidateRequestObjectSigningAlg(string? alg, JarOptions options)
    {
        if (alg is null) return null;
        if (string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase)
            || !options.AllowedSigningAlgorithms.Contains(alg, StringComparer.Ordinal))
            return $"`request_object_signing_alg` must be one of: {string.Join(", ", options.AllowedSigningAlgorithms)}.";
        return null;
    }
}
