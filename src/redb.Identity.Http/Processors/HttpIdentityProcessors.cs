using System.Diagnostics;
using redb.Identity.Management;
using System.Net;
using System.Text;
using System.Text.Json;
using redb.Identity.Contracts.Serialization;
using redb.Route.Abstractions;
using redb.Route.Core;
using redb.Route.Http;
using redb.Identity.Contracts.Routes;

namespace redb.Identity.Http.Processors;

/// <summary>
/// HTTP-specific processors that translate between HTTP semantics and
/// the transport-agnostic <c>direct-vm://identity-*</c> exchange format.
/// All methods are stateless and suitable for use as inline route processors.
/// </summary>
internal static class HttpIdentityProcessors
{
    /// <summary>
    /// E5 — propagates a correlation id across the HTTP ↔ direct-vm boundary.
    /// <list type="bullet">
    ///   <item><description>Reads <c>X-Correlation-Id</c> from the request; if absent,
    ///   derives it from <see cref="Activity.Current"/> (W3C trace-id, which redb.Route
    ///   already attaches via <c>RouteActivitySource</c>), falling back to a new GUID.</description></item>
    ///   <item><description>Stores the value under <c>"identity:correlation-id"</c> so
    ///   downstream processors (and logger <see cref="ILogger.BeginScope"/> wrappers)
    ///   can enrich their output uniformly.</description></item>
    ///   <item><description>Sets <c>X-Correlation-Id</c> as an output header so the
    ///   response echoes the same value to the caller (RFC-style trace handoff).</description></item>
    /// </list>
    /// Safe to run first on every HTTP route — does not consume or mutate body/headers
    /// beyond the single correlation header.
    /// </summary>
    /// <summary>
    /// Header names that carry internal, server-derived identity/authorization state. They are
    /// set by trusted processors from validated sources — the session cookie
    /// (<c>ReadSessionCookie</c>), the <c>Authorization</c> header (<c>ExtractBearerToken</c>),
    /// Basic auth or the form body (<c>MapHttpToIdentityHeaders</c>), the request path
    /// (<c>ExtractDynamicRegistrationManagement</c>). The HTTP consumer copies EVERY request
    /// header into the exchange verbatim (only <c>redbHttp.*</c> is filtered), and
    /// <c>ReadSessionCookie</c> returns without clearing these when no cookie is present — so a
    /// client sending a header literally named <c>session_user_id</c> would otherwise be trusted
    /// as an authenticated principal by <c>AttachSessionPrincipalHandler</c>. The audit trio
    /// (<c>user_id</c>, <c>ip_address</c>, <c>user_agent</c>) is read by
    /// <c>EventDispatchProcessor</c> from the WireTap copy of the business exchange — the same
    /// headers — so a client could sign the security log with someone else's user id and a
    /// fabricated address. Stripped on ingress so only the trusted processors can populate them.
    /// </summary>
    /// <summary>
    /// Removes the internal-only headers a client must never supply
    /// (<see cref="redb.Identity.Contracts.Routes.IdentityReservedInboundHeaders"/> — the list is
    /// shared with the gRPC and SOAP facades). Invoked from <see cref="PropagateCorrelationId"/> —
    /// the first processor on every HTTP route — so no route can forget it; a per-route opt-in is
    /// exactly how such a gap reappears.
    /// </summary>
    internal static void StripReservedInboundHeaders(IExchange e)
    {
        redb.Identity.Contracts.Routes.IdentityReservedInboundHeaders.Strip(e.In.Headers);
        // HTTP-only: the operation is derived from the request method and path
        // (ExtractDynamicRegistrationManagement); over gRPC the caller names it by design.
        e.In.Headers.Remove("operation");
    }

    internal static Task PropagateCorrelationId(IExchange e, CancellationToken ct)
    {
        StripReservedInboundHeaders(e);

        var requestId = e.In.GetHeader<string>("X-Correlation-Id");
        if (string.IsNullOrWhiteSpace(requestId))
        {
            requestId = Activity.Current?.TraceId.ToString()
                ?? Guid.NewGuid().ToString("N");
        }

        e.Properties["identity:correlation-id"] = requestId;

        return Task.CompletedTask;
    }

    private static bool TryDecodeBase64(string value, out byte[] bytes)
    {
        try
        {
            bytes = Convert.FromBase64String(value);
            return true;
        }
        catch (FormatException)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }

    /// <summary>
    /// Names the client of the request for Core: the user part of Basic authentication, else the
    /// <c>client_id</c> field of a form body, as the exchange property
    /// <see cref="IdentityRequestProperties.ClientId"/>. The secret is not copied anywhere: OpenIddict reads
    /// the credentials from the Authorization header and the body itself.
    /// Also propagates Content-Type for downstream processors.
    /// </summary>
    internal static Task MapHttpToIdentityHeaders(IExchange e, CancellationToken ct)
    {
        var authHeader = e.In.GetHeader<string>(HttpHeaders.Authorization);
        // A Basic value that is not base64 maps no credentials: the request goes on without them, and the
        // endpoint answers the unreadable header with invalid_client instead of this step failing with a 500.
        if (authHeader?.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) == true
            && TryDecodeBase64(authHeader[6..].Trim(), out var credentials))
        {
            var decoded = Encoding.UTF8.GetString(credentials);
            var parts = decoded.Split(':', 2);
            e.Properties[IdentityRequestProperties.ClientId] = Uri.UnescapeDataString(parts[0]);
        }

        // Propagate Content-Type so OpenIddict handlers can detect form vs JSON
        var contentType = e.In.GetHeader<string>(HttpHeaders.ContentType);
        if (contentType is not null)
            e.In.Headers["Content-Type"] = contentType;

        // Step 2: form-encoded client authentication (RFC 6749 §2.3.1). OpenIddict reads these
        // from the body itself, so token issuance never needed them as headers — but the audit
        // envelope (EventDispatchProcessor) attributes events by this client id, and until
        // this step existed every form-authenticated client (public PKCE ones included) was
        // audited with client_id NULL. Basic wins when both are present; the body is parsed here
        // without being replaced (MapFormToBody runs later and owns that).
        if (!e.Properties.ContainsKey(IdentityRequestProperties.ClientId)
            && contentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) == true)
        {
            var raw = e.In.Body switch
            {
                byte[] bytes => Encoding.UTF8.GetString(bytes),
                string text => text,
                _ => null
            };
            if (!string.IsNullOrEmpty(raw))
            {
                var form = ParseFormUrlEncoded(raw);
                if (form.TryGetValue("client_id", out var cid) && cid is string { Length: > 0 } cidText)
                    e.Properties[IdentityRequestProperties.ClientId] = cidText;
            }
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Extracts the Bearer token from the Authorization header into the exchange property
    /// <see cref="IdentityRequestProperties.AccessToken"/> for the endpoints that read it.
    /// </summary>
    internal static Task ExtractBearerToken(IExchange e, CancellationToken ct)
    {
        // WWW-Authenticate is a response header. A copy sent by the client is dropped here, so the one
        // on In after the endpoint call can only be the challenge Core chose (AttachBearerChallengeOnError).
        e.In.Headers.Remove("WWW-Authenticate");

        var authHeader = e.In.GetHeader<string>(HttpHeaders.Authorization);
        if (authHeader?.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) == true)
        {
            e.Properties[IdentityRequestProperties.AccessToken] = authHeader[7..];
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Maps HTTP query parameters to the exchange body as a dictionary.
    /// Used for GET /connect/authorize where params arrive as query string.
    /// </summary>
    internal static Task MapQueryToBody(IExchange e, CancellationToken ct)
    {
        var query = e.In.GetHeader<string>(HttpHeaders.Query);
        if (string.IsNullOrEmpty(query))
            return Task.CompletedTask;

        var dict = ParseFormUrlEncoded(query);
        e.In.Body = dict;

        return Task.CompletedTask;
    }

    /// <summary>
    /// Maps form-encoded POST body to exchange body as a dictionary.
    /// Used for POST /connect/authorize with form submission.
    /// </summary>
    internal static Task MapFormToBody(IExchange e, CancellationToken ct)
    {
        if (e.In.Body is byte[] bytes)
        {
            var text = Encoding.UTF8.GetString(bytes);
            e.In.Body = ParseFormUrlEncoded(text);
        }
        else if (e.In.Body is string formBody && !string.IsNullOrEmpty(formBody))
        {
            e.In.Body = ParseFormUrlEncoded(formBody);
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Handles redirect responses from the authorize endpoint.
    /// Converts <c>redirect_uri</c> output header into HTTP 302 + Location header.
    /// </summary>
    internal static Task HandleRedirectResponse(IExchange e, CancellationToken ct)
    {
        var msg = EnsureOut(e);
        var redirectUri = msg.GetHeader<string>("redirect_uri");
        if (redirectUri is not null)
        {
            msg.Headers[HttpHeaders.ResponseCode] = 302;
            msg.Headers["Location"] = redirectUri;
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Strips the <c>/api/v1/identity/</c> prefix from <c>redbHttp.Path</c>
    /// so the controller registry can match paths like <c>applications/{id}</c>.
    /// </summary>
    internal static Task StripManagementPrefix(IExchange e, CancellationToken ct)
    {
        const string prefix = "/api/v1/identity/";
        var path = e.In.GetHeader<string>(HttpHeaders.Path);
        if (path?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) == true)
        {
            e.In.Headers[HttpHeaders.Path] = "/" + path[prefix.Length..];
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Z2 (RFC 7592): extracts <c>client_id</c> from the <c>/connect/register/{client_id}</c>
    /// path segment and derives the <c>operation</c> header from the HTTP method
    /// (<c>GET→read</c>, <c>PUT→update</c>, <c>DELETE→delete</c>). Unsupported methods get no
    /// <c>operation</c> header; the core processor returns <c>invalid_request</c>.
    /// </summary>
    internal static Task ExtractDynamicRegistrationManagement(IExchange e, CancellationToken ct)
    {
        const string prefix = "/connect/register/";
        var path = e.In.GetHeader<string>(HttpHeaders.Path);
        if (path is not null && path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            var segment = path[prefix.Length..].TrimEnd('/');
            // Strip any query string just in case.
            var q = segment.IndexOf('?');
            if (q >= 0) segment = segment[..q];
            if (segment.Length > 0)
                e.Properties[IdentityRequestProperties.ClientId] = Uri.UnescapeDataString(segment);
        }

        var method = e.In.GetHeader<string>(HttpHeaders.Method);
        var op = method?.ToUpperInvariant() switch
        {
            "GET" => "read",
            "PUT" => "update",
            "DELETE" => "delete",
            _ => null
        };
        if (op is not null)
            e.In.Headers["operation"] = op;

        return Task.CompletedTask;
    }

    // ── Private helpers ──

    private static Dictionary<string, object?> ParseFormUrlEncoded(string encoded)
    {
        var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var pair in encoded.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eqIdx = pair.IndexOf('=');
            if (eqIdx < 0)
            {
                dict[Decode(pair)] = null;
                continue;
            }

            var key = Decode(pair[..eqIdx]);
            var value = Decode(pair[(eqIdx + 1)..]);
            dict[key] = value;
        }

        return dict;

        // In application/x-www-form-urlencoded, '+' encodes space
        static string Decode(string s) => Uri.UnescapeDataString(s.Replace('+', ' '));
    }

    private static string Encode(string value) =>
        System.Net.WebUtility.HtmlEncode(value);

    /// <summary>
    /// Maps OAuth2 error codes in the response body to proper HTTP status codes (RFC 6749 §5.2).
    /// Must be called BEFORE <see cref="SerializeJsonResponse"/> which converts to byte[].
    /// </summary>
    internal static Task MapOAuthErrorToHttpStatus(IExchange e, CancellationToken ct)
    {
        // Check In.Body (after PipelineProcessor merge, Out→In happens before this step)
        var body = e.HasOut ? e.Out!.Body : e.In.Body;

        string? error = null;
        if (body is IDictionary<string, object?> dictN && dictN.TryGetValue("error", out var errN))
            error = errN as string;
        else if (body is IDictionary<string, object> dictV && dictV.TryGetValue("error", out var errV))
            error = errV as string;

        if (error is null) return Task.CompletedTask;

        var statusCode = error switch
        {
            "invalid_client" => 401,
            "invalid_token" => 401,
            "invalid_request" => 400,
            "invalid_grant" => 400,
            "invalid_scope" => 400,
            "unsupported_grant_type" => 400,
            "unsupported_response_type" => 400,
            "unauthorized_client" => 400,
            "access_denied" => 400,
            "server_error" => 500,
            "temporarily_unavailable" => 503,
            _ => 400
        };

        // Set on In — survives PipelineProcessor merge and EnsureOut (which creates new Out
        // from In.Body but does not copy headers). We must set it on In so downstream
        // processors inherit it. SerializeJsonResponse will propagate it to Out.
        e.In.Headers[HttpHeaders.ResponseCode] = statusCode;
        return Task.CompletedTask;
    }

    /// <summary>
    /// Revocation status (RFC 7009): an error answers as <see cref="MapOAuthErrorToHttpStatus"/> maps it
    /// (section 2.2.1), except <c>invalid_token</c>: a token the server does not know or no longer honours is
    /// answered with 200 (section 2.2), since there is nothing left to revoke.
    /// </summary>
    internal static async Task MapRevocationErrorToHttpStatus(IExchange e, CancellationToken ct)
    {
        await MapOAuthErrorToHttpStatus(e, ct).ConfigureAwait(false);

        var body = e.HasOut ? e.Out!.Body : e.In.Body;
        var error = body switch
        {
            IDictionary<string, object?> dictN when dictN.TryGetValue("error", out var errN) => errN as string,
            IDictionary<string, object> dictV when dictV.TryGetValue("error", out var errV) => errV as string,
            _ => null
        };
        if (error == "invalid_token")
            e.In.Headers[HttpHeaders.ResponseCode] = 200;
    }

    /// <summary>
    /// Renders an authorization error as an HTML page for browsers, leaving the JSON body
    /// untouched for API clients.
    /// <para>
    /// RFC 6749 §4.1.2.1: when <c>redirect_uri</c> is missing, unregistered or malformed, the
    /// authorization server MUST NOT redirect — it has no trustworthy place to send the user, so
    /// it must inform the resource owner itself. The end user is sitting in a browser at that
    /// moment, and a raw JSON error object is not "informing the resource owner". Same for a bad
    /// <c>client_id</c>, an unsupported <c>response_type</c>, and every other authorize-time
    /// failure that cannot be bounced back to the client.
    /// </para>
    /// <para>
    /// Content negotiation, not a blanket switch: we only render HTML when the request actually
    /// prefers it (<c>Accept: text/html</c>). Machine callers that ask for JSON — or send no
    /// Accept at all — keep the exact OAuth error object they had before, so nothing on the API
    /// side changes shape. Wire AFTER <see cref="MapOAuthErrorToHttpStatus"/> (so the status code
    /// is already decided) and BEFORE <see cref="SerializeJsonResponse"/> (which would otherwise
    /// turn the dictionary into JSON bytes).
    /// </para>
    /// </summary>
    internal static Task RenderAuthorizeErrorPage(
        IExchange e, CancellationToken ct, IdentityTransportOptions opts)
    {
        var body = e.HasOut ? e.Out!.Body : e.In.Body;

        string? error = null, description = null, uri = null;
        if (body is IDictionary<string, object?> dictN)
        {
            if (dictN.TryGetValue("error", out var v)) error = v as string;
            if (dictN.TryGetValue("error_description", out var d)) description = d as string;
            if (dictN.TryGetValue("error_uri", out var u)) uri = u as string;
        }
        else if (body is IDictionary<string, object> dictV)
        {
            if (dictV.TryGetValue("error", out var v)) error = v as string;
            if (dictV.TryGetValue("error_description", out var d)) description = d as string;
            if (dictV.TryGetValue("error_uri", out var u)) uri = u as string;
        }

        if (string.IsNullOrEmpty(error)) return Task.CompletedTask;
        if (!PrefersHtml(e)) return Task.CompletedTask;

        var status = e.In.Headers.TryGetValue(HttpHeaders.ResponseCode, out var rc) ? rc : 400;

        var details = new StringBuilder();
        details.Append("<p class=\"error\">")
               .Append(WebUtility.HtmlEncode(
                   string.IsNullOrEmpty(description)
                       ? "The authorization request could not be completed."
                       : description))
               .Append("</p>");

        // The error code is what an operator greps their logs for, and what the client developer
        // has to look up in the spec — surface it verbatim rather than burying it.
        details.Append("<p><code>").Append(WebUtility.HtmlEncode(error)).Append("</code></p>");

        if (!string.IsNullOrEmpty(uri))
        {
            var safe = WebUtility.HtmlEncode(uri);
            details.Append("<p><a href=\"").Append(safe).Append("\" rel=\"noopener noreferrer\">")
                   .Append("More about this error</a></p>");
        }

        // Deliberately no "go back" / "retry" link: the whole point of §4.1.2.1 is that we do not
        // trust the URI we were handed, so we must not offer to navigate to it.
        var card = $"<h1>Authorization Error</h1>{details}";

        var msg = EnsureOut(e);
        msg.Body = IdentityPageTemplates.WrapPage("Authorization Error", card, opts);
        msg.ContentType = "text/html; charset=utf-8";
        msg.Headers[HttpHeaders.ResponseContentType] = "text/html; charset=utf-8";
        msg.Headers[HttpHeaders.ResponseCode] = status;
        e.In.Headers[HttpHeaders.ResponseContentType] = "text/html; charset=utf-8";

        return Task.CompletedTask;
    }

    /// <summary>
    /// True when the caller is a browser rendering a page rather than a client consuming an API:
    /// <c>Accept</c> lists <c>text/html</c> and does not rank an explicit <c>application/json</c>
    /// above it. A missing or wildcard-only Accept counts as "not a browser" so that curl, SDKs
    /// and the conformance suite's HTTP client keep receiving JSON.
    /// </summary>
    private static bool PrefersHtml(IExchange e)
    {
        var accept = e.In.GetHeader<string>(HttpHeaders.Accept);
        if (string.IsNullOrEmpty(accept)) return false;

        var html = accept.IndexOf("text/html", StringComparison.OrdinalIgnoreCase);
        if (html < 0) return false;

        var json = accept.IndexOf("application/json", StringComparison.OrdinalIgnoreCase);
        return json < 0 || html < json;
    }

    /// <summary>
    /// RFC 6750 §3 — userinfo (and other protected-resource) error responses MUST include
    /// the <c>WWW-Authenticate</c> header with a <c>Bearer</c> challenge. OpenIddict's
    /// default userinfo error response omits it (it's an authorization-server response
    /// shape, not a protected-resource one). Wire this processor AFTER
    /// <see cref="MapOAuthErrorToHttpStatus"/> on userinfo routes to attach the spec-mandated
    /// challenge whenever the body carries an <c>error</c> field.
    /// </summary>
    internal static Task AttachBearerChallengeOnError(IExchange e, CancellationToken ct)
    {
        var body = e.HasOut ? e.Out!.Body : e.In.Body;
        string? error = null;
        string? errorDescription = null;
        if (body is IDictionary<string, object?> dictN)
        {
            if (dictN.TryGetValue("error", out var errN)) error = errN as string;
            if (dictN.TryGetValue("error_description", out var dN)) errorDescription = dN as string;
        }
        else if (body is IDictionary<string, object> dictV)
        {
            if (dictV.TryGetValue("error", out var errV)) error = errV as string;
            if (dictV.TryGetValue("error_description", out var dV)) errorDescription = dV as string;
        }

        if (string.IsNullOrEmpty(error)) return Task.CompletedTask;

        // Core already chose the challenge (the DPoP scheme for a DPoP-bound token, RFC 9449 §7.1): keep it.
        // ExtractBearerToken drops a client-sent copy before the endpoint call, so this one is Core's.
        if ((e.HasOut && e.Out!.Headers.ContainsKey("WWW-Authenticate")) || e.In.Headers.ContainsKey("WWW-Authenticate"))
            return Task.CompletedTask;

        // RFC 7235 §2.1 quoted-string rules: backslash → \\, quote → \"
        var safeError = error.Replace("\\", "\\\\").Replace("\"", "\\\"");
        var challenge = $"Bearer realm=\"identity\", error=\"{safeError}\"";
        if (!string.IsNullOrEmpty(errorDescription))
        {
            var safeDesc = errorDescription.Replace("\\", "\\\\").Replace("\"", "\\\"");
            challenge += $", error_description=\"{safeDesc}\"";
        }
        // Place on In so it survives the EnsureOut step in SerializeJsonResponse.
        e.In.Headers["WWW-Authenticate"] = challenge;
        return Task.CompletedTask;
    }

    /// <summary>
    /// Serializes the response body to JSON bytes when it is a dictionary.
    /// Required because <c>HttpConsumer.WriteResponse</c> calls <c>ToString()</c>
    /// on non-byte/stream bodies, which would produce a type name for dictionaries.
    /// </summary>
    internal static Task SerializeJsonResponse(IExchange e, CancellationToken ct)
    {
        var msg = EnsureOut(e);

        // Propagate ContentType from In (EnsureOut only copies Body, not metadata).
        // Without this, an upstream HTML response (e.g. form_post) loses its content-type
        // and HttpConsumer falls back to the default application/json.
        msg.ContentType ??= e.In.ContentType;
        if (!msg.Headers.ContainsKey(HttpHeaders.ResponseContentType)
            && e.In.Headers.TryGetValue(HttpHeaders.ResponseContentType, out var rct))
        {
            msg.Headers[HttpHeaders.ResponseContentType] = rct;
        }

        if (msg.Body is IDictionary<string, object?> dict)
        {
            // Final HTTP serialization for OIDC/OAuth/DCR responses. Uses the locked
            // OAuth profile (RFC 6749 §5.1, UTF-8, ignore nulls) — bypasses the configurable
            // Route codec registry so user config cannot reshape the OAuth wire format.
            msg.Body = JsonSerializer.SerializeToUtf8Bytes(dict, IdentityWireProfiles.OAuthOptions);
            // Core-level content type keeps the value transport-agnostic for Rabbit/Kafka façades.
            msg.ContentType ??= IdentityWireProfiles.OAuthMediaType;
            msg.Headers.TryAdd(HttpHeaders.ResponseContentType, IdentityWireProfiles.OAuthMediaType);
        }

        // E5: echo the propagated correlation id on every response so the caller can
        // stitch its own log entries to ours. Stored as an exchange property by
        // PropagateCorrelationId at the head of every HTTP route.
        if (e.Properties.TryGetValue("identity:correlation-id", out var corrObj)
            && corrObj is string corr
            && !string.IsNullOrEmpty(corr))
        {
            msg.Headers.TryAdd("X-Correlation-Id", corr);
        }

        // Propagate ResponseCode from In if not already set on Out
        // (EnsureOut creates Out from In.Body only, not headers)
        if (!msg.Headers.ContainsKey(HttpHeaders.ResponseCode)
            && e.In.Headers.TryGetValue(HttpHeaders.ResponseCode, out var rc))
        {
            msg.Headers[HttpHeaders.ResponseCode] = rc;
        }

        // Propagate Set-Cookie from In if not already set on Out
        // (PipelineProcessor merges Out→In between steps, so headers set by earlier
        //  post-processors end up on In; EnsureOut doesn't copy them to new Out)
        if (!msg.Headers.ContainsKey("Set-Cookie")
            && e.In.Headers.TryGetValue("Set-Cookie", out var sc))
        {
            msg.Headers["Set-Cookie"] = sc;
        }

        // Propagate WWW-Authenticate (RFC 6750 §3) for protected-resource error responses.
        // AttachBearerChallengeOnError on the userinfo routes sets it on In; the merge
        // between processors only carries it forward, EnsureOut doesn't copy headers, so
        // we explicitly forward it here.
        if (!msg.Headers.ContainsKey("WWW-Authenticate")
            && e.In.Headers.TryGetValue("WWW-Authenticate", out var wa))
        {
            msg.Headers["WWW-Authenticate"] = wa;
        }

        // Propagate Location header for redirects (302)
        if (!msg.Headers.ContainsKey("Location")
            && e.In.Headers.TryGetValue("Location", out var loc))
        {
            msg.Headers["Location"] = loc;
        }

        // D1/D2: propagate Cache-Control so response caching directives set by
        // endpoint processors (Discovery, JWKS) reach the HTTP writer. The pipeline
        // merges Out→In between steps, so a header set on Out by an earlier .To()
        // lands on In by the time this post-processor runs; EnsureOut won't copy it.
        if (!msg.Headers.ContainsKey("Cache-Control")
            && e.In.Headers.TryGetValue("Cache-Control", out var cc))
        {
            msg.Headers["Cache-Control"] = cc;
        }

        // Z4 P2 (RFC 9449 §8): propagate DPoP-Nonce set by ApplyTokenResponseHandler so
        // that clients can adopt the rotated nonce on subsequent proofs. Same Out→In
        // merge concern as Cache-Control above.
        if (!msg.Headers.ContainsKey("DPoP-Nonce")
            && e.In.Headers.TryGetValue("DPoP-Nonce", out var dpopNonce))
        {
            msg.Headers["DPoP-Nonce"] = dpopNonce;
        }

        AttachSecurityHeaders(msg);

        return Task.CompletedTask;
    }

    /// <summary>
    /// Browser-protection baseline on every response that ends in
    /// <see cref="SerializeJsonResponse"/> — all page routes and the OAuth/OIDC protocol
    /// endpoints. The facade serves its own login / consent / MFA pages, and until now
    /// nothing forbade framing them — the consent form in an invisible frame is a textbook
    /// clickjacking target. Same set the web console's <c>SecurityHeadersMiddleware</c>
    /// emits; only the frame directive of CSP is used because the page templates rely on
    /// inline styles. Harmless on JSON and redirects, so it is applied uniformly rather than
    /// per page route — a forgotten route is exactly how such a gap reappears. Rejections
    /// that stop the pipeline before the serializer must call this themselves.
    /// </summary>
    internal static void AttachSecurityHeaders(IMessage msg)
    {
        msg.Headers.TryAdd("X-Frame-Options", "DENY");
        msg.Headers.TryAdd("Content-Security-Policy", "frame-ancestors 'none'");
        msg.Headers.TryAdd("X-Content-Type-Options", "nosniff");
        msg.Headers.TryAdd("Referrer-Policy", "strict-origin-when-cross-origin");
    }

    /// <summary>
    /// RFC 6749 §5.1/§5.2 — the token endpoint MUST send <c>Cache-Control: no-store</c> and
    /// <c>Pragma: no-cache</c> on every response so intermediaries never cache issued tokens.
    /// Wire this AFTER <see cref="SerializeJsonResponse"/> on the token endpoint (and the other
    /// token-bearing endpoints: PAR, introspection, revocation, device authorization). It is
    /// deliberately NOT applied to discovery/JWKS, which are cacheable by design.
    /// </summary>
    internal static Task AddNoStoreCacheHeaders(IExchange e, CancellationToken ct)
    {
        var msg = e.HasOut ? e.Out! : e.In;
        msg.Headers["Cache-Control"] = "no-store";
        msg.Headers["Pragma"] = "no-cache";
        return Task.CompletedTask;
    }

    /// <summary>
    /// Renders the logout confirmation page when the core answered <c>confirm_required</c>: the request
    /// carried the browser's session but neither a valid <c>id_token_hint</c> for its user nor the state of
    /// a page this server showed. The form posts that state back to <c>/connect/logout</c> together with
    /// the relying party's own parameters, so the redirect back to it still happens after confirmation.
    /// Stops the route here: the session cookie is not cleared and no redirect is performed until the
    /// End-User confirms.
    /// </summary>
    internal static Task RenderLogoutConfirmation(IExchange e, CancellationToken ct, IdentityTransportOptions opts)
    {
        if (!e.Properties.TryGetValue("logout_confirm_required", out var flag) || flag is not true)
            return Task.CompletedTask;
        if (e.In.Body is not IDictionary<string, object?> answer)
            throw new InvalidOperationException("Logout confirmation was requested without the core's answer body.");

        var fields = new StringBuilder();
        foreach (var name in new[] { "logout_state", "post_logout_redirect_uri", "state", "client_id" })
        {
            if (answer.TryGetValue(name, out var value) && value is string text && !string.IsNullOrEmpty(text))
                fields.Append($"<input type=\"hidden\" name=\"{name}\" value=\"{WebUtility.HtmlEncode(text)}\" />\n");
        }

        var card = $$"""
            <h1>Sign out</h1>
            <p>Do you want to sign out of your account?</p>
            <form method="POST" action="/connect/logout">
                {{fields}}<div class="actions">
                    <button type="submit" class="btn btn-primary">Sign out</button>
                </div>
            </form>
            """;

        var msg = new Message(IdentityPageTemplates.WrapPage("Sign out", card, opts));
        msg.Headers[HttpHeaders.ResponseContentType] = "text/html; charset=utf-8";
        msg.Headers[HttpHeaders.ResponseCode] = 200;
        AttachSecurityHeaders(msg);
        e.Out = msg;
        e.Stop();
        return Task.CompletedTask;
    }

    /// <summary>
    /// Handles post-logout redirect per OIDC RP-Initiated Logout §2.
    /// If the response contains <c>post_logout_redirect_uri</c>, validates it against
    /// registered application URIs and redirects (302) only if valid.
    /// Otherwise renders a simple "logged out" HTML page.
    /// </summary>
    /// <summary>
    /// Saves the relying party's <c>post_logout_redirect_uri</c> and <c>state</c> from the body to exchange
    /// properties before To() replaces the body. The state goes back to the RP verbatim on the redirect
    /// (RP-Initiated Logout 1.0 §3).
    /// </summary>
    internal static Task PreservePostLogoutRedirectUri(IExchange e, CancellationToken ct)
    {
        if (e.In.Body is IDictionary<string, object?> body)
        {
            if (body.TryGetValue("post_logout_redirect_uri", out var uri) && uri is string s && !string.IsNullOrEmpty(s))
                e.Properties["post_logout_redirect_uri"] = s;
            if (body.TryGetValue("state", out var stateValue) && stateValue is string state && !string.IsNullOrEmpty(state))
                e.Properties["post_logout_state"] = state;
        }
        return Task.CompletedTask;
    }

    internal static async Task HandlePostLogoutRedirect(
        IExchange e, CancellationToken ct, IdentityTransportOptions opts,
        Func<string, CancellationToken, Task<bool>>? validator)
    {
        var msg = EnsureOut(e);

        // Read redirect URI from exchange properties (preserved before To() replaced the body)
        var redirectUri = e.Properties.TryGetValue("post_logout_redirect_uri", out var uriObj)
            ? uriObj?.ToString()
            : null;

        if (!string.IsNullOrEmpty(redirectUri))
        {
            // Validate redirect URI against registered applications (open redirect protection).
            // Phase 9e: validation is now delegated to a Func passed in from the route builder
            // so this processor has zero compile-time knowledge of OpenIddict / Core types.
            // The Func is backed by BrokeredPostLogoutRedirectValidator (direct-vm broker call)
            // in .tpkg mode, or by a direct OpenIddict adapter in test-fixture mode.
            var isValid = false;
            if (validator is not null)
                isValid = await validator(redirectUri, ct).ConfigureAwait(false);

            if (isValid)
            {
                // RP-Initiated Logout 1.0 §3: the RP's state is returned as a query parameter, unchanged.
                var location = redirectUri;
                if (e.Properties.TryGetValue("post_logout_state", out var stateObj) && stateObj is string state && state.Length > 0)
                    location += (redirectUri.Contains('?') ? "&" : "?") + "state=" + Uri.EscapeDataString(state);

                msg.Headers[HttpHeaders.ResponseCode] = 302;
                msg.Headers["Location"] = location;
                return;
            }
            // Invalid or unregistered URI — fall through to "signed out" page
        }

        // No redirect — render a "signed out" page using shared template
        var cardContent = "<h1>Signed Out</h1><p>You have been signed out successfully.</p>";
        msg.Body = IdentityPageTemplates.WrapPage("Signed Out", cardContent, opts);
        msg.Headers[HttpHeaders.ResponseContentType] = "text/html; charset=utf-8";
        msg.Headers[HttpHeaders.ResponseCode] = 200;
    }

    /// <summary>
    /// Ensures <see cref="IExchange.Out"/> exists, creating it from the In body if needed.
    /// Post-processors should always write to Out (response), not mutate In (request).
    /// </summary>
    private static IMessage EnsureOut(IExchange e)
    {
        if (e.HasOut) return e.Out!;
        e.Out = new Message(e.In.Body);
        return e.Out;
    }

    /// <summary>
    /// Post-processor for the management API controller route.
    /// Inspects the serialized JSON response body for an <c>"error"</c> field
    /// and maps it to the appropriate HTTP status code.
    /// Must be chained AFTER <c>.RedbHttpController()</c> which sets status 200.
    /// The pipeline merges controller Out→In before this step, so body is on <c>e.In.Body</c>.
    /// </summary>
    internal static Task MapManagementErrorToHttpStatus(IExchange e, CancellationToken ct)
    {
        if (e.In.Body is not byte[] json || json.Length == 0)
            return Task.CompletedTask;

        // The dispatcher (or Core, through the controller) already said which error this is: leave it.
        // The table below is for controller error documents that arrived wrapped in a 200.
        if (ManagementErrorCodes.DecidedErrorStatus(e.In) is not null)
            return Task.CompletedTask;

        try
        {
            var reader = new Utf8JsonReader(json);

            // Only inspect root-level JSON objects (arrays = list responses, skip them)
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                return Task.CompletedTask;

            string? error = null;

            while (reader.Read())
            {
                // Only check top-level properties (depth 1 = directly inside root object)
                if (reader.CurrentDepth == 1
                    && reader.TokenType == JsonTokenType.PropertyName
                    && reader.ValueTextEquals("error"u8))
                {
                    if (reader.Read() && reader.TokenType == JsonTokenType.String)
                        error = reader.GetString();
                    break;
                }

                // Skip nested structures entirely
                if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    reader.Skip();
            }

            if (error is null) return Task.CompletedTask;

            // The table moved to redb.Identity.Management when a second transport needed the same
            // verdicts: the package that owns the controllers owns what their error codes mean, and one
            // table cannot drift from itself.
            var statusCode = ManagementErrorCodes.ToStatusCode(error);

            // Create Out to override the pipeline's restored lastOut (which has status 200).
            // Body is already serialized byte[] JSON from the controller dispatcher.
            e.Out = new Message(e.In.Body);
            e.Out.Headers[HttpHeaders.ResponseCode] = statusCode;
            e.Out.Headers[HttpHeaders.ResponseContentType] = "application/json";
        }
        catch (JsonException)
        {
            // Not valid JSON — skip status mapping
        }

        return Task.CompletedTask;
    }
}
