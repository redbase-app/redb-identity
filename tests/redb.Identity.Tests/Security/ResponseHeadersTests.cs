using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.Security;

/// <summary>
/// A response of the HTTP facade carries only the headers the facade sets on purpose: no client credential, no
/// bearer token, no session value of the request, whatever the endpoint and whatever its answer.
/// </summary>
[Collection("ProductionHttp")]
public sealed class ResponseHeadersTests
{
    // What an answer of the facade may carry: the headers the HTTP server writes itself, and the ones the facade,
    // Core and the management controllers set on purpose. Kept here, apart from the facade's own list, so the test
    // states the rule instead of repeating the implementation.
    private static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        "Date", "Server", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive",
        "Location", "Set-Cookie", "Content-Type", "Content-Disposition", "Cache-Control", "Pragma", "Vary", "ETag",
        "WWW-Authenticate", "Retry-After", "DPoP-Nonce", "Idempotency-Replayed", "X-Correlation-Id",
        "X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy", "Referrer-Policy",
    };

    private readonly ProductionHttpFixture _fx;

    public ResponseHeadersTests(ProductionHttpFixture fx) => _fx = fx;

    [Theory]
    [InlineData("/connect/token", "grant_type=client_credentials&scope=openid")]
    [InlineData("/connect/token", "grant_type=client_credentials&scope=openid", "WRONG-SECRET-123")]
    [InlineData("/connect/introspect", "token=not-a-token")]
    [InlineData("/connect/revocation", "token=not-a-token")]
    [InlineData("/connect/par", "response_type=code&redirect_uri=http%3A%2F%2Flocalhost%2Fcallback&scope=openid")]
    [InlineData("/connect/deviceauthorization", "scope=openid")]
    public async Task A_client_endpoint_answers_without_the_client_credentials(string path, string form, string? secret = null)
    {
        secret ??= ProductionHttpFixture.TestClientSecret;
        using var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ProductionHttpFixture.TestClientId}:{secret}")));

        using var response = await _fx.Http.SendAsync(request);

        var headers = AllHeaders(response);
        headers.Keys.Should().NotContain(["client_id", "client_secret"], "{0} answered {1}", path, response.StatusCode);
        headers.Values.SelectMany(v => v).Should().NotContain(v => v.Contains(secret), "no header may repeat the secret");
        OnlyFacadeHeaders(headers, path);
    }

    [Fact]
    public async Task A_token_answer_keeps_its_cache_headers()
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new StringContent("grant_type=client_credentials&scope=openid", Encoding.UTF8,
                "application/x-www-form-urlencoded"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(
            Encoding.UTF8.GetBytes($"{ProductionHttpFixture.TestClientId}:{ProductionHttpFixture.TestClientSecret}")));

        using var response = await _fx.Http.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        response.Headers.Pragma.ToString().Should().Be("no-cache");
    }

    [Fact]
    public async Task The_recovery_code_file_keeps_its_cache_headers()
    {
        var token = await AccountTokenAsync();
        var setup = await SendJsonAsync(token, HttpMethod.Post, "/api/v1/identity/me/mfa/setup", new { method = "totp" });
        var secret = setup.GetProperty("secret_base32").GetString()!;
        await SendJsonAsync(token, HttpMethod.Post, "/api/v1/identity/me/mfa/confirm", new
        {
            method = "totp",
            code = new OtpNet.Totp(OtpNet.Base32Encoding.ToBytes(secret)).ComputeTotp(),
            setup_token = setup.GetProperty("setup_token").GetString(),
        });

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/identity/me/mfa/recovery-codes/download");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _fx.Http.SendAsync(request);

        var text = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, text);
        var received = string.Join("; ", AllHeaders(response).Select(h => h.Key + ": " + string.Join(",", h.Value)));
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        response.Headers.Pragma.ToString().Should().Be("no-cache", "the download answered with {0}", received);
        OnlyFacadeHeaders(AllHeaders(response), "the recovery code download");
    }

    [Fact]
    public async Task Userinfo_answers_without_the_bearer_token()
    {
        const string token = "not-a-real-access-token";
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var response = await _fx.Http.SendAsync(request);

        var headers = AllHeaders(response);
        headers.Keys.Should().NotContain("access_token");
        headers.Where(h => !h.Key.Equals("WWW-Authenticate", StringComparison.OrdinalIgnoreCase))
            .SelectMany(h => h.Value).Should().NotContain(v => v.Contains(token));
        OnlyFacadeHeaders(headers, "/connect/userinfo");
    }

    [Fact]
    public async Task Logout_with_a_session_answers_without_the_session_values()
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        using var client = new HttpClient(handler) { BaseAddress = new Uri(_fx.BaseUrl) };
        var cookie = await LoginCookieAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/logout");
        request.Headers.Add("Cookie", cookie);
        using var response = await client.SendAsync(request);

        var headers = AllHeaders(response);
        headers.Keys.Should().NotContain(["session_user_id", "session_username", "session_id"],
            "logout answered {0}", response.StatusCode);
        headers.Values.SelectMany(v => v).Should().NotContain(ProductionHttpFixture.TestUsername);
        OnlyFacadeHeaders(headers, "/connect/logout");
    }

    [Fact]
    public async Task Every_answer_carries_only_the_headers_the_facade_sets()
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        using var client = new HttpClient(handler) { BaseAddress = new Uri(_fx.BaseUrl) };
        var cookie = await LoginCookieAsync(client);

        var requests = new List<HttpRequestMessage>
        {
            new(HttpMethod.Get, "/.well-known/openid-configuration"),
            new(HttpMethod.Get, "/.well-known/jwks"),
            new(HttpMethod.Get, "/login"),
            new(HttpMethod.Get, "/connect/authorize?client_id=" + ProductionHttpFixture.TestPublicClientId
                                + "&response_type=code&scope=openid&redirect_uri=http%3A%2F%2Flocalhost%2Fcallback"),
            new(HttpMethod.Get, "/api/v1/identity/scopes"),
        };
        var withCookie = new HttpRequestMessage(HttpMethod.Get, "/connect/authorize?client_id="
            + ProductionHttpFixture.TestPublicClientId + "&response_type=code&scope=openid"
            + "&redirect_uri=http%3A%2F%2Flocalhost%2Fcallback&code_challenge_method=S256"
            + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        withCookie.Headers.Add("Cookie", cookie);
        requests.Add(withCookie);
        var management = new HttpRequestMessage(HttpMethod.Get, "/api/v1/identity/scopes");
        management.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _fx.ManagementToken);
        requests.Add(management);

        foreach (var request in requests)
        {
            // Headers a client may send that are names the server keeps internally: none may come back.
            request.Headers.TryAddWithoutValidation("session_user_id", "1");
            request.Headers.TryAddWithoutValidation("client_secret", "planted");
            using (request)
            using (var response = await client.SendAsync(request))
                OnlyFacadeHeaders(AllHeaders(response), request.RequestUri!.ToString());
        }
    }

    private static void OnlyFacadeHeaders(Dictionary<string, IEnumerable<string>> headers, string what)
    {
        var unexpected = headers.Keys
            .Where(name => !Allowed.Contains(name))
            .ToList();
        unexpected.Should().BeEmpty("{0} may answer only with the headers the facade sets", what);
    }

    private static Dictionary<string, IEnumerable<string>> AllHeaders(HttpResponseMessage response)
    {
        var all = new Dictionary<string, IEnumerable<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in response.Headers) all[name] = values;
        foreach (var (name, values) in response.Content.Headers) all[name] = values;
        return all;
    }

    // A fresh user and a client of this test that may ask for identity:account with the password grant.
    private async Task<string> AccountTokenAsync()
    {
        var login = "hdr-" + Guid.NewGuid().ToString("N")[..10];
        const string password = "Str0ng!Passw0rd";
        await SendJsonAsync(_fx.ManagementToken, HttpMethod.Post, "/api/v1/identity/users",
            new { login, password, displayName = login });
        var clientId = login + "-client";
        const string clientSecret = "hdr-client-secret-1234";
        await SendJsonAsync(_fx.ManagementToken, HttpMethod.Post, "/api/v1/identity/applications", new
        {
            clientId,
            clientSecret,
            displayName = clientId,
            permissions = new[] { "ept:token", "gt:password", "scp:openid", "scp:identity:account" },
        });

        using var response = await _fx.Http.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["username"] = login,
            ["password"] = password,
            ["scope"] = "openid identity:account",
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
        }));
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, body);
        return JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString()!;
    }

    private async Task<JsonElement> SendJsonAsync(string token, HttpMethod method, string path, object content)
    {
        using var request = new HttpRequestMessage(method, path) { Content = JsonContent.Create(content) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _fx.Http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, $"{method} {path}: {body}");
        return JsonDocument.Parse(body).RootElement.Clone();
    }

    private static async Task<string> LoginCookieAsync(HttpClient client)
    {
        using var login = await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = ProductionHttpFixture.TestUsername,
            ["password"] = ProductionHttpFixture.TestPassword,
        }));
        login.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.Found);
        var session = login.Headers.GetValues("Set-Cookie")
            .Single(c => c.Contains("redb.identity.session="));
        return session.Split(';')[0];
    }
}
