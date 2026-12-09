using System.Net;
using System.Text.Json;
using AwesomeAssertions;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.FullStack;

/// <summary>
/// Every endpoint the discovery document names must answer on the path it names. A client takes its
/// addresses from discovery (RFC 8414 §3, OIDC Discovery 1.0 §4), so a path that only the document knows
/// is a client that fails on its first call while every hand-written test, which knows the real path,
/// stays green. These tests read the live document over the HTTP facade and call each address as given.
/// </summary>
[Collection("ProductionHttp")]
public class DiscoveryAdvertisedEndpointsTests
{
    private readonly ProductionHttpFixture _fx;

    public DiscoveryAdvertisedEndpointsTests(ProductionHttpFixture fx) => _fx = fx;

    public static TheoryData<string, string> AdvertisedEndpoints => new()
    {
        { "authorization_endpoint", "GET" },
        { "token_endpoint", "POST" },
        { "userinfo_endpoint", "GET" },
        { "introspection_endpoint", "POST" },
        { "revocation_endpoint", "POST" },
        { "end_session_endpoint", "GET" },
        { "device_authorization_endpoint", "POST" },
        { "pushed_authorization_request_endpoint", "POST" },
        { "jwks_uri", "GET" },
    };

    [Theory]
    [MemberData(nameof(AdvertisedEndpoints))]
    public async Task Advertised_endpoint_answers_on_the_advertised_path(string member, string method)
    {
        var document = await ReadDiscoveryAsync();
        document.TryGetProperty(member, out var value).Should().BeTrue("the fixture enables the feature behind {0}", member);
        var address = new Uri(value.GetString()!, UriKind.Absolute);

        using var request = new HttpRequestMessage(new HttpMethod(method), address);
        if (method == "POST")
            request.Content = new FormUrlEncodedContent(new Dictionary<string, string>());
        using var response = await _fx.Http.SendAsync(request);

        // The request is deliberately empty: an OAuth error (400 / 401) or a page proves the endpoint is
        // there. Only "no such route" and "no such method" mean the document points nowhere.
        response.StatusCode.Should().NotBe(HttpStatusCode.NotFound,
            "{0} = {1} must reach an endpoint", member, address);
        response.StatusCode.Should().NotBe(HttpStatusCode.MethodNotAllowed,
            "{0} = {1} must accept {2}", member, address, method);
    }

    [Fact]
    public async Task Federation_provider_sign_in_address_in_discovery_starts_the_challenge()
    {
        var document = await ReadDiscoveryAsync();
        document.TryGetProperty("federation_providers", out var providers).Should().BeTrue(
            "the fixture configures one federation provider");
        var provider = providers.EnumerateArray()
            .Single(p => p.GetProperty("id").GetString() == ProductionHttpFixture.FederationProviderId);
        var address = new Uri(provider.GetProperty("authorization_endpoint").GetString()!, UriKind.Absolute);

        // Not following redirects: the challenge answers with a redirect to the external provider, which is
        // the proof that the address reached it.
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        using var response = await http.GetAsync(address);

        response.StatusCode.Should().Be(HttpStatusCode.Redirect,
            "authorization_endpoint = {0} must start the federation challenge", address);
        response.Headers.Location.Should().NotBeNull();
    }

    [Fact]
    public async Task A_token_revoked_through_the_revocation_endpoint_of_the_real_discovery_document_is_not_active()
    {
        var accessToken = await ClientCredentialsTokenAsync();
        (await IsActiveAsync(accessToken)).Should().BeTrue("a fresh token is active before the revocation");

        var document = await ReadDiscoveryAsync();
        var address = new Uri(document.GetProperty("revocation_endpoint").GetString()!, UriKind.Absolute);
        using var revoke = await _fx.Http.PostAsync(address, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken,
            ["token_type_hint"] = "access_token",
            ["client_id"] = ProductionHttpFixture.TestClientId,
            ["client_secret"] = ProductionHttpFixture.TestClientSecret,
        }));
        revoke.StatusCode.Should().Be(HttpStatusCode.OK, await revoke.Content.ReadAsStringAsync());

        (await IsActiveAsync(accessToken)).Should().BeFalse("the token was revoked through the address discovery gave");
    }

    /// <summary>
    /// Introspection as the issuing client. A revoked token is answered either 200 with active=false or
    /// with a rejection; both mean "not active", as <see cref="FullStackProtocolTests"/> reads it.
    /// </summary>
    private async Task<bool> IsActiveAsync(string token)
    {
        using var response = await _fx.Http.PostAsync("/connect/introspect", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["token"] = token,
                ["client_id"] = ProductionHttpFixture.TestClientId,
                ["client_secret"] = ProductionHttpFixture.TestClientSecret,
            }));
        if (response.StatusCode != HttpStatusCode.OK)
            return false;
        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        return json.TryGetProperty("active", out var active) && active.GetBoolean();
    }

    private async Task<JsonElement> ReadDiscoveryAsync()
    {
        using var response = await _fx.Http.GetAsync("/.well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    private async Task<string> ClientCredentialsTokenAsync()
    {
        using var response = await _fx.Http.PostAsync("/connect/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = ProductionHttpFixture.TestClientId,
                ["client_secret"] = ProductionHttpFixture.TestClientSecret,
            }));
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, body);
        return JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString()!;
    }
}
