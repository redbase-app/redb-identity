using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AwesomeAssertions;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.FullStack;

/// <summary>
/// The federation providers stored through the management API are a catalogue: sign-in, discovery and the
/// public provider list use only the providers of the configuration. The management processor, its controller,
/// the README and the console's Federation page say so; this test holds them to it. A change that makes stored
/// providers live must change this test and those texts together.
/// </summary>
[Collection("ProductionHttp")]
public class FederationProviderRuntimeTests
{
    private const string Path = "/api/v1/identity/federation-providers";

    private readonly ProductionHttpFixture _fx;

    public FederationProviderRuntimeTests(ProductionHttpFixture fx) => _fx = fx;

    [Fact]
    public async Task A_provider_stored_through_the_api_is_not_offered_for_sign_in()
    {
        var providerId = "api-" + Guid.NewGuid().ToString("N")[..12];
        using (var create = new HttpRequestMessage(HttpMethod.Post, Path))
        {
            create.Content = JsonContent.Create(new
            {
                providerId,
                kind = "oidc",
                displayName = "Stored through the API",
                authority = "https://idp.example.test/",
                clientId = "api-client",
                clientSecret = "api-secret",
                enabled = true,
            });
            create.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _fx.ManagementToken);
            using var created = await _fx.Http.SendAsync(create);
            ((int)created.StatusCode).Should().BeInRange(200, 299, await created.Content.ReadAsStringAsync());
        }

        using var discovery = await _fx.Http.GetAsync("/.well-known/openid-configuration");
        var document = JsonDocument.Parse(await discovery.Content.ReadAsStringAsync()).RootElement;
        var ids = document.GetProperty("federation_providers").EnumerateArray()
            .Select(p => p.GetProperty("id").GetString())
            .ToList();
        ids.Should().Contain(ProductionHttpFixture.FederationProviderId, "the configured provider is listed");
        ids.Should().NotContain(providerId, "a stored provider is not a sign-in provider");

        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        using var challenge = await http.GetAsync(new Uri(new Uri(_fx.BaseUrl), $"/connect/external-login?provider={providerId}"));
        var answer = await challenge.Content.ReadAsStringAsync();
        challenge.StatusCode.Should().Be(HttpStatusCode.BadRequest, answer);
        answer.Should().Contain("Unknown federation provider");
    }
}
