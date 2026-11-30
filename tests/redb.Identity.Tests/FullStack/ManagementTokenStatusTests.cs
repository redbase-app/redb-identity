using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AwesomeAssertions;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.FullStack;

/// <summary>
/// The management API accepts an access token only while its stored entry is valid: a token revoked at the
/// revocation endpoint, or one whose client was deleted, is answered 401 from then on.
/// </summary>
[Collection("ProductionHttp")]
public class ManagementTokenStatusTests
{
    private const string Secret = "status-secret-value-1234";

    private readonly ProductionHttpFixture _fx;

    public ManagementTokenStatusTests(ProductionHttpFixture fx) => _fx = fx;

    private async Task<(string ClientId, string Id)> CreateClientAsync()
    {
        var clientId = "status-" + Guid.NewGuid().ToString("N")[..12];
        using var create = new HttpRequestMessage(HttpMethod.Post, "/api/v1/identity/applications")
        {
            Content = JsonContent.Create(new
            {
                clientId,
                clientSecret = Secret,
                clientType = "confidential",
                displayName = "Token status",
                permissions = new[] { "ept:token", "ept:revocation", "gt:client_credentials", "scp:identity:read" },
            }),
        };
        create.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _fx.ManagementToken);
        using var created = await _fx.Http.SendAsync(create);
        var body = await created.Content.ReadAsStringAsync();
        ((int)created.StatusCode).Should().BeInRange(200, 299, body);
        return (clientId, JsonDocument.Parse(body).RootElement.GetProperty("id").GetString()!);
    }

    private async Task<string> TokenAsync(string clientId)
    {
        using var response = await _fx.Http.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = Secret,
            ["scope"] = "identity:read",
        }));
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, body);
        return JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString()!;
    }

    private async Task<HttpStatusCode> ListApplicationsAsync(string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/identity/applications?offset=0&count=1");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _fx.Http.SendAsync(request);
        return response.StatusCode;
    }

    [Fact]
    public async Task A_revoked_access_token_is_refused_by_the_management_api()
    {
        var (clientId, _) = await CreateClientAsync();
        var token = await TokenAsync(clientId);
        (await ListApplicationsAsync(token)).Should().Be(HttpStatusCode.OK);

        using var revoke = await _fx.Http.PostAsync("/connect/revocation", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = token,
            ["token_type_hint"] = "access_token",
            ["client_id"] = clientId,
            ["client_secret"] = Secret,
        }));
        revoke.StatusCode.Should().Be(HttpStatusCode.OK, await revoke.Content.ReadAsStringAsync());

        (await ListApplicationsAsync(token)).Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task A_token_of_a_deleted_client_is_refused_by_the_management_api()
    {
        var (clientId, id) = await CreateClientAsync();
        var token = await TokenAsync(clientId);
        (await ListApplicationsAsync(token)).Should().Be(HttpStatusCode.OK);

        using var delete = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/identity/applications/{id}");
        delete.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _fx.ManagementToken);
        using var deleted = await _fx.Http.SendAsync(delete);
        ((int)deleted.StatusCode).Should().BeInRange(200, 299, await deleted.Content.ReadAsStringAsync());

        (await ListApplicationsAsync(token)).Should().Be(HttpStatusCode.Unauthorized);
    }
}
