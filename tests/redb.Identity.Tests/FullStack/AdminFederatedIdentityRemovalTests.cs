using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AwesomeAssertions;
using redb.Core.Models.Entities;
using redb.Core.Query;
using redb.Identity.Core.Models;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.FullStack;

/// <summary>
/// DELETE /api/v1/identity/users/{id}/federated-identities/{providerId}: an administrator removes a user's link to an
/// external identity, the way the owner's own unlink does (link record and the stored external id on the profile).
/// Every link of that provider goes. A user-write scope is required; a read scope is refused.
/// </summary>
[Collection("ProductionHttp")]
public class AdminFederatedIdentityRemovalTests
{
    private const string Users = "/api/v1/identity/users";
    private readonly ProductionHttpFixture _fx;

    public AdminFederatedIdentityRemovalTests(ProductionHttpFixture fx) => _fx = fx;

    [Fact]
    public async Task Removes_every_link_of_the_provider_and_the_stored_external_id()
    {
        var userId = await CreateUserAsync();
        var provider = "adm-prov-" + Guid.NewGuid().ToString("N")[..8];
        var other = "adm-keep-" + Guid.NewGuid().ToString("N")[..8];
        await LinkAsync(userId, provider, "sub-a-" + Guid.NewGuid().ToString("N"));
        await LinkAsync(userId, provider, "sub-b-" + Guid.NewGuid().ToString("N"));
        await LinkAsync(userId, other, "sub-c-" + Guid.NewGuid().ToString("N"));

        var (status, body) = await SendAsync(_fx.ManagementToken, HttpMethod.Delete,
            $"{Users}/{userId}/federated-identities/{provider}");

        status.Should().Be(HttpStatusCode.OK, body);
        body.Should().Be($$"""{"unlinked":true,"providerId":"{{provider}}"}""");

        var links = await LinksAsync(userId);
        links.Select(l => l.Props.ProviderId).Should().Equal(other);
        var stored = await StoredAsync(userId);
        stored.Keys.Should().Equal(other);
    }

    [Fact]
    public async Task Removes_a_stored_external_id_that_has_no_link_record()
    {
        var userId = await CreateUserAsync();
        var provider = "adm-old-" + Guid.NewGuid().ToString("N")[..8];
        await _fx.UseRedbAsync(async redb =>
        {
            var props = await redb.Query<UserProps>().WhereRedb(o => o.Key == userId).FirstOrDefaultAsync();
            props!.Props.ExternalIdentities ??= new Dictionary<string, ExternalIdentity>();
            props.Props.ExternalIdentities[provider] = new ExternalIdentity { Sub = "old-sub", LinkedAt = DateTimeOffset.UtcNow };
            await redb.SaveAsync(props);
        });

        var (status, body) = await SendAsync(_fx.ManagementToken, HttpMethod.Delete,
            $"{Users}/{userId}/federated-identities/{provider}");

        status.Should().Be(HttpStatusCode.OK, body);
        (await StoredAsync(userId)).Should().NotContainKey(provider);
    }

    [Fact]
    public async Task A_user_without_that_link_or_a_missing_user_is_not_found()
    {
        var userId = await CreateUserAsync();

        var (status, body) = await SendAsync(_fx.ManagementToken, HttpMethod.Delete,
            $"{Users}/{userId}/federated-identities/no-such-provider");
        status.Should().Be(HttpStatusCode.NotFound, body);

        var (missingStatus, missingBody) = await SendAsync(_fx.ManagementToken, HttpMethod.Delete,
            $"{Users}/987654321/federated-identities/no-such-provider");
        missingStatus.Should().Be(HttpStatusCode.NotFound, missingBody);
    }

    [Fact]
    public async Task A_users_read_token_is_refused_and_a_users_write_token_is_enough()
    {
        var userId = await CreateUserAsync();
        var provider = "adm-scope-" + Guid.NewGuid().ToString("N")[..8];
        await LinkAsync(userId, provider, "sub-" + Guid.NewGuid().ToString("N"));

        var read = await GranularTokenAsync("identity:users:read");
        var (readStatus, _) = await SendAsync(read, HttpMethod.Delete, $"{Users}/{userId}/federated-identities/{provider}");
        readStatus.Should().Be(HttpStatusCode.Forbidden);
        (await LinksAsync(userId)).Should().ContainSingle();

        var write = await GranularTokenAsync("identity:users:write");
        var (writeStatus, writeBody) = await SendAsync(write, HttpMethod.Delete, $"{Users}/{userId}/federated-identities/{provider}");
        writeStatus.Should().Be(HttpStatusCode.OK, writeBody);
        (await LinksAsync(userId)).Should().BeEmpty();
    }

    [Fact]
    public async Task The_removal_is_audited_as_an_unlink_by_an_administrator()
    {
        var userId = await CreateUserAsync();
        var provider = "adm-audit-" + Guid.NewGuid().ToString("N")[..8];
        await LinkAsync(userId, provider, "sub-" + Guid.NewGuid().ToString("N"));

        var (status, body) = await SendAsync(_fx.ManagementToken, HttpMethod.Delete,
            $"{Users}/{userId}/federated-identities/{provider}");
        status.Should().Be(HttpStatusCode.OK, body);

        var message = await WaitForAsync(m =>
            Equals(m.Headers.GetValueOrDefault("event_type"), "FederatedIdentityUnlinked")
            && (m.Headers.GetValueOrDefault("details")?.ToString() ?? "").Contains(provider));
        var details = message.Headers["details"]!.ToString()!;
        details.Should().Contain("\"SelfService\":false");
        details.Should().Contain("\"UserId\":" + userId);
    }

    private async Task LinkAsync(long userId, string provider, string sub)
    {
        await _fx.UseRedbAsync(async redb =>
        {
            var linkKey = FederatedIdentityProps.MakeLinkKey(provider, sub);
            var link = new RedbObject<FederatedIdentityProps>(new FederatedIdentityProps
            {
                ProviderId = provider,
                ExternalSub = sub,
                LinkKey = linkKey,
                LinkedAt = DateTimeOffset.UtcNow,
            })
            {
                name = linkKey,
                key = userId
            };
            await redb.SaveAsync(link);

            var props = await redb.Query<UserProps>().WhereRedb(o => o.Key == userId).FirstOrDefaultAsync();
            props!.Props.ExternalIdentities ??= new Dictionary<string, ExternalIdentity>();
            props.Props.ExternalIdentities[provider] = new ExternalIdentity { Sub = sub, LinkedAt = DateTimeOffset.UtcNow };
            await redb.SaveAsync(props);
        });
    }

    private Task<List<RedbObject<FederatedIdentityProps>>> LinksAsync(long userId) =>
        _fx.UseRedbAsync(redb => redb.Query<FederatedIdentityProps>().WhereRedb(o => o.Key == userId).ToListAsync());

    private Task<Dictionary<string, ExternalIdentity>> StoredAsync(long userId) =>
        _fx.UseRedbAsync(async redb =>
        {
            var props = await redb.Query<UserProps>().WhereRedb(o => o.Key == userId).FirstOrDefaultAsync();
            return props?.Props.ExternalIdentities ?? new Dictionary<string, ExternalIdentity>();
        });

    private async Task<long> CreateUserAsync()
    {
        var login = "admunl-" + Guid.NewGuid().ToString("N")[..10];
        var (status, body) = await SendAsync(_fx.ManagementToken, HttpMethod.Post, Users,
            new { login, password = "Str0ng!Passw0rd", displayName = login });
        status.Should().Be(HttpStatusCode.OK, body);
        return JsonDocument.Parse(body).RootElement.GetProperty("id").GetInt64();
    }

    private async Task<(HttpStatusCode Status, string Body)> SendAsync(
        string token, HttpMethod method, string path, object? content = null)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (content is not null) request.Content = JsonContent.Create(content);
        using var response = await _fx.Http.SendAsync(request);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    /// <summary>A client_credentials token of a fresh client allowed exactly <paramref name="scope"/>.</summary>
    private async Task<string> GranularTokenAsync(string scope)
    {
        var clientId = "unl-scope-" + Guid.NewGuid().ToString("N")[..10];
        const string clientSecret = "unl-scope-client-secret-1234";
        var (status, body) = await SendAsync(_fx.ManagementToken, HttpMethod.Post, "/api/v1/identity/applications", new
        {
            clientId,
            clientSecret,
            displayName = clientId,
            permissions = new[] { "ept:token", "gt:client_credentials", "scp:" + scope },
        });
        status.Should().Be(HttpStatusCode.OK, body);

        var response = await _fx.Http.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["scope"] = scope,
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
        }));
        var text = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, text);
        return JsonDocument.Parse(text).RootElement.GetProperty("access_token").GetString()!;
    }

    private async Task<(Dictionary<string, object?> Headers, string Body)> WaitForAsync(
        Func<(Dictionary<string, object?> Headers, string Body), bool> match)
    {
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (DateTime.UtcNow < deadline)
        {
            await _fx.DeliverOutboxAsync();
            foreach (var m in _fx.AuditTargetMessages)
                if (match(m))
                    return m;
            await Task.Delay(100);
        }
        throw new TimeoutException("the audit target did not receive the expected event");
    }
}
