using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using redb.Core.Models.Entities;
using redb.Identity.Contracts.Scim;
using redb.Identity.Core.Models;
using redb.Identity.Core.Module;
using redb.Identity.Core.Services;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.FullStack;

/// <summary>
/// A group name is unique across the whole tree, compared without case, surrounding whitespace or
/// Unicode form: the groups claim, the scope gates and the LDAP and SCIM mappings name a group by it.
/// </summary>
[Collection("ProductionHttp")]
public class GroupNameUniquenessTests
{
    private readonly ProductionHttpFixture _fx;

    public GroupNameUniquenessTests(ProductionHttpFixture fx) => _fx = fx;

    private static string NewName() => "Unique-" + Guid.NewGuid().ToString("N")[..12];

    [Fact]
    public async Task ASecondGroupWithTheSameNameInAnotherCase_IsRefused409()
    {
        var name = NewName();
        await CreateAsync(name);

        using var second = await SendAsync(HttpMethod.Post, "/api/v1/identity/groups", new { name = "  " + name.ToLowerInvariant() + " " });
        ((int)second.StatusCode).Should().Be(409, await second.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task AChildGroupWithATakenName_IsRefused409()
    {
        var name = NewName();
        var parent = await CreateAsync(NewName());
        await CreateAsync(name);

        using var child = await SendAsync(HttpMethod.Post, $"/api/v1/identity/groups/{parent}/children", new { name = name.ToUpperInvariant() });
        ((int)child.StatusCode).Should().Be(409, await child.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task RenamingAGroupToATakenName_IsRefused409_AndTheGroupKeepsItsName()
    {
        var taken = NewName();
        await CreateAsync(taken);
        var own = NewName();
        var id = await CreateAsync(own);

        using var rename = await SendAsync(HttpMethod.Put, $"/api/v1/identity/groups/{id}", new { name = taken.ToUpperInvariant() });
        ((int)rename.StatusCode).Should().Be(409, await rename.Content.ReadAsStringAsync());

        using var read = await SendAsync(HttpMethod.Get, $"/api/v1/identity/groups/{id}", null);
        JsonDocument.Parse(await read.Content.ReadAsStringAsync()).RootElement.GetProperty("name").GetString().Should().Be(own);
    }

    [Fact]
    public async Task ADeletedGroupsName_CanBeTakenAgain()
    {
        var name = NewName();
        var id = await CreateAsync(name);
        using var delete = await SendAsync(HttpMethod.Delete, $"/api/v1/identity/groups/{id}", null);
        ((int)delete.StatusCode).Should().Be(200, await delete.Content.ReadAsStringAsync());

        await CreateAsync(name);
    }

    [Fact]
    public async Task AScimGroupWithATakenDisplayName_IsAScimUniquenessError()
    {
        var name = NewName();
        await CreateAsync(name);

        var request = new HttpRequestMessage(HttpMethod.Post, "/scim/v2/Groups")
        {
            Content = new StringContent(JsonSerializer.Serialize(new ScimGroup { DisplayName = name.ToLowerInvariant() }),
                Encoding.UTF8, ScimConstants.MediaType),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _fx.ScimToken);
        using var response = await _fx.Http.SendAsync(request);
        var answer = await response.Content.ReadAsStringAsync();

        ((int)response.StatusCode).Should().Be(409, answer);
        JsonDocument.Parse(answer).RootElement.GetProperty("scimType").GetString().Should().Be("uniqueness");
    }

    [Fact]
    public async Task GroupsFromBeforeNamesWereUnique_GetTheirKeyAtStart_OldestFirst_AndADuplicateAfterItsRename()
    {
        // Two groups as an older version left them: the same name in two spellings, no key.
        var name = NewName();
        var (olderId, newerId) = await _fx.UseRedbAsync(async redb =>
        {
            var older = new RedbObject<GroupProps>(new GroupProps()) { name = name };
            var newer = new RedbObject<GroupProps>(new GroupProps()) { name = name.ToUpperInvariant() };
            var o = await redb.SaveAsync(older);
            var n = await redb.SaveAsync(newer);
            return (o, n);
        });

        // The query UPGRADING.md gives operators finds the pair (PostgreSQL form; the test database is either).
        if (TestRedbSetup.SelectedProvider == TestRedbSetup.Provider.Postgres)
        {
            var listed = await _fx.UseRedbAsync(redb => redb.Context.QueryScalarListAsync<long>(
                """
                SELECT o._id
                FROM _objects o JOIN _schemes s ON s._id = o._id_scheme
                WHERE s._name = 'redb.Identity.Core.Models.GroupProps'
                  AND lower(btrim(o._name)) IN (
                    SELECT lower(btrim(o2._name))
                    FROM _objects o2 JOIN _schemes s2 ON s2._id = o2._id_scheme
                    WHERE s2._name = 'redb.Identity.Core.Models.GroupProps'
                    GROUP BY lower(btrim(o2._name)) HAVING count(*) > 1)
                ORDER BY lower(btrim(o._name)), o._id
                """));
            listed.Should().Contain(new[] { olderId, newerId });
        }

        var conflicts = await _fx.UseRedbAsync(redb =>
            GroupNameKeyListener.RunAsync(redb, new GroupService(redb), NullLogger.Instance, CancellationToken.None));
        conflicts.Should().BeGreaterThanOrEqualTo(1);

        await _fx.UseRedbAsync(async redb =>
        {
            (await redb.LoadAsync<GroupProps>(olderId))!.ValueUnique.Should().Be(GroupNames.Key(name), "the oldest keeps the name");
            (await redb.LoadAsync<GroupProps>(newerId))!.ValueUnique.Should().BeNull("its name is taken");
        });

        // The operator renames the newer one; the next start gives it its key.
        var renamed = NewName();
        await _fx.UseRedbAsync(async redb =>
        {
            var newer = (await redb.LoadAsync<GroupProps>(newerId))!;
            newer.name = renamed;
            await redb.SaveAsync(newer);
        });
        await _fx.UseRedbAsync(redb =>
            GroupNameKeyListener.RunAsync(redb, new GroupService(redb), NullLogger.Instance, CancellationToken.None));

        await _fx.UseRedbAsync(async redb =>
            (await redb.LoadAsync<GroupProps>(newerId))!.ValueUnique.Should().Be(GroupNames.Key(renamed)));
    }

    private async Task<string> CreateAsync(string name)
    {
        using var response = await SendAsync(HttpMethod.Post, "/api/v1/identity/groups", new { name });
        var answer = await response.Content.ReadAsStringAsync();
        ((int)response.StatusCode).Should().BeInRange(200, 299, answer);
        return JsonDocument.Parse(answer).RootElement.GetProperty("id").ToString();
    }

    private Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body)
    {
        var request = new HttpRequestMessage(method, path);
        if (body is not null) request.Content = JsonContent.Create(body);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _fx.ManagementToken);
        return _fx.Http.SendAsync(request);
    }
}
