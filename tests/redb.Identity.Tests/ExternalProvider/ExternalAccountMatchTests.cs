using AwesomeAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using redb.Core.Models.Contracts;
using redb.Core.Models.Entities;
using redb.Core.Models.Users;
using redb.Core.Query;
using redb.Identity.Contracts.Routes;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Identity.Ldap;
using redb.Identity.Tests.Infrastructure;
using redb.Route.Ldap;
using Xunit;

namespace redb.Identity.Tests.ExternalProvider;

/// <summary>
/// An external sign-in (federation callback, external password provider) may use an
/// existing local account only when that account is proven to belong to the same external
/// identity: a link record for (provider, external id), or the external id stored for that
/// provider on the account. A login match alone is refused, and the refused account is left
/// as it was. LDAP sync keeps matching only by its own marker.
/// </summary>
[Collection("ProductionBootstrap")]
public class ExternalAccountMatchTests : IDisposable
{
    private readonly ProductionBootstrapFixture _fx;

    public ExternalAccountMatchTests(ProductionBootstrapFixture fx) => _fx = fx;

    public void Dispose()
    {
        _fx.FakeExternalProvider.UserHandlers.Clear();
        _fx.FakeExternalProvider.AcceptedSyncProviderNames = [];
    }

    private static string Unique(string prefix) => $"{prefix}{Guid.NewGuid():N}"[..20];

    private static Dictionary<string, string> RopcBody(string username, string password) => new()
    {
        ["grant_type"] = "password",
        ["username"] = username,
        ["password"] = password,
        ["client_id"] = ProductionBootstrapFixture.TestClientId,
        ["client_secret"] = ProductionBootstrapFixture.TestClientSecret,
        ["scope"] = "openid profile email"
    };

    private Task<IRedbUser> CreateLocalUserAsync(string login, string email) =>
        _fx.Redb.UserProvider.CreateUserAsync(new CreateUserRequest
        {
            Login = login,
            Password = "Local@Pass123",
            Name = $"Local {login}",
            Email = email,
            Enabled = true
        });

    private Task<RedbObject<FederatedIdentityProps>?> FindLinkAsync(string provider, string sub) =>
        _fx.Redb.GetByUniqueAsync<FederatedIdentityProps>(
            p => p.LinkKey, FederatedIdentityProps.MakeLinkKey(provider, sub));

    [Fact]
    public async Task Federation_sub_equal_to_a_local_login_does_not_sign_in_as_that_user()
    {
        var login = Unique("fedvictim_");
        var local = await CreateLocalUserAsync(login, $"{login}@local.example");

        // The IdP reports no e-mail, so the login of the new account would be the sub.
        var ext = ExternalAuthResult.Success(externalId: login, displayName: "Somebody Else");

        using var scope = _fx.ServiceProvider.CreateScope();
        var loginService = scope.ServiceProvider.GetRequiredService<LoginService>();
        var result = await loginService.ResolveFederatedUserAsync("fake-oidc", ext);

        result.Succeeded.Should().BeFalse("a login match is no proof that the account is this external identity's");
        result.IsExternalAccountRefused.Should().BeTrue();
        result.ErrorMessage.Should().Be("Invalid credentials.");

        var after = await _fx.Redb.UserProvider.GetUserByIdAsync(local.Id);
        after!.Name.Should().Be(local.Name);
        after.Email.Should().Be(local.Email);
        (await FindLinkAsync("fake-oidc", login)).Should().BeNull();
    }

    [Fact]
    public async Task Federation_email_equal_to_a_local_login_does_not_sign_in_as_that_user()
    {
        var login = $"{Unique("fedmail_")}@corp.example";
        var local = await CreateLocalUserAsync(login, $"other-{Guid.NewGuid():N}@local.example");

        var ext = ExternalAuthResult.Success(
            externalId: $"sub-{Guid.NewGuid():N}", displayName: "Somebody Else", email: login).WithEmailVerified(true);

        using var scope = _fx.ServiceProvider.CreateScope();
        var loginService = scope.ServiceProvider.GetRequiredService<LoginService>();
        var result = await loginService.ResolveFederatedUserAsync("fake-oidc", ext);

        result.Succeeded.Should().BeFalse();
        result.IsExternalAccountRefused.Should().BeTrue();

        var after = await _fx.Redb.UserProvider.GetUserByIdAsync(local.Id);
        after!.Name.Should().Be(local.Name);
        after.Email.Should().Be(local.Email);
    }

    [Fact]
    public async Task Password_provider_does_not_adopt_a_local_account_with_the_same_login()
    {
        var login = Unique("pwvictim_");
        var local = await CreateLocalUserAsync(login, $"{login}@local.example");

        _fx.FakeExternalProvider.UserHandlers[login] = _ => ExternalAuthResult.Success(
            externalId: $"cn={login},dc=corp", displayName: "Directory Person",
            email: $"{login}@directory.example");

        var result = await _fx.Request(IdentityEndpoints.Token, RopcBody(login, "directory-pass"));

        var response = result.Should().BeOfType<Dictionary<string, object?>>().Subject;
        response.Should().ContainKey("error");
        response["error"].Should().Be("access_denied");
        response["error_description"].Should().Be("Invalid credentials.");

        var after = await _fx.Redb.UserProvider.GetUserByIdAsync(local.Id);
        after!.Name.Should().Be(local.Name);
        after.Email.Should().Be(local.Email);
        (await FindLinkAsync("fake-test", $"cn={login},dc=corp")).Should().BeNull();
    }

    [Fact]
    public async Task Account_created_before_link_records_signs_in_by_its_stored_sub_and_gets_a_link()
    {
        var sub = $"old-sub-{Guid.NewGuid():N}";
        var login = sub; // Identity created such accounts with login = e-mail ?? sub
        var user = await _fx.Redb.UserProvider.CreateUserAsync(new CreateUserRequest
        {
            Login = login,
            Password = Guid.NewGuid().ToString("N") + "Aa1!",
            Name = login,
            Enabled = true,
            CodeString = "fake-oidc"
        });
        var props = new RedbObject<UserProps>(new UserProps
        {
            UserId = user.Id,
            ExternalIdentities = new Dictionary<string, ExternalIdentity>
            {
                ["fake-oidc"] = new ExternalIdentity { Sub = sub, LinkedAt = DateTimeOffset.UtcNow }
            }
        })
        {
            name = login,
            key = user.Id,
            value_guid = Guid.NewGuid()
        };
        await _fx.Redb.SaveAsync(props);

        var ext = ExternalAuthResult.Success(externalId: sub, displayName: "Old Federated");

        using var scope = _fx.ServiceProvider.CreateScope();
        var loginService = scope.ServiceProvider.GetRequiredService<LoginService>();
        var result = await loginService.ResolveFederatedUserAsync("fake-oidc", ext);

        result.Succeeded.Should().BeTrue(result.ErrorMessage);
        result.UserId.Should().Be(user.Id);
        (await FindLinkAsync("fake-oidc", sub))!.key.Should().Be(user.Id);
    }

    [Fact]
    public async Task Stored_sub_of_another_provider_is_no_proof()
    {
        var login = Unique("othprov_");
        var user = await _fx.Redb.UserProvider.CreateUserAsync(new CreateUserRequest
        {
            Login = login,
            Password = Guid.NewGuid().ToString("N") + "Aa1!",
            Name = login,
            Enabled = true,
            CodeString = "other-idp"
        });
        await _fx.Redb.SaveAsync(new RedbObject<UserProps>(new UserProps
        {
            UserId = user.Id,
            ExternalIdentities = new Dictionary<string, ExternalIdentity>
            {
                ["other-idp"] = new ExternalIdentity { Sub = login, LinkedAt = DateTimeOffset.UtcNow }
            }
        })
        {
            name = login,
            key = user.Id,
            value_guid = Guid.NewGuid()
        });

        var ext = ExternalAuthResult.Success(externalId: login, displayName: "Somebody Else");

        using var scope = _fx.ServiceProvider.CreateScope();
        var loginService = scope.ServiceProvider.GetRequiredService<LoginService>();
        var result = await loginService.ResolveFederatedUserAsync("fake-oidc", ext);

        result.Succeeded.Should().BeFalse();
        result.IsExternalAccountRefused.Should().BeTrue();
    }

    [Fact]
    public async Task Synced_directory_user_signs_in_by_password_and_then_has_the_login_providers_own_proof()
    {
        var uid = Unique("synced_");
        var sync = new LdapSyncHandler(_fx.Redb, SyncOptions(), NullLogger<LdapSyncHandler>.Instance);
        await sync.ProcessEntryAsync(DirectoryEntry(uid));
        var synced = await _fx.Redb.UserProvider.GetUserByLoginAsync(uid);
        synced.Should().NotBeNull();

        _fx.FakeExternalProvider.AcceptedSyncProviderNames = ["ldap-sync"];
        _fx.FakeExternalProvider.UserHandlers[uid] = _ => ExternalAuthResult.Success(
            externalId: uid, displayName: $"Directory {uid}", email: $"{uid}@directory.example");

        var first = await _fx.Request(IdentityEndpoints.Token, RopcBody(uid, "directory-pass"));
        first.Should().BeOfType<Dictionary<string, object?>>().Subject
            .Should().ContainKey("access_token");

        (await FindLinkAsync("fake-test", uid))!.key.Should().Be(synced!.Id);

        // The login provider's own proof is now on the account: it signs in without the sync name.
        _fx.FakeExternalProvider.AcceptedSyncProviderNames = [];
        var second = await _fx.Request(IdentityEndpoints.Token, RopcBody(uid, "directory-pass"));
        second.Should().BeOfType<Dictionary<string, object?>>().Subject
            .Should().ContainKey("access_token");
    }

    [Fact]
    public async Task Synced_directory_user_is_refused_when_the_login_provider_does_not_accept_that_sync()
    {
        var uid = Unique("syncno_");
        var sync = new LdapSyncHandler(_fx.Redb, SyncOptions(), NullLogger<LdapSyncHandler>.Instance);
        await sync.ProcessEntryAsync(DirectoryEntry(uid));

        _fx.FakeExternalProvider.UserHandlers[uid] = _ => ExternalAuthResult.Success(
            externalId: uid, displayName: $"Directory {uid}");

        var result = await _fx.Request(IdentityEndpoints.Token, RopcBody(uid, "directory-pass"));
        result.Should().BeOfType<Dictionary<string, object?>>().Subject["error"]
            .Should().Be("access_denied");
    }

    [Fact]
    public async Task Sync_does_not_take_over_a_local_account_with_the_same_login()
    {
        var uid = Unique("syncloc_");
        var local = await CreateLocalUserAsync(uid, $"{uid}@local.example");

        var sync = new LdapSyncHandler(_fx.Redb, SyncOptions(), NullLogger<LdapSyncHandler>.Instance);
        var act = () => sync.ProcessEntryAsync(DirectoryEntry(uid));
        await act.Should().ThrowAsync<Exception>();

        var after = await _fx.Redb.UserProvider.GetUserByIdAsync(local.Id);
        after!.Name.Should().Be(local.Name);
        after.Email.Should().Be(local.Email);
        after.CodeString.Should().BeNullOrEmpty();
        var marker = await _fx.Redb.Query<UserProps>()
            .WhereRedb(o => o.ValueString == $"ldap-sync:{uid}")
            .FirstOrDefaultAsync();
        marker.Should().BeNull();
    }

    private static LdapSyncOptions SyncOptions() => new()
    {
        UserBaseDn = "ou=users,dc=corp",
        AttributeMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["externalId"] = "uid",
            ["displayName"] = "cn",
            ["email"] = "mail"
        }
    };

    private static LdapEntry DirectoryEntry(string uid) => new()
    {
        Dn = $"uid={uid},ou=users,dc=corp",
        ChangeType = "added",
        Attributes = new Dictionary<string, object>
        {
            ["uid"] = uid,
            ["cn"] = $"Directory {uid}",
            ["mail"] = $"{uid}@directory.example"
        }
    };
}

public class LdapAcceptSyncProviderNamesTests
{
    [Fact]
    public void Default_accepts_the_default_sync_name()
    {
        new LdapProviderOptions().EffectiveAcceptSyncProviderNames.Should().Equal("ldap-sync");
    }

    [Fact]
    public void Configured_names_replace_the_default()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AcceptSyncProviderNames:0"] = "corp-sync"
            })
            .Build();
        var options = new LdapProviderOptions();
        config.Bind(options);

        options.EffectiveAcceptSyncProviderNames.Should().Equal("corp-sync");
    }
}
