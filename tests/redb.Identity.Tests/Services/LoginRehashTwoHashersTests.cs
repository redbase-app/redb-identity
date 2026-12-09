using AwesomeAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Models.Contracts;
using redb.Core.Models.Users;
using redb.Core.Security;
using redb.Identity.Core.Models;
using redb.Identity.Core.Security;
using redb.Identity.Core.Services;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.Services;

/// <summary>
/// Upgrade-on-login when the redb host and Identity hash with different hashers, as in the module: redb is
/// registered in the host container with its default BCrypt hasher, Identity's <see cref="MultiFormatPasswordHasher"/>
/// (Argon2id) lives in its own container. The rewrite goes through the redb user provider, so it writes BCrypt again
/// and Identity still wants a rehash. Before the fix every user's first login in every process paid one hash and one
/// write for nothing. Now the first rewrite that does not converge stops all further attempts.
/// <para>
/// The second case keeps the upgrade path of a host that registered Identity's hasher itself: there the rewrite
/// writes Argon2id, converges, and every user is upgraded. SQLite Pro, a file of its own per test.
/// </para>
/// </summary>
public sealed class LoginRehashTwoHashersTests : IAsyncLifetime
{
    private const string PasswordA = "Alpha-Password-1";
    private const string PasswordB = "Bravo-Password-2";

    private readonly string _path = Path.Combine(Path.GetTempPath(), $"redb-identity-rehash-{Guid.NewGuid():N}.db");
    private ServiceProvider? _provider;
    private AsyncServiceScope? _scope;

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        if (_scope is { } scope) await scope.DisposeAsync();
        if (_provider is not null) await _provider.DisposeAsync();
        SqliteConnection.ClearAllPools();
        foreach (var file in new[] { _path, _path + "-wal", _path + "-shm" })
        {
            try { File.Delete(file); }
            catch (IOException) { /* still held: the temp folder keeps it */ }
        }
    }

    [Fact]
    public async Task Host_bcrypt_and_identity_argon2id_one_rewrite_then_none()
    {
        // The module's state: nothing registered before redb, so the host hasher is redb's BCrypt.
        var redb = await StartRedbAsync(hostHasher: null);
        var identityHasher = IdentityHasher();
        var a = await CreateUserAsync(redb, "rehash-a", PasswordA);
        var b = await CreateUserAsync(redb, "rehash-b", PasswordB);
        var hashA = await HashOfAsync(redb, a);
        var hashB = await HashOfAsync(redb, b);
        hashA.Should().StartWith("$2", "the host hasher is BCrypt");
        identityHasher.NeedsRehash(hashA).Should().BeTrue("Identity's hasher wants Argon2id");

        var login = Login(redb, identityHasher);

        (await login.AuthenticateAsync("rehash-a", PasswordA)).Succeeded.Should().BeTrue();
        var rewrittenA = await HashOfAsync(redb, a);
        rewrittenA.Should().NotBe(hashA, "the first login of the process rewrites once");
        rewrittenA.Should().StartWith("$2", "the rewrite goes through the host hasher: BCrypt again");

        (await login.AuthenticateAsync("rehash-b", PasswordB)).Succeeded.Should().BeTrue();
        (await HashOfAsync(redb, b)).Should().Be(hashB, "after a rewrite that does not converge no login rewrites again");

        (await login.AuthenticateAsync("rehash-a", PasswordA)).Succeeded.Should().BeTrue();
        (await HashOfAsync(redb, a)).Should().Be(rewrittenA);
    }

    [Fact]
    public async Task Host_with_identity_hasher_keeps_upgrading_every_user()
    {
        // A host that registered Identity's hasher before redb: the redb user provider writes Argon2id.
        var identityHasher = IdentityHasher();
        var redb = await StartRedbAsync(hostHasher: identityHasher);
        var a = await CreateUserAsync(redb, "rehash-a", PasswordA);
        var b = await CreateUserAsync(redb, "rehash-b", PasswordB);

        // Both start with a BCrypt hash, as written by an earlier BCrypt host.
        var bcrypt = new BcryptPasswordHasher(workFactor: 4);
        await redb.UserProvider.SetPasswordHashAsync(a, bcrypt.HashPassword(PasswordA), currentUser: a);
        await redb.UserProvider.SetPasswordHashAsync(b, bcrypt.HashPassword(PasswordB), currentUser: b);

        var login = Login(redb, identityHasher);

        (await login.AuthenticateAsync("rehash-a", PasswordA)).Succeeded.Should().BeTrue();
        (await HashOfAsync(redb, a)).Should().StartWith(Argon2idPasswordHasher.Prefix, "the rewrite converges");

        (await login.AuthenticateAsync("rehash-b", PasswordB)).Succeeded.Should().BeTrue();
        (await HashOfAsync(redb, b)).Should().StartWith(Argon2idPasswordHasher.Prefix, "a converging upgrade is not stopped");
    }

    private static MultiFormatPasswordHasher IdentityHasher() =>
        new(new Argon2idPasswordHasher(memoryKib: 1024, iterations: 1, parallelism: 1), new BcryptPasswordHasher(workFactor: 4));

    private async Task<IRedbService> StartRedbAsync(IPasswordHasher? hostHasher)
    {
        var services = new ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Warning));
        if (hostHasher is not null)
            services.AddSingleton(hostHasher);
        services.AddRedbProSqliteFileForTests(_path);
        _provider = services.BuildServiceProvider();

        _scope = _provider.CreateAsyncScope();
        var redb = _scope.Value.ServiceProvider.GetRequiredService<IRedbService>();
        await redb.InitializeAsync(ensureCreated: true);
        await redb.SyncSchemeAsync<UserProps>();
        return redb;
    }

    private LoginService Login(IRedbService redb, IPasswordHasher identityHasher) =>
        new(redb, _provider!.GetRequiredService<ILogger<LoginService>>(), passwordHasher: identityHasher);

    private static async Task<IRedbUser> CreateUserAsync(IRedbService redb, string login, string password) =>
        await redb.UserProvider.CreateUserAsync(new CreateUserRequest { Login = login, Password = password, Name = login });

    private static async Task<string> HashOfAsync(IRedbService redb, IRedbUser user) =>
        (await redb.UserProvider.GetUserByIdAsync(user.Id))!.Password;
}
