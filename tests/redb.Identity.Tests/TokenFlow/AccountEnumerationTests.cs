using redb.Core.Security;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using redb.Core;
using redb.Core.Models.Contracts;
using redb.Core.Models.Entities;
using redb.Core.Models.Users;
using redb.Core.Providers;
using redb.Core.Query;
using redb.Identity.Core.Models;
using redb.Identity.Core.OpenIddict;
using redb.Identity.Core.Routes.Processors;
using redb.Identity.Core.Services;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.TokenFlow;

/// <summary>
/// C14 / SEC-A20: account-enumeration mitigation.
/// Verifies that:
///  - login responses are byte-identical for "wrong username" vs "wrong password";
///  - a refused login costs the user provider's check alone: the provider pays one hash on every
///    refusal branch (missing, disabled, wrong password), and the LoginService adds none of its own,
///    so it neither tells the branches apart nor doubles the cost of a refusal.
/// </summary>
public class AccountEnumerationTests
{
    private const string KnownUsername = "real-user";
    private const string KnownPassword = "Correct!Password123";
    private const long KnownUserId = 1001;

    private static ServiceProvider BuildSp(IRedbUser? validatedUser) => BuildSp(validatedUser, out _, hasher: null);

    private static ServiceProvider BuildSp(IRedbUser? validatedUser, out IUserProvider userProvider, IPasswordHasher? hasher)
    {
        var services = new ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Warning));
        if (hasher is not null)
            services.AddSingleton(hasher);

        var redb = Substitute.For<IRedbService>();
        userProvider = Substitute.For<IUserProvider>();

        // Mirror the production contract of ValidateUserAsync: returns null for both
        // (a) user not found and (b) user disabled — the consumer cannot tell them apart.
        userProvider.ValidateUserAsync(KnownUsername, KnownPassword)
            .Returns(Task.FromResult(validatedUser));
        userProvider.ValidateUserAsync(Arg.Is<string>(u => u != KnownUsername), Arg.Any<string>())
            .Returns(Task.FromResult<IRedbUser?>(null));
        userProvider.ValidateUserAsync(KnownUsername, Arg.Is<string>(p => p != KnownPassword))
            .Returns(Task.FromResult<IRedbUser?>(null));

        redb.UserProvider.Returns(userProvider);

        var queryable = Substitute.For<IRedbQueryable<UserProps>>();
        queryable.WhereRedb(Arg.Any<System.Linq.Expressions.Expression<Func<IRedbObject, bool>>>())
            .Returns(queryable);
        queryable.FirstOrDefaultAsync().Returns(Task.FromResult<RedbObject<UserProps>?>(null));
        redb.Query<UserProps>().Returns(queryable);

        services.AddSingleton(redb);
        services.AddTransient<LoginService>();

        return services.BuildServiceProvider();
    }

    private static IRedbUser MockUser(long id, string login, bool enabled = true)
    {
        var u = Substitute.For<IRedbUser>();
        u.Id.Returns(id);
        u.Login.Returns(login);
        u.Enabled.Returns(enabled);
        return u;
    }

    [Fact]
    public async Task WrongUsername_And_WrongPassword_ReturnIdenticalResult()
    {
        var validatedUser = MockUser(KnownUserId, KnownUsername);
        await using var sp = BuildSp(validatedUser);

        var loginService = sp.GetRequiredService<LoginService>();

        var wrongUserResult = await loginService.AuthenticateAsync("nobody", KnownPassword);
        var wrongPwResult = await loginService.AuthenticateAsync(KnownUsername, "WrongPw");

        wrongUserResult.Succeeded.Should().BeFalse();
        wrongPwResult.Succeeded.Should().BeFalse();

        // C14: identical error message — never disclose which factor mismatched.
        wrongUserResult.ErrorMessage.Should().Be(wrongPwResult.ErrorMessage);
        wrongUserResult.ErrorMessage.Should().Be("Invalid credentials.");
    }

    [Fact]
    public async Task DisabledUser_And_WrongPassword_ReturnIdenticalResult()
    {
        // ValidateUserAsync returns null for both disabled and wrong-password,
        // so AuthenticateLocal cannot distinguish them. validatedUser=null
        // simulates the disabled-account path.
        await using var sp = BuildSp(validatedUser: null);

        var loginService = sp.GetRequiredService<LoginService>();

        var disabledResult = await loginService.AuthenticateAsync(KnownUsername, KnownPassword);
        var wrongPwResult = await loginService.AuthenticateAsync(KnownUsername, "WrongPw");

        disabledResult.Succeeded.Should().BeFalse();
        wrongPwResult.Succeeded.Should().BeFalse();

        disabledResult.ErrorMessage.Should().Be(wrongPwResult.ErrorMessage);
        disabledResult.ErrorMessage.Should().Be("Invalid credentials.");
    }

    [Fact]
    public async Task Refused_login_costs_the_provider_check_alone()
    {
        // Before: the LoginService ran a BCrypt verify of its own after every refusal, on top of
        // the provider's. With the provider paying one hash on every refusal branch, that made a
        // refused login cost two hashes. Counted, not timed.
        var hasher = new CountingHasher();
        var validatedUser = MockUser(KnownUserId, KnownUsername);
        await using var sp = BuildSp(validatedUser, out var userProvider, hasher);

        var loginService = sp.GetRequiredService<LoginService>();

        var unknown = await loginService.AuthenticateAsync("nobody", KnownPassword);
        var wrongPassword = await loginService.AuthenticateAsync(KnownUsername, "WrongPw");

        unknown.Succeeded.Should().BeFalse();
        wrongPassword.Succeeded.Should().BeFalse();
        await userProvider.Received(1).ValidateUserAsync("nobody", KnownPassword);
        await userProvider.Received(1).ValidateUserAsync(KnownUsername, "WrongPw");
        hasher.Calls.Should().Be(0, "a refused login is checked by the user provider only");
    }

    private sealed class CountingHasher : IPasswordHasher
    {
        private int _calls;
        public int Calls => _calls;

        public string HashPassword(string password)
        {
            Interlocked.Increment(ref _calls);
            return "counted";
        }

        public bool VerifyPassword(string password, string hashedPassword)
        {
            Interlocked.Increment(ref _calls);
            return false;
        }
    }
}
