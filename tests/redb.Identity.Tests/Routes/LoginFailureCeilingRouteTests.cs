using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Routes.Processors;
using redb.Identity.Core.Services;
using redb.Route;
using redb.Route.Abstractions;
using redb.Route.Core;
using Xunit;

namespace redb.Identity.Tests.Routes;

/// <summary>
/// The per-(IP+username) failure ceiling of the login route, run on a real route: between two steps the pipeline moves
/// the answer of the first into the request of the second, so the counter has to see the login the way the route
/// gives it. A sign-in that proves the password (success, MFA challenge, expired password) never counts; failures do, and
/// at the ceiling the password is not checked at all.
/// </summary>
public sealed class LoginFailureCeilingRouteTests
{
    private const string Uri = "direct:login-ceiling-test";
    private const int Ceiling = 2;

    [Fact]
    public async Task Successful_sign_ins_never_reach_the_ceiling()
    {
        await using var route = await StartAsync();

        for (var i = 0; i < Ceiling + 3; i++)
        {
            var answer = await route.LoginAsync("alice", succeeds: true);
            answer.Headers.ContainsKey("redbHttp.ResponseCode").Should().BeFalse("sign-in {0} succeeded", i + 1);
            answer.Body.Should().BeAssignableTo<IDictionary<string, object?>>().Which["success"].Should().Be(true);
        }
    }

    [Fact]
    public async Task Failed_sign_ins_reach_the_ceiling_and_a_success_resets_it()
    {
        await using var route = await StartAsync();

        for (var i = 0; i < Ceiling; i++)
            (await route.LoginAsync("bob", succeeds: false)).Headers.ContainsKey("redbHttp.ResponseCode").Should().BeFalse();
        (await route.LoginAsync("bob", succeeds: false)).Headers["redbHttp.ResponseCode"].Should().Be(429);

        await using var second = await StartAsync();
        await second.LoginAsync("carol", succeeds: false);
        await second.LoginAsync("carol", succeeds: true);
        for (var i = 0; i < Ceiling; i++)
            (await second.LoginAsync("carol", succeeds: false)).Headers.ContainsKey("redbHttp.ResponseCode").Should().BeFalse(
                "the success reset the count");
    }

    [Theory]
    [InlineData(Outcome.MfaRequired)]
    [InlineData(Outcome.PasswordExpired)]
    public async Task A_verified_password_never_reaches_the_ceiling(Outcome outcome)
    {
        await using var route = await StartAsync();

        for (var i = 0; i < Ceiling + 3; i++)
        {
            var answer = await route.LoginAsync("dave", outcome);
            answer.Headers.ContainsKey("redbHttp.ResponseCode").Should().BeFalse("sign-in {0} proved the password", i + 1);
        }
    }

    [Fact]
    public async Task At_the_ceiling_the_password_is_not_checked_at_all()
    {
        await using var route = await StartAsync();

        for (var i = 0; i < Ceiling; i++)
            await route.LoginAsync("erin", Outcome.WrongPassword);
        var checks = route.Checks;

        (await route.LoginAsync("erin", Outcome.WrongPassword)).Headers["redbHttp.ResponseCode"].Should().Be(429);
        (await route.LoginAsync("erin", Outcome.Success)).Headers["redbHttp.ResponseCode"].Should().Be(429,
            "an answer that differs for the right password would tell a guesser which one it is");
        route.Checks.Should().Be(checks, "a refused attempt never reaches the credential check");
    }

    /// <summary>What the stand-in credential check answers, in the shapes LoginProcessor uses.</summary>
    public enum Outcome { Success, WrongPassword, MfaRequired, PasswordExpired }

    private static async Task<LoginRoute> StartAsync()
    {
        var options = new RedbIdentityOptions
        {
            RateLimit = { Enabled = true, PerIpUsernameFailures = Ceiling, PerIpUsernameWindow = TimeSpan.FromMinutes(15) },
        };
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IRateLimitStore>(new InMemoryRateLimitStore());
        services.AddSingleton<IOptions<RedbIdentityOptions>>(Options.Create(options));
        var sp = services.BuildServiceProvider();

        var login = new FakeLogin();
        var context = new RouteContext(sp, "login-ceiling-test");
        context.AddRoutes(new Builder(sp, login));
        await context.Start();
        return new LoginRoute(context, sp, login);
    }

    // The login step as the core route wires it, with a stand-in for the credential check that answers the way
    // LoginProcessor does.
    private sealed class Builder(IServiceProvider sp, FakeLogin login) : RouteBuilder
    {
        protected override void Configure() =>
            From(Uri)
                .Process(new LoginFailureRecorderProcessor(sp, login));
    }

    private sealed class FakeLogin : IProcessor
    {
        public int Checks;

        public Task Process(IExchange exchange, CancellationToken ct = default)
        {
            Interlocked.Increment(ref Checks);
            var body = (IDictionary<string, object?>)exchange.In.Body!;
            exchange.Out = new Message
            {
                Body = (Outcome)body["outcome"]! switch
                {
                    Outcome.Success => new Dictionary<string, object?> { ["success"] = true, ["userId"] = 1L, ["username"] = body["username"] },
                    Outcome.MfaRequired => new Dictionary<string, object?>
                    {
                        ["success"] = false, ["mfa_required"] = true, ["mfa_state"] = "sealed",
                    },
                    Outcome.PasswordExpired => new Dictionary<string, object?>
                    {
                        ["success"] = false, ["password_expired"] = true, ["error"] = "password_expired",
                    },
                    _ => new Dictionary<string, object?>
                    {
                        ["success"] = false, ["error"] = "access_denied", ["error_description"] = "Invalid credentials.",
                    },
                },
            };
            return Task.CompletedTask;
        }
    }

    private sealed class LoginRoute(RouteContext context, ServiceProvider sp, FakeLogin login) : IAsyncDisposable
    {
        public int Checks => Volatile.Read(ref login.Checks);

        public Task<IMessage> LoginAsync(string username, bool succeeds) =>
            LoginAsync(username, succeeds ? Outcome.Success : Outcome.WrongPassword);

        public async Task<IMessage> LoginAsync(string username, Outcome outcome)
        {
            var message = new Message
            {
                Body = new Dictionary<string, object?> { ["username"] = username, ["password"] = "x", ["outcome"] = outcome },
            };
            message.Headers["redbHttp.RemoteAddress"] = "10.0.0.7";
            var exchange = new Exchange(message) { Pattern = ExchangePattern.InOut };
            await context.GetEndpoint(Uri).CreateProducer().Process(exchange);
            return exchange.HasOut ? exchange.Out! : exchange.In;
        }

        public async ValueTask DisposeAsync()
        {
            await context.DisposeAsync();
            await sp.DisposeAsync();
        }
    }
}
