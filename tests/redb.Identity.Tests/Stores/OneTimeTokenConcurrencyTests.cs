using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using Xunit.Abstractions;
using redb.Identity.Core.ChangeEmail;
using redb.Identity.Core.EmailVerification;
using redb.Identity.Core.Mfa;
using redb.Identity.Core.Models;
using redb.Identity.Core.PasswordReset;
using redb.Identity.Core.Services;
using redb.Identity.Tests.Infrastructure;

namespace redb.Identity.Tests.Stores;

/// <summary>
/// A one-time token is consumed exactly once when several requests present it at the same moment: of the concurrent
/// verifications of one token with the right secret, one succeeds and the others are refused (or fail with an error).
/// Every store of a single-use secret is checked, each with several tokens of several concurrent calls.
/// </summary>
[Collection("Postgres")]
public class OneTimeTokenConcurrencyTests : IAsyncLifetime
{
    private const int Tokens = 15;
    private const int CallsPerToken = 4;

    private readonly PostgresFixture _fixture;
    private readonly ITestOutputHelper _output;
    private readonly IServiceScopeFactory _scopes;
    private readonly RecoveryCodePepperProvider _pepper = RecoveryCodePepperProvider.ForTesting(
        Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    public OneTimeTokenConcurrencyTests(PostgresFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
        _scopes = fixture.Services.GetRequiredService<IServiceScopeFactory>();
    }

    public async Task InitializeAsync()
    {
        await _fixture.Redb.SyncSchemeAsync<PasswordResetTokenProps>();
        await _fixture.Redb.SyncSchemeAsync<EmailVerificationTokenProps>();
        await _fixture.Redb.SyncSchemeAsync<ChangeEmailTokenProps>();
        await _fixture.Redb.SyncSchemeAsync<MfaOtpProps>();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task A_password_reset_token_is_consumed_once()
    {
        var store = new RedbPasswordResetTokenStore(_scopes, _pepper, NullLogger<RedbPasswordResetTokenStore>.Instance);
        await ExpectOneSuccessPerTokenAsync(nameof(RedbPasswordResetTokenStore), async () =>
        {
            var issued = await store.IssueAsync(42, "https://app.example.com/reset", TimeSpan.FromMinutes(30));
            return async () => (await store.VerifyAndConsumeAsync(issued.Jti, issued.PlaintextToken)).Success;
        });
    }

    [Fact]
    public async Task An_email_verification_token_is_consumed_once()
    {
        var store = new RedbEmailVerificationTokenStore(_scopes, _pepper, NullLogger<RedbEmailVerificationTokenStore>.Instance);
        await ExpectOneSuccessPerTokenAsync(nameof(RedbEmailVerificationTokenStore), async () =>
        {
            var issued = await store.IssueAsync(42, "someone@example.com", "https://app.example.com/verify", TimeSpan.FromMinutes(30));
            return async () => (await store.VerifyAndConsumeAsync(issued.Jti, issued.PlaintextToken)).Success;
        });
    }

    [Fact]
    public async Task A_change_email_token_is_consumed_once()
    {
        var store = new RedbChangeEmailTokenStore(_scopes, _pepper, NullLogger<RedbChangeEmailTokenStore>.Instance);
        await ExpectOneSuccessPerTokenAsync(nameof(RedbChangeEmailTokenStore), async () =>
        {
            var issued = await store.IssueAsync(42, "new@example.com", "old@example.com", "https://app.example.com/confirm",
                TimeSpan.FromMinutes(30), invalidatePrevious: false);
            return async () => (await store.VerifyAndConsumeAsync(issued.Jti, issued.PlaintextToken)).Success;
        });
    }

    [Fact]
    public async Task A_one_time_code_is_consumed_once()
    {
        var store = new PropsServerSideOtpStore(_scopes, NullLogger<PropsServerSideOtpStore>.Instance);
        await ExpectOneSuccessPerTokenAsync(nameof(PropsServerSideOtpStore), async () =>
        {
            var issued = await store.IssueAsync(42, "email", "s***@example.com", TimeSpan.FromMinutes(5));
            return async () => (await store.VerifyAndConsumeAsync(issued.Jti, 42, issued.PlaintextCode)).Success;
        });
    }

    /// <summary>
    /// Issues <see cref="Tokens"/> tokens; each is presented by <see cref="CallsPerToken"/> calls released together.
    /// A call that throws counts as refused: it consumed nothing it could use.
    /// </summary>
    private async Task ExpectOneSuccessPerTokenAsync(string storeName, Func<Task<Func<Task<bool>>>> issue)
    {
        var successes = new List<int>();
        var errors = 0;
        for (var t = 0; t < Tokens; t++)
        {
            var consume = await issue();
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = Enumerable.Range(0, CallsPerToken).Select(_ => Task.Run(async () =>
            {
                await gate.Task;
                try { return await consume() ? 1 : 0; }
                catch (Exception ex)
                {
                    lock (successes) { errors++; }
                    _output.WriteLine($"{storeName}: a concurrent call failed: {ex.GetType().Name}: {ex.Message}");
                    return 0;
                }
            })).ToList();
            gate.SetResult();
            successes.Add((await Task.WhenAll(calls)).Sum());
        }

        _output.WriteLine($"{storeName} on {TestRedbSetup.SelectedProvider}: successes per token {string.Join(",", successes)}, failed calls {errors}");
        successes.Should().AllSatisfy(n => n.Should().Be(1,
            "one of the concurrent presentations of a single-use token consumes it, the others are refused"));
    }
}
