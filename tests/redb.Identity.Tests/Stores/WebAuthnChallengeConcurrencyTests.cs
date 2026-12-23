using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using Xunit.Abstractions;
using redb.Core;
using redb.Identity.Core.Mfa;
using redb.Identity.Core.Models;
using redb.Identity.Tests.Infrastructure;

namespace redb.Identity.Tests.Stores;

/// <summary>
/// A WebAuthn challenge is consumed exactly once. The calls are shaped as the completion of a registration runs them:
/// each in a transaction of the caller's own, and, for a user who has no second factor yet, with no row of the caller
/// to lock first.
/// </summary>
[Collection("Postgres")]
public class WebAuthnChallengeConcurrencyTests : IAsyncLifetime
{
    private const int Challenges = 15;
    private const int CallsPerChallenge = 4;

    private readonly PostgresFixture _fixture;
    private readonly ITestOutputHelper _output;
    private readonly IServiceScopeFactory _scopes;

    public WebAuthnChallengeConcurrencyTests(PostgresFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
        _scopes = fixture.Services.GetRequiredService<IServiceScopeFactory>();
    }

    public Task InitializeAsync() => _fixture.Redb.SyncSchemeAsync<WebAuthnConsumedChallengeProps>();

    public Task DisposeAsync() => Task.CompletedTask;

    private const string SqliteWaitsForItself =
        "On SQLite a WebAuthn completion waits for itself until the challenge store writes in the caller's transaction.";

    [SkipOnSqliteFact(SqliteWaitsForItself)]
    public async Task A_challenge_completed_by_concurrent_first_registrations_is_consumed_once()
    {
        var store = new PropsWebAuthnChallengeStore(_scopes, NullLogger<PropsWebAuthnChallengeStore>.Instance);
        var successes = new List<int>();
        var errors = 0;
        for (var c = 0; c < Challenges; c++)
        {
            var challenge = RandomNumberGenerator.GetBytes(32);
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = Enumerable.Range(0, CallsPerChallenge).Select(_ => Task.Run(async () =>
            {
                await gate.Task;
                try { return await CompleteInCallerTransactionAsync(store, challenge) == WebAuthnConsumeResult.Ok ? 1 : 0; }
                catch (Exception ex)
                {
                    lock (successes) { errors++; }
                    _output.WriteLine($"a concurrent completion failed: {ex.GetType().Name}: {ex.Message}");
                    return 0;
                }
            })).ToList();
            gate.SetResult();
            successes.Add((await Task.WhenAll(calls)).Sum());
        }

        _output.WriteLine($"{nameof(PropsWebAuthnChallengeStore)} on {TestRedbSetup.SelectedProvider}: successes per challenge {string.Join(",", successes)}, failed calls {errors}");
        successes.Should().AllSatisfy(n => n.Should().Be(1,
            "one of the concurrent completions with one challenge consumes it, the others are refused"));
    }

    [SkipOnSqliteFact(SqliteWaitsForItself)]
    public async Task A_challenge_is_consumed_inside_the_callers_transaction()
    {
        var store = new PropsWebAuthnChallengeStore(_scopes, NullLogger<PropsWebAuthnChallengeStore>.Instance);
        var challenge = RandomNumberGenerator.GetBytes(32);

        var watch = Stopwatch.StartNew();
        var first = await CompleteInCallerTransactionAsync(store, challenge);
        var firstTook = watch.Elapsed;
        var second = await CompleteInCallerTransactionAsync(store, challenge);

        _output.WriteLine($"{nameof(PropsWebAuthnChallengeStore)} on {TestRedbSetup.SelectedProvider}: first completion {first} in {firstTook.TotalMilliseconds:0} ms, second {second}");
        first.Should().Be(WebAuthnConsumeResult.Ok, "a fresh challenge is consumed by the completion that presents it");
        second.Should().Be(WebAuthnConsumeResult.Replay, "a consumed challenge is refused");
    }

    /// <summary>
    /// The shape of a registration's completion for a user with no second factor yet: the caller opens a transaction on
    /// its own service, has no row to lock, consumes the challenge and commits.
    /// </summary>
    private async Task<WebAuthnConsumeResult> CompleteInCallerTransactionAsync(PropsWebAuthnChallengeStore store, byte[] challenge)
    {
        await using var scope = _scopes.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        await using var tx = await redb.Context.BeginTransactionAsync();
        var result = await store.ConsumeAsync(challenge, 42, "register", TimeSpan.FromMinutes(10));
        await tx.CommitAsync();
        return result;
    }
}
