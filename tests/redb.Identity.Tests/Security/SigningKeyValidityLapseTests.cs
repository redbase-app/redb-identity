using System.Reflection;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation;
using redb.Core;
using redb.Core.Models.Entities;
using redb.Identity.Contracts.Routes;
using redb.Identity.Core.Health;
using redb.Identity.Core.Keys;
using redb.Identity.Core.Models;
using redb.Identity.Tests.Infrastructure;
using redb.Tsak.Contracts;
using Xunit;

namespace redb.Identity.Tests.Security;

/// <summary>
/// The keys the redb store mints are valid for 90 days, and nothing rotates them by itself. A deployment
/// that never called rotate reaches the end of that window with its keys still marked active: the start-up
/// bootstrap asked only "is there an active key", found one, and minted nothing, while the working set the
/// server signs and encrypts with takes only keys inside their window. The server was then left with no key.
/// <para>
/// Elapsed time is simulated by moving every stored key's <c>NotAfter</c> into the past, which is what the
/// store compares against the present. Two moments are asked: a restart (the bootstrap of both kinds that
/// <c>SigningKeyInitListener</c> runs) and a node that stays up (its cached options dropped, as the
/// <see cref="SigningKeyWindowWatch"/> does at <c>NotAfter</c>). Either way the server must sign again, with a
/// new key, and stay healthy; nodes that heal the same lapse at once must leave one active key.
/// </para>
/// </summary>
[Collection("PostgresCollection")]
public sealed class SigningKeyValidityLapseTests : IClassFixture<PropsSigningKeyStoreFixture>
{
    private readonly PropsSigningKeyStoreFixture _fx;

    public SigningKeyValidityLapseTests(PropsSigningKeyStoreFixture fx) => _fx = fx;

    [Fact]
    public async Task After_every_key_has_lapsed_a_restart_mints_new_keys_and_the_server_signs_again()
    {
        var lapsed = await LapseEveryKeyAsync();
        try
        {
            InvalidateOptions();

            // The restart: what SigningKeyInitListener runs at module start.
            await _fx.Store.EnsureBootstrappedAsync("signing");
            await _fx.Store.EnsureBootstrappedAsync("encryption");
            InvalidateOptions();

            await ServerSignsAsync("a restart after the keys lapsed");
        }
        finally
        {
            await RestoreAsync(lapsed);
        }
    }

    [Fact]
    public async Task After_every_key_has_lapsed_a_running_server_signs_again_without_a_restart()
    {
        var lapsed = await LapseEveryKeyAsync();
        try
        {
            // No bootstrap: only what the window watch does at NotAfter, dropping the cached options. The
            // next options read (the token request) has to heal the store by itself.
            InvalidateOptions();

            await ServerSignsAsync("a node that stayed up past the keys' NotAfter");
            (await ActiveInWindowCountAsync("signing")).Should().Be(1);
            (await ActiveInWindowCountAsync("encryption")).Should().Be(1);
        }
        finally
        {
            await RestoreAsync(lapsed);
        }
    }

    [Fact]
    public async Task After_the_signing_key_has_lapsed_the_jwks_is_never_empty()
    {
        var lapsed = await LapseEveryKeyAsync();
        try
        {
            // A JWKS read before any token request has rebuilt the options.
            var answer = await _fx.Request(IdentityEndpoints.Jwks, new Dictionary<string, string>());
            var json = answer switch
            {
                byte[] bytes => JsonDocument.Parse(bytes),
                string text => JsonDocument.Parse(text),
                _ => throw new InvalidOperationException($"unexpected JWKS answer {answer?.GetType().Name ?? "null"}"),
            };
            json.RootElement.GetProperty("keys").GetArrayLength().Should().Be(1,
                "the lapsed key leaves the JWKS and its successor takes its place");
        }
        finally
        {
            await RestoreAsync(lapsed);
        }
    }

    [Fact]
    public async Task Nodes_healing_the_same_lapse_at_once_leave_one_active_key()
    {
        var lapsed = await LapseEveryKeyAsync();
        try
        {
            // Four stores on one database stand for four nodes; each asks twice, all at once.
            var scopes = _fx.ServiceProvider.GetRequiredService<IServiceScopeFactory>();
            var nodes = Enumerable.Range(0, 4)
                .Select(_ => new PropsSigningKeyStore(scopes, NullLogger<PropsSigningKeyStore>.Instance))
                .ToList();
            await Task.WhenAll(nodes.Concat(nodes).Select(n => Task.Run(() => n.EnsureBootstrappedAsync("signing"))));

            (await ActiveInWindowCountAsync("signing")).Should().Be(1,
                "the database lets one successor of the lapsed key in, however many nodes ask");
            (await ActiveCountAsync("signing")).Should().Be(1, "the lapsed key is demoted");
        }
        finally
        {
            await RestoreAsync(lapsed);
        }
    }

    /// <summary>
    /// The race itself, made deterministic: an embedded database serialises the writers of the test above, so
    /// it cannot show two nodes passing the check before either writes. Here the database already holds a row
    /// under the succession key the node is about to write - the key named after the newest row of the kind -
    /// while the check still finds no active key in its window (the planted row is inactive and lapsed). That
    /// is the state of the node that loses the race: it must add no second key and must not fail.
    /// </summary>
    [Fact]
    public async Task A_node_that_loses_the_succession_write_adds_no_second_key()
    {
        var lapsed = await LapseEveryKeyAsync();
        try
        {
            await using (var scope = _fx.ServiceProvider.CreateAsyncScope())
            {
                var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
                var template = (await redb.Query<SigningKeyProps>().ToListAsync())
                    .First(r => r.Props.KeyKind == "signing");
                // Saved last, this row is the newest of the kind, so its own kid names the succession key.
                var kid = "k_other_node_" + Guid.NewGuid().ToString("N");
                var taken = new RedbObject<SigningKeyProps>(new SigningKeyProps
                {
                    Kid = kid,
                    KeyKind = "signing",
                    Algorithm = template.Props.Algorithm,
                    EncryptedPem = template.Props.EncryptedPem,
                    NotBefore = template.Props.NotBefore,
                    NotAfter = template.Props.NotAfter,
                    IsActive = false,
                });
                taken.name = kid;
                taken.value_unique = $"signing-key:signing:after:{kid}";
                await redb.SaveAsync(taken);
                lapsed = lapsed.Append(taken.Id).ToList();
            }

            var act = () => _fx.Store.EnsureBootstrappedAsync("signing");
            await act.Should().NotThrowAsync("losing the write means another node minted the key");
            (await ActiveInWindowCountAsync("signing")).Should().Be(0,
                "the loser mints nothing: the key is the winner's to write");
            (await ActiveCountAsync("signing")).Should().Be(1,
                "the loser demotes nothing either; the winner does");
        }
        finally
        {
            // Release the planted key, or the restore below computes the same succession key and loses too.
            await using (var scope = _fx.ServiceProvider.CreateAsyncScope())
            {
                var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
                var planted = (await redb.Query<SigningKeyProps>().ToListAsync())
                    .Where(r => r.Props.Kid.StartsWith("k_other_node_", StringComparison.Ordinal) && r.value_unique is not null);
                foreach (var row in planted)
                {
                    row.value_unique = null;
                    await redb.SaveAsync(row);
                }
            }
            await RestoreAsync(lapsed);
        }
    }

    /// <summary>
    /// Another node heals the lapse between the two reads of this node's bootstrap. The node must keep the other
    /// node's key: the newest row it names in the succession key has to be the one its decision was made on, or it
    /// would succeed the key that was minted a moment ago with a second one.
    /// </summary>
    [Fact]
    public async Task A_key_minted_between_the_reads_of_a_bootstrap_is_not_succeeded_by_a_second_one()
    {
        var lapsed = await LapseEveryKeyAsync();
        try
        {
            var otherNodeRan = false;
            var scopes = new InterceptedScopeFactory(_fx.ServiceProvider.GetRequiredService<IServiceScopeFactory>(), read =>
            {
                if (read != 2) return;
                otherNodeRan = true;
                Task.Run(() => _fx.Store.EnsureBootstrappedAsync("signing")).GetAwaiter().GetResult();
            });

            await new PropsSigningKeyStore(scopes, NullLogger<PropsSigningKeyStore>.Instance).EnsureBootstrappedAsync("signing");

            otherNodeRan.Should().BeTrue("the bootstrap reads the keys twice before it mints one");
            await using var scope = _fx.ServiceProvider.CreateAsyncScope();
            var now = DateTimeOffset.UtcNow;
            var minted = (await scope.ServiceProvider.GetRequiredService<IRedbService>().Query<SigningKeyProps>().ToListAsync())
                .Where(r => r.Props.KeyKind == "signing" && r.Props.NotAfter > now)
                .ToList();
            minted.Should().ContainSingle("one lapse is healed by one key")
                .Which.Props.IsActive.Should().BeTrue("the other node's key stays the active one");
        }
        finally
        {
            await RestoreAsync(lapsed);
        }
    }

    [Fact]
    public async Task The_window_watch_drops_the_cached_options_when_its_moment_comes()
    {
        var monitor = _fx.ServiceProvider.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>();
        var before = monitor.CurrentValue;
        monitor.CurrentValue.Should().BeSameAs(before, "the options are cached between reads");

        _fx.ServiceProvider.GetRequiredService<SigningKeyWindowWatch>().Arm(DateTimeOffset.UtcNow.AddMilliseconds(200));
        await Task.Delay(TimeSpan.FromSeconds(1));

        monitor.CurrentValue.Should().NotBeSameAs(before, "the watch dropped the cached options at the armed moment");
    }

    private async Task ServerSignsAsync(string situation)
    {
        var problems = new List<string>();
        var mintSeen = "no token";

        try
        {
            var options = _fx.ServiceProvider.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
            if (options.SigningCredentials.Count == 0)
                problems.Add("OpenIddict holds no signing credential");
            if (options.EncryptionCredentials.Count == 0)
                problems.Add("OpenIddict holds no encryption credential");
        }
        catch (InvalidOperationException ex)
        {
            problems.Add($"OpenIddict's options cannot be built: {FirstLine(ex.Message)}");
        }

        try
        {
            var mint = await _fx.Request(IdentityEndpoints.Token, new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = PropsSigningKeyStoreFixture.ClientId,
                ["client_secret"] = PropsSigningKeyStoreFixture.ClientSecret,
                ["scope"] = PropsSigningKeyStoreFixture.Scope,
            });
            if (mint is not Dictionary<string, object?> answer || !answer.ContainsKey("access_token"))
                problems.Add($"the token request was not answered with a token: {Describe(mint)}");
            else
                mintSeen = "a token was issued";
        }
        catch (Exception ex)
        {
            problems.Add($"the token request failed: {ex.GetType().Name}: {FirstLine(ex.Message)}");
        }

        var health = await new IdentityHealthContributor(_fx.ServiceProvider, NullLogger<IdentityHealthContributor>.Instance)
            .CheckHealthAsync(CancellationToken.None);
        if (health == HealthStatus.Unhealthy)
            problems.Add("the health probe reports Unhealthy");

        problems.Should().BeEmpty(
            "{0} must leave a server that signs (token request: {1}; health: {2})",
            situation, mintSeen, health);
    }

    /// <summary>
    /// Moves every stored key's validity window to end a minute ago, leaving <c>IsActive</c> as it is, and
    /// returns the ids of the rows it moved.
    /// </summary>
    private async Task<IReadOnlyList<long>> LapseEveryKeyAsync()
    {
        await using var scope = _fx.ServiceProvider.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var rows = await redb.Query<SigningKeyProps>().ToListAsync();
        rows.Should().NotBeEmpty("the fixture bootstraps both kinds of key");
        var now = DateTimeOffset.UtcNow;
        foreach (var row in rows)
        {
            row.Props.NotBefore = now.AddDays(-91);
            row.Props.NotAfter = now.AddMinutes(-1);
            await redb.SaveAsync(row);
        }
        return rows.Select(r => r.Id).ToList();
    }

    /// <summary>
    /// Leaves the store as a fresh one: the lapsed rows stop being active and both kinds are bootstrapped,
    /// so the other tests of this database find exactly one active key of each kind, before and after the fix.
    /// </summary>
    private async Task RestoreAsync(IReadOnlyList<long> lapsed)
    {
        await using (var scope = _fx.ServiceProvider.CreateAsyncScope())
        {
            var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
            var rows = await redb.Query<SigningKeyProps>().ToListAsync();
            foreach (var row in rows.Where(r => lapsed.Contains(r.Id) && r.Props.IsActive))
            {
                row.Props.IsActive = false;
                await redb.SaveAsync(row);
            }
        }
        await _fx.Store.EnsureBootstrappedAsync("signing");
        await _fx.Store.EnsureBootstrappedAsync("encryption");
        InvalidateOptions();
    }

    private async Task<int> ActiveInWindowCountAsync(string kind)
    {
        var now = DateTimeOffset.UtcNow;
        await using var scope = _fx.ServiceProvider.CreateAsyncScope();
        var rows = await scope.ServiceProvider.GetRequiredService<IRedbService>().Query<SigningKeyProps>().ToListAsync();
        return rows.Count(r => r.Props.KeyKind == kind && r.Props.IsActive && r.Props.NotAfter > now);
    }

    private async Task<int> ActiveCountAsync(string kind)
    {
        await using var scope = _fx.ServiceProvider.CreateAsyncScope();
        var rows = await scope.ServiceProvider.GetRequiredService<IRedbService>().Query<SigningKeyProps>().ToListAsync();
        return rows.Count(r => r.Props.KeyKind == kind && r.Props.IsActive);
    }

    private void InvalidateOptions()
    {
        _fx.ServiceProvider.GetService<IOptionsMonitorCache<OpenIddictServerOptions>>()?.TryRemove(Options.DefaultName);
        _fx.ServiceProvider.GetService<IOptionsMonitorCache<OpenIddictValidationOptions>>()?.TryRemove(Options.DefaultName);
    }

    /// <summary>Scopes whose <see cref="IRedbService"/> reports each query of the signing keys before it is built.</summary>
    private sealed class InterceptedScopeFactory(IServiceScopeFactory inner, Action<int> beforeRead) : IServiceScopeFactory
    {
        public IServiceScope CreateScope() => new Scope(inner.CreateAsyncScope(), beforeRead);

        private sealed class Scope(AsyncServiceScope inner, Action<int> beforeRead) : IServiceScope, IServiceProvider, IAsyncDisposable
        {
            private readonly IRedbService _redb = KeyReadInterceptor.Wrap(inner.ServiceProvider.GetRequiredService<IRedbService>(), beforeRead);

            public IServiceProvider ServiceProvider => this;

            public object? GetService(Type serviceType)
                => serviceType == typeof(IRedbService) ? _redb : inner.ServiceProvider.GetService(serviceType);

            public void Dispose() => inner.Dispose();

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }

    /// <summary>Passes every call to the real service; a query of the signing keys is counted and reported first.</summary>
    public class KeyReadInterceptor : DispatchProxy
    {
        private IRedbService _inner = null!;
        private Action<int> _beforeRead = null!;
        private int _reads;

        public static IRedbService Wrap(IRedbService inner, Action<int> beforeRead)
        {
            var proxy = Create<IRedbService, KeyReadInterceptor>();
            var self = (KeyReadInterceptor)(object)proxy;
            self._inner = inner;
            self._beforeRead = beforeRead;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod is { Name: "Query", IsGenericMethod: true }
                && targetMethod.GetGenericArguments()[0] == typeof(SigningKeyProps))
                _beforeRead(++_reads);
            return targetMethod!.Invoke(_inner, BindingFlags.DoNotWrapExceptions, null, args, null);
        }
    }

    private static string FirstLine(string text) => text.Split('\n')[0].Trim();

    private static string Describe(object? answer) => answer switch
    {
        Dictionary<string, object?> d => string.Join(", ", d.Select(kv => $"{kv.Key}={kv.Value}")),
        null => "null",
        _ => answer.ToString() ?? answer.GetType().Name,
    };
}
