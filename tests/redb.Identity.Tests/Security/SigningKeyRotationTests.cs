using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation;
using redb.Core;
using redb.Core.Models.Entities;
using redb.Identity.Contracts.Routes;
using redb.Identity.Core;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Health;
using redb.Identity.Core.Keys;
using redb.Identity.Core.Models;
using redb.Identity.Core.Routes;
using redb.Identity.Core.Routes.Processors;
using redb.Identity.Tests.Infrastructure;
using redb.Route.Abstractions;
using redb.Route.Core;
using redb.Route.Definitions;
using Xunit;

namespace redb.Identity.Tests.Security;

/// <summary>
/// Automatic rotation of the props signing-key store. A key is "aged" by moving its window so that its
/// <c>NotAfter</c> lies the wanted distance ahead, which is what the store compares against the present; the
/// rotation job's tick is its processor, run directly. Every test starts from a store with exactly one active
/// key of each kind.
/// </summary>
[Collection("PostgresCollection")]
public sealed class SigningKeyRotationTests : IClassFixture<PropsSigningKeyStoreFixture>, IAsyncLifetime
{
    private const string PlantedPrefix = "k_planted_";

    private readonly PropsSigningKeyStoreFixture _fx;

    public SigningKeyRotationTests(PropsSigningKeyStoreFixture fx) => _fx = fx;

    // Every test starts from, and leaves behind, a store with one active key per kind and nothing published
    // ahead: the other test classes of this database read "the active key" as "the key that signs".
    public Task InitializeAsync() => ResetAsync();

    public Task DisposeAsync() => ResetAsync();

    private RedbIdentityOptions Options => _fx.ServiceProvider.GetRequiredService<IOptions<RedbIdentityOptions>>().Value;

    [Fact]
    public async Task A_due_key_gets_a_successor_that_is_published_and_trusted_before_it_signs()
    {
        await ResetAsync();
        var current = await ActiveRowAsync("signing");
        await AgeAsync(current.Id, TimeSpan.FromDays(1));
        InvalidateOptions();

        await TickAsync();

        var successor = await ActiveRowAsync("signing");
        successor.Props.Kid.Should().NotBe(current.Props.Kid, "the job minted a successor");
        successor.Props.NotBefore.Should().BeCloseTo(DateTimeOffset.UtcNow + Options.SigningKeyRotation.PublishAhead, TimeSpan.FromMinutes(1));
        successor.Props.NotAfter.Should().BeCloseTo(successor.Props.NotBefore + Options.SigningKeyRotation.KeyLifetime, TimeSpan.FromSeconds(1));
        (await RowAsync(current.Id)).Props.IsActive.Should().BeFalse("the current key is demoted");

        var options = ServerOptions();
        options.SigningCredentials[0].Key.KeyId.Should().Be(current.Props.Kid, "the current key keeps signing until the successor's NotBefore");
        options.SigningCredentials.Select(c => c.Key.KeyId).Should().Contain(successor.Props.Kid, "the successor validates already");
        options.SigningCredentials[^1].Key.KeyId.Should().Be(successor.Props.Kid, "a successor ahead of its window is never picked for minting");
        (await JwksKidsAsync()).Should().Contain([current.Props.Kid, successor.Props.Kid], "the JWKS publishes the successor ahead of use");

        KidOf(await MintAsync()).Should().Be(current.Props.Kid);
    }

    [Fact]
    public async Task From_the_successors_NotBefore_it_signs_and_tokens_of_the_old_key_still_validate()
    {
        await ResetAsync();
        var current = await ActiveRowAsync("signing");
        await AgeAsync(current.Id, TimeSpan.FromDays(1));
        InvalidateOptions();
        await TickAsync();
        var oldToken = await MintAsync();
        KidOf(oldToken).Should().Be(current.Props.Kid);

        // The successor's moment comes.
        var successor = await ActiveRowAsync("signing");
        await UpdateRowAsync(successor.Id, p => p.NotBefore = DateTimeOffset.UtcNow.AddSeconds(-1));
        InvalidateOptions();

        KidOf(await MintAsync()).Should().Be(successor.Props.Kid, "the successor signs from its NotBefore");
        (await IntrospectedActiveAsync(oldToken)).Should().BeTrue("the old key validates until its own NotAfter");
    }

    [Fact]
    public async Task A_key_retired_after_a_rotation_read_it_stays_retired_when_the_rotation_demotes_it()
    {
        await ResetAsync();
        // A rotation has read the active keys it is about to demote.
        var readByRotation = await ActiveRowAsync("signing");

        // The key is retired before the rotation writes.
        (await _fx.Store.RetireAsync(readByRotation.Props.Kid)).Should().BeTrue();
        var retired = await RowAsync(readByRotation.Id);
        retired.Props.NotAfter.Should().BeOnOrBefore(DateTimeOffset.UtcNow);

        var demoted = await _fx.ServiceProvider.UseRedbAsync(redb => PropsSigningKeyStore.DemoteAsync(redb, [readByRotation.Id]));

        demoted.Should().Be(0, "the retirement already took the key out of use");
        var after = await RowAsync(readByRotation.Id);
        after.Props.NotAfter.Should().Be(retired.Props.NotAfter, "the rotation does not write back the end it read before the retirement");
        after.Props.IsActive.Should().BeFalse();
        (await _fx.Store.GetAllAsync()).Select(k => k.Kid).Should().NotContain(readByRotation.Props.Kid,
            "a retired key is out of the JWKS and validates nothing");
    }

    [Fact]
    public async Task A_key_that_is_not_due_is_left_alone()
    {
        await ResetAsync();
        var before = await RowCountAsync();

        await TickAsync();

        (await RowCountAsync()).Should().Be(before, "a key with 90 days left is not due");
    }

    [Fact]
    public async Task The_upgrade_case_mints_one_successor_per_kind_however_many_nodes_and_ticks()
    {
        await ResetAsync();
        // The first start of the new version finds keys already inside RotateBefore.
        foreach (var kind in new[] { "signing", "encryption" })
            await AgeAsync((await ActiveRowAsync(kind)).Id, TimeSpan.FromDays(3));
        var before = await RowCountAsync();

        // Start: the heal of every node, then the job of several nodes (a leader change), several ticks each.
        var scopes = _fx.ServiceProvider.GetRequiredService<IServiceScopeFactory>();
        var nodes = Enumerable.Range(0, 3)
            .Select(_ => new PropsSigningKeyStore(scopes, NullLogger<PropsSigningKeyStore>.Instance))
            .ToList();
        foreach (var node in nodes)
        {
            await node.EnsureBootstrappedAsync("signing");
            await node.EnsureBootstrappedAsync("encryption");
        }
        await Task.WhenAll(nodes.SelectMany(n => Enumerable.Range(0, 2).Select(_ => Task.Run(() => TickAsync(n)))));
        foreach (var node in nodes)
            await TickAsync(node);

        (await RowCountAsync()).Should().Be(before + 2, "one successor per kind, not one per node or per tick, and the heal minted nothing");
        (await ActiveCountAsync("signing")).Should().Be(1);
        (await ActiveCountAsync("encryption")).Should().Be(1);
    }

    [Fact]
    public async Task A_node_that_found_the_key_due_before_another_node_rotated_it_mints_nothing()
    {
        await ResetAsync();
        var current = await ActiveRowAsync("signing");
        await AgeAsync(current.Id, TimeSpan.FromDays(3));
        // Node A has read the store: the current key is the newest of its kind, and it is due.
        var readByA = await RowAsync(current.Id);

        // Node B rotates before node A writes.
        await TickAsync();
        var successor = await ActiveRowAsync("signing");
        successor.Props.Kid.Should().NotBe(current.Props.Kid);
        var before = await RowCountAsync();

        // Node A writes on what it read. Naming the successor after a row read now (node B's) would let it in.
        var nodeA = new PropsSigningKeyStore(_fx.ServiceProvider.GetRequiredService<IServiceScopeFactory>(), NullLogger<PropsSigningKeyStore>.Instance);
        await using var scope = _fx.ServiceProvider.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var protector = services.GetRequiredService<IDataProtectionProvider>().CreateProtector(PropsSigningKeyStore.ProtectorPurpose);
        var minted = await nodeA.MintSuccessorAsync(services, services.GetRequiredService<IRedbService>(), protector, "signing",
            DateTimeOffset.UtcNow.AddDays(1), readByA);

        minted.Won.Should().BeFalse("node B already wrote the successor of the key node A found due");
        minted.Row.Props.Kid.Should().Be(successor.Props.Kid, "the loser continues with the winner's key");
        (await RowCountAsync()).Should().Be(before, "the loser mints nothing");
        (await ActiveCountAsync("signing")).Should().Be(1);
    }

    [Fact]
    public async Task The_upgrade_case_with_lapsed_keys_heals_once_and_the_job_adds_nothing()
    {
        await ResetAsync();
        foreach (var kind in new[] { "signing", "encryption" })
        {
            var row = await ActiveRowAsync(kind);
            await UpdateRowAsync(row.Id, p =>
            {
                p.NotBefore = DateTimeOffset.UtcNow.AddDays(-91);
                p.NotAfter = DateTimeOffset.UtcNow.AddMinutes(-1);
            });
        }
        var before = await RowCountAsync();

        await _fx.Store.EnsureBootstrappedAsync("signing");
        await _fx.Store.EnsureBootstrappedAsync("encryption");
        await TickAsync();
        await TickAsync();

        (await RowCountAsync()).Should().Be(before + 2, "the heal mints one key per kind; the fresh keys are not due");
        (await ActiveCountAsync("signing")).Should().Be(1);
    }

    [Fact]
    public async Task A_rotation_that_loses_the_succession_write_returns_the_winners_key_and_mints_nothing()
    {
        await ResetAsync();
        var template = await ActiveRowAsync("signing");
        var plantedKid = PlantedPrefix + Guid.NewGuid().ToString("N");
        // Saved last, the planted row is the newest of the kind, so the rotation computes the succession key it
        // already holds: the state of the writer that lost a race.
        await _fx.ServiceProvider.UseRedbAsync(async redb =>
        {
            var planted = new RedbObject<SigningKeyProps>(new SigningKeyProps
            {
                Kid = plantedKid,
                KeyKind = "signing",
                Algorithm = template.Props.Algorithm,
                EncryptedPem = template.Props.EncryptedPem,
                NotBefore = template.Props.NotBefore,
                NotAfter = template.Props.NotAfter,
                IsActive = false,
            });
            planted.name = plantedKid;
            planted.value_unique = $"signing-key:signing:after:{plantedKid}";
            await redb.SaveAsync(planted);
        });
        var before = await RowCountAsync();

        var returned = await _fx.Store.RotateAsync("signing");

        returned.Kid.Should().Be(plantedKid, "the loser returns the winner's key");
        (await RowCountAsync()).Should().Be(before, "the loser mints nothing");
        (await ActiveRowAsync("signing")).Props.Kid.Should().Be(template.Props.Kid, "the loser demotes nothing");
    }

    [Fact]
    public async Task A_shorter_KeyLifetime_applies_to_new_keys_only()
    {
        await ResetAsync();
        var existing = await ActiveRowAsync("signing");
        var rotation = Options.SigningKeyRotation;
        var saved = rotation.KeyLifetime;
        try
        {
            rotation.KeyLifetime = TimeSpan.FromDays(30);
            var rotated = await _fx.Store.RotateAsync("signing");

            rotated.NotAfter.Should().BeCloseTo(rotated.NotBefore + TimeSpan.FromDays(30), TimeSpan.FromSeconds(1));
            (await RowAsync(existing.Id)).Props.NotAfter.Should().Be(existing.Props.NotAfter, "a stored key keeps the NotAfter it was minted with");
        }
        finally
        {
            rotation.KeyLifetime = saved;
        }
    }

    [Fact]
    public async Task A_key_minted_elsewhere_is_picked_up_at_the_next_recheck()
    {
        await ResetAsync();
        var monitor = _fx.ServiceProvider.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>();
        var built = monitor.CurrentValue;
        var watch = _fx.ServiceProvider.GetRequiredService<SigningKeyWindowWatch>();
        var store = (PropsSigningKeyStore)_fx.Store;
        watch.Arm(DateTimeOffset.UtcNow.AddDays(1), await store.ListLiveKidsAsync(), TimeSpan.FromMilliseconds(200));

        await Task.Delay(TimeSpan.FromMilliseconds(700));
        monitor.CurrentValue.Should().BeSameAs(built, "nothing changed in the store, so the re-check keeps the options");

        // Another node writes a key: a row this node did not write and did not invalidate for.
        var foreign = await ActiveRowAsync("encryption");
        await _fx.ServiceProvider.UseRedbAsync(async redb =>
        {
            var copy = new RedbObject<SigningKeyProps>(new SigningKeyProps
            {
                Kid = PlantedPrefix + Guid.NewGuid().ToString("N"),
                KeyKind = "encryption",
                Algorithm = foreign.Props.Algorithm,
                EncryptedPem = foreign.Props.EncryptedPem,
                NotBefore = DateTimeOffset.UtcNow.AddHours(2),
                NotAfter = DateTimeOffset.UtcNow.AddDays(90),
                IsActive = false,
            });
            copy.name = copy.Props.Kid;
            await redb.SaveAsync(copy);
        });
        await Task.Delay(TimeSpan.FromMilliseconds(700));

        monitor.CurrentValue.Should().NotBeSameAs(built, "the re-check saw a kid the options were not built from");
    }

    [Fact]
    public void The_rotation_job_is_a_leader_only_route_and_is_absent_when_disabled()
    {
        RouteOf(enabled: true).Should().NotBeNull().And.Match<RouteDefinition>(r => r.GetCluster(), "only the leader rotates");
        RouteOf(enabled: false).Should().BeNull("Enabled=false leaves only the heal, as before automatic rotation");
    }

    [Fact]
    public void A_rotation_window_that_does_not_fit_in_a_key_lifetime_is_refused_at_registration()
    {
        var options = new RedbIdentityOptions
        {
            UsePropsSigningKeyStore = true,
            SigningKeyRotation = { KeyLifetime = TimeSpan.FromDays(10) },
        };
        var register = () => ((IServiceCollection)new ServiceCollection()).AddRedbIdentityServer(options);

        register.Should().Throw<InvalidOperationException>().WithMessage("*KeyLifetime*RotateBefore*PublishAhead*");
    }

    [Fact]
    public void A_rotation_window_shorter_than_the_token_lifetimes_is_reported_and_a_derived_one_is_not()
    {
        var derived = new RedbIdentityOptions { UsePropsSigningKeyStore = true };
        IdentityHealthContributor.RotationWindowShortfall(derived).Should().BeNull("the derived window covers the token lifetimes");
        derived.SigningKeyRotation.EffectiveRotateBefore(derived).Should().Be(
            derived.RefreshTokenLifetime + SigningKeyRotationOptions.ClockSkew
            + derived.SigningKeyRotation.PublishAhead + derived.SigningKeyRotation.CheckInterval);

        var tooShort = new RedbIdentityOptions { UsePropsSigningKeyStore = true, SigningKeyRotation = { RotateBefore = TimeSpan.FromDays(7) } };
        IdentityHealthContributor.RotationWindowShortfall(tooShort).Should().NotBeNull("7 days do not cover 14-day refresh tokens");

        var disabled = new RedbIdentityOptions { UsePropsSigningKeyStore = true, SigningKeyRotation = { Enabled = false, RotateBefore = TimeSpan.FromDays(7) } };
        IdentityHealthContributor.RotationWindowShortfall(disabled).Should().BeNull("nothing rotates automatically");
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Ends every stored key and bootstraps both kinds afresh: one active key per kind, nothing ahead. Planted
    /// rows give back their succession key first, or the bootstrap would compute it and lose.
    /// </summary>
    private async Task ResetAsync()
    {
        await _fx.ServiceProvider.UseRedbAsync(async redb =>
        {
            var past = DateTimeOffset.UtcNow.AddSeconds(-1);
            foreach (var row in await redb.Query<SigningKeyProps>().ToListAsync())
            {
                if (row.Props.Kid.StartsWith(PlantedPrefix, StringComparison.Ordinal)) row.value_unique = null;
                if (row.Props.NotBefore > past) row.Props.NotBefore = past.AddSeconds(-1);
                row.Props.NotAfter = past;
                row.Props.IsActive = false;
                await redb.SaveAsync(row);
            }
        });
        await _fx.Store.EnsureBootstrappedAsync("signing");
        await _fx.Store.EnsureBootstrappedAsync("encryption");
        InvalidateOptions();
    }

    private Task TickAsync() => TickAsync(_fx.Store);

    private Task TickAsync(ISigningKeyStore store)
        => new SigningKeyRotationProcessor(store, Options, NullLogger.Instance).Process(new TestExchange());

    /// <summary>Moves a key's window so that <paramref name="left"/> remains before its NotAfter.</summary>
    private Task AgeAsync(long id, TimeSpan left) => UpdateRowAsync(id, p =>
    {
        var lifetime = p.NotAfter - p.NotBefore;
        p.NotAfter = DateTimeOffset.UtcNow + left;
        p.NotBefore = p.NotAfter - lifetime;
    });

    private Task UpdateRowAsync(long id, Action<SigningKeyProps> change) => _fx.ServiceProvider.UseRedbAsync(async redb =>
    {
        var row = (await redb.Query<SigningKeyProps>().ToListAsync()).Single(r => r.Id == id);
        change(row.Props);
        await redb.SaveAsync(row);
    });

    private Task<RedbObject<SigningKeyProps>> RowAsync(long id) => _fx.ServiceProvider.UseRedbAsync(async redb =>
        (await redb.Query<SigningKeyProps>().ToListAsync()).Single(r => r.Id == id));

    private Task<RedbObject<SigningKeyProps>> ActiveRowAsync(string kind) => _fx.ServiceProvider.UseRedbAsync(async redb =>
    {
        var now = DateTimeOffset.UtcNow;
        return (await redb.Query<SigningKeyProps>().ToListAsync())
            .Single(r => r.Props.KeyKind == kind && r.Props.IsActive && r.Props.NotAfter > now);
    });

    private Task<int> ActiveCountAsync(string kind) => _fx.ServiceProvider.UseRedbAsync(async redb =>
    {
        var now = DateTimeOffset.UtcNow;
        return (await redb.Query<SigningKeyProps>().ToListAsync())
            .Count(r => r.Props.KeyKind == kind && r.Props.IsActive && r.Props.NotAfter > now);
    });

    private Task<int> RowCountAsync() => _fx.ServiceProvider.UseRedbAsync(async redb =>
        (await redb.Query<SigningKeyProps>().ToListAsync()).Count);

    private OpenIddictServerOptions ServerOptions()
        => _fx.ServiceProvider.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;

    private void InvalidateOptions()
    {
        _fx.ServiceProvider.GetService<IOptionsMonitorCache<OpenIddictServerOptions>>()?.TryRemove(Microsoft.Extensions.Options.Options.DefaultName);
        _fx.ServiceProvider.GetService<IOptionsMonitorCache<OpenIddictValidationOptions>>()?.TryRemove(Microsoft.Extensions.Options.Options.DefaultName);
    }

    private RouteDefinition? RouteOf(bool enabled)
    {
        var options = new RedbIdentityOptions
        {
            UsePropsSigningKeyStore = true,
            SigningKeyRotation = { Enabled = enabled },
        };
        var builder = new IdentityCoreRouteBuilder(_fx.ServiceProvider, Microsoft.Extensions.Options.Options.Create(options));
        ((IRouteBuilder)builder).Configure(null!);
        return builder.Definitions.FirstOrDefault(d => d.GetRouteId() == "identity-signing-key-rotation");
    }

    private async Task<IReadOnlyList<string>> JwksKidsAsync()
    {
        var answer = await _fx.Request(IdentityEndpoints.Jwks, new Dictionary<string, string>());
        using var json = answer switch
        {
            byte[] bytes => JsonDocument.Parse(bytes),
            string text => JsonDocument.Parse(text),
            _ => throw new InvalidOperationException($"unexpected JWKS answer {answer?.GetType().Name ?? "null"}"),
        };
        return json.RootElement.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()!).ToList();
    }

    private async Task<string> MintAsync()
    {
        var result = await _fx.Request(IdentityEndpoints.Token, new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = PropsSigningKeyStoreFixture.ClientId,
            ["client_secret"] = PropsSigningKeyStoreFixture.ClientSecret,
            ["scope"] = PropsSigningKeyStoreFixture.Scope,
        });
        var response = result.Should().BeOfType<Dictionary<string, object?>>().Subject;
        response.Should().NotContainKey("error");
        return response["access_token"]!.ToString()!;
    }

    private async Task<bool> IntrospectedActiveAsync(string accessToken)
    {
        var result = await _fx.Request(IdentityEndpoints.Introspect, new Dictionary<string, string>
        {
            ["token"] = accessToken,
            ["client_id"] = PropsSigningKeyStoreFixture.ClientId,
            ["client_secret"] = PropsSigningKeyStoreFixture.ClientSecret,
        });
        var response = result.Should().BeOfType<Dictionary<string, object?>>().Subject;
        if (response.TryGetValue("error", out var error))
        {
            error.Should().Be("invalid_token");
            return false;
        }
        return response["active"] is true or "true" or "True";
    }

    private static string KidOf(string jws)
    {
        var header = jws.Split('.')[0].Replace('-', '+').Replace('_', '/');
        header = header.PadRight(header.Length + (4 - header.Length % 4) % 4, '=');
        using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(header)));
        return doc.RootElement.GetProperty("kid").GetString()!;
    }
}

internal static class SigningKeyRotationTestExtensions
{
    public static async Task<T> UseRedbAsync<T>(this IServiceProvider services, Func<IRedbService, Task<T>> body)
    {
        await using var scope = services.CreateAsyncScope();
        return await body(scope.ServiceProvider.GetRequiredService<IRedbService>());
    }

    public static async Task UseRedbAsync(this IServiceProvider services, Func<IRedbService, Task> body)
    {
        await using var scope = services.CreateAsyncScope();
        await body(scope.ServiceProvider.GetRequiredService<IRedbService>());
    }
}
