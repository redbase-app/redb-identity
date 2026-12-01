using System.Security.Cryptography;
using AwesomeAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using redb.Core;
using redb.Core.Models.Entities;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.Services;

/// <summary>
/// Pepper rotation: the current pepper hashes everything new, previous peppers keep what was issued under them
/// verifiable, every new hash records its pepper id, and records without an id (issued before 4.8.0) are tried with
/// the current pepper, then the previous ones.
/// </summary>
public class PepperRotationTests
{
    private static readonly byte[] Old = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] New = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();

    private static RecoveryCodePepperProvider FromOptions(string? current, params string[]? previous) => new(
        Options.Create(new RedbIdentityOptions { RecoveryCodePepper = current, RecoveryCodePreviousPeppers = previous }),
        NullLogger<RecoveryCodePepperProvider>.Instance);

    // ── provider ─────────────────────────────────────────────────────────────

    [Fact]
    public void Without_previous_peppers_a_record_without_id_is_checked_with_the_current_pepper_only()
    {
        var provider = FromOptions(Convert.ToBase64String(New), null);

        provider.PreviousPepperIds.Should().BeEmpty();
        provider.PeppersFor(null).Should().ContainSingle().Which.Should().BeEquivalentTo(New);
    }

    [Fact]
    public void Previous_peppers_are_read_in_order_and_ids_tell_them_apart()
    {
        var third = RandomNumberGenerator.GetBytes(24);
        var provider = FromOptions(Convert.ToBase64String(New), Convert.ToBase64String(Old), Convert.ToBase64String(third));

        provider.PepperId.Should().Be(RecoveryCodePepperProvider.ComputeId(New)).And.HaveLength(16);
        provider.PreviousPepperIds.Should().Equal(RecoveryCodePepperProvider.ComputeId(Old), RecoveryCodePepperProvider.ComputeId(third));
        provider.PeppersFor(provider.PepperId).Should().ContainSingle().Which.Should().BeEquivalentTo(New);
        provider.PeppersFor(RecoveryCodePepperProvider.ComputeId(Old)).Should().ContainSingle().Which.Should().BeEquivalentTo(Old);
        provider.PeppersFor(null).Should().HaveCount(3);
        provider.PeppersFor("0123456789abcdef").Should().BeEmpty("a retired pepper is no longer configured");
    }

    [Theory]
    [InlineData("not base64!", "*RecoveryCodePreviousPeppers[0]*base64*")]
    [InlineData("AAAAAAAAAAA=", "*RecoveryCodePreviousPeppers[0]*16 bytes*")]
    [InlineData("", "*RecoveryCodePreviousPeppers[0]*empty*")]
    public void A_bad_previous_pepper_fails_the_start(string value, string message)
    {
        var act = () => FromOptions(Convert.ToBase64String(New), value);
        act.Should().Throw<InvalidOperationException>().WithMessage(message);
    }

    [Fact]
    public void The_current_pepper_or_a_repeat_in_the_previous_list_fails_the_start()
    {
        var current = () => FromOptions(Convert.ToBase64String(New), Convert.ToBase64String(New));
        current.Should().Throw<InvalidOperationException>().WithMessage("*[0] is the current RecoveryCodePepper*");

        var repeat = () => FromOptions(Convert.ToBase64String(New), Convert.ToBase64String(Old), Convert.ToBase64String(Old));
        repeat.Should().Throw<InvalidOperationException>().WithMessage("*[1] repeats an earlier entry*");
    }

    [Fact]
    public void A_link_token_hash_matches_through_its_own_pepper_or_through_the_fallback_without_id()
    {
        var hash = RecoveryCodePepperProvider.PepperedSha256Hex(Old, "token-1");
        var oldId = RecoveryCodePepperProvider.ComputeId(Old);
        var rotated = RecoveryCodePepperProvider.ForTesting(New, Old);
        var retired = RecoveryCodePepperProvider.ForTesting(New);

        rotated.MatchesTokenHash("token-1", hash, oldId).Should().BeTrue();
        rotated.MatchesTokenHash("token-1", hash, null).Should().BeTrue("a row from before 4.8.0 falls back to the previous pepper");
        rotated.MatchesTokenHash("token-2", hash, oldId).Should().BeFalse();
        retired.MatchesTokenHash("token-1", hash, oldId).Should().BeFalse("the pepper was removed");
        retired.MatchesTokenHash("token-1", hash, null).Should().BeFalse();
    }

    // ── MFA recovery codes ───────────────────────────────────────────────────

    private static MfaService Mfa(IRedbService redb, RecoveryCodePepperProvider peppers)
    {
        var dp = Microsoft.AspNetCore.DataProtection.DataProtectionProvider.Create("pepper-rotation-tests");
        return new MfaService(
            redb,
            [new TotpMfaMethod(new MfaSecretProtector(dp))],
            [],
            new MfaStateProtector(dp),
            new MfaSetupTokenProtector(dp),
            Options.Create(new RedbIdentityOptions { RecoveryCodePbkdf2Iterations = 1_000 }),
            peppers,
            NullLogger<MfaService>.Instance);
    }

    private static (IRedbService Redb, MfaProps Props) User()
    {
        var redb = Substitute.For<IRedbService>();
        var props = new MfaProps { Enabled = true, TotpConfirmed = true };
        var obj = new RedbObject<MfaProps>(props) { Id = 100 };
        obj.key = 1;
        MockRedbQuery.Setup(redb, new List<RedbObject<MfaProps>> { obj });
        return (redb, props);
    }

    [Fact]
    public async Task Codes_record_the_pepper_id_and_keep_the_hash_format_of_earlier_versions()
    {
        var (redb, props) = User();
        await Mfa(redb, RecoveryCodePepperProvider.ForTesting(Old)).RegenerateRecoveryCodesAsync(1);

        props.RecoveryCodesPepperId.Should().Be(RecoveryCodePepperProvider.ComputeId(Old));
        props.RecoveryCodes.Should().AllSatisfy(c => c.Split('$').Should().HaveCount(4, "pbkdf2$iterations$salt$hash, as 4.7 reads it"));
    }

    [Fact]
    public async Task A_code_issued_under_the_old_pepper_works_while_it_is_listed_and_fails_once_removed()
    {
        var (redb, props) = User();
        var codes = await Mfa(redb, RecoveryCodePepperProvider.ForTesting(Old)).RegenerateRecoveryCodesAsync(1);

        (await Mfa(redb, RecoveryCodePepperProvider.ForTesting(New, Old)).VerifyRecoveryCodeAsync(1, codes![0]))
            .Should().BeTrue("the old pepper is listed as previous");
        (await Mfa(redb, RecoveryCodePepperProvider.ForTesting(New)).VerifyRecoveryCodeAsync(1, codes[1]))
            .Should().BeFalse("the old pepper was removed");
        props.RecoveryCodes.Should().HaveCount(codes.Length - 1);
    }

    [Fact]
    public async Task A_set_without_pepper_id_falls_back_to_the_previous_peppers()
    {
        var (redb, props) = User();
        var codes = await Mfa(redb, RecoveryCodePepperProvider.ForTesting(Old)).RegenerateRecoveryCodesAsync(1);
        props.RecoveryCodesPepperId = null; // as written before 4.8.0

        (await Mfa(redb, RecoveryCodePepperProvider.ForTesting(Old)).VerifyRecoveryCodeAsync(1, codes![0]))
            .Should().BeTrue("no rotation: exactly the behaviour of earlier versions");
        (await Mfa(redb, RecoveryCodePepperProvider.ForTesting(New, Old)).VerifyRecoveryCodeAsync(1, codes[1]))
            .Should().BeTrue("the current pepper fails, the previous one matches");
    }

    [Fact]
    public async Task Regenerated_codes_use_the_current_pepper()
    {
        var (redb, props) = User();
        var rotated = Mfa(redb, RecoveryCodePepperProvider.ForTesting(New, Old));
        var codes = await rotated.RegenerateRecoveryCodesAsync(1);

        props.RecoveryCodesPepperId.Should().Be(RecoveryCodePepperProvider.ComputeId(New));
        (await Mfa(redb, RecoveryCodePepperProvider.ForTesting(New)).VerifyRecoveryCodeAsync(1, codes![0])).Should().BeTrue();
    }
}
