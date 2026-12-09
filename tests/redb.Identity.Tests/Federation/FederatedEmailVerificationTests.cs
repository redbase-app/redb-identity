using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using redb.Core.Models.Users;
using redb.Core.Query;
using redb.Identity.Contracts.Configuration;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.Federation;

/// <summary>
/// A federation sign-in uses the provider's e-mail as the login, the account e-mail and the conflict key only when
/// the provider vouches for it (<see cref="ExternalAuthResult.EmailVerified"/> true). Otherwise the new account gets
/// the subject as its login and no e-mail, the address stays on the link record, and no linking is offered.
/// Existing accounts are not renamed.
/// </summary>
[Collection("Federation")]
public class FederatedEmailVerificationTests
{
    private const string Provider = "fake-oidc";
    private readonly FederationFixture _fx;

    public FederatedEmailVerificationTests(FederationFixture fx) => _fx = fx;

    private async Task<LoginResult> SignInAsync(ExternalAuthResult ext)
    {
        using var scope = _fx.ServiceProvider.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<LoginService>().ResolveFederatedUserAsync(Provider, ext);
    }

    private static string Unique(string prefix) => $"{prefix}-{Guid.NewGuid():N}"[..24];

    [Theory]
    [InlineData(null)]
    [InlineData(false)]
    public async Task An_unverified_email_is_neither_the_login_nor_the_email_of_the_new_account(bool? verified)
    {
        var sub = Unique("unv-sub");
        var email = $"{Unique("unv")}@idp.example";
        var ext = ExternalAuthResult.Success(externalId: sub, displayName: "Unverified", email: email)
            .WithEmailVerified(verified);

        var result = await SignInAsync(ext);

        result.Succeeded.Should().BeTrue(result.ErrorMessage);
        var user = await _fx.Redb.UserProvider.GetUserByIdAsync(result.UserId);
        user!.Login.Should().Be(sub);
        user.Email.Should().BeNullOrEmpty();
        var props = await _fx.Redb.Query<UserProps>().WhereRedb(o => o.Key == result.UserId).FirstOrDefaultAsync();
        props!.Props.EmailVerified.Should().BeFalse();
        var link = await _fx.Redb.GetByUniqueAsync<FederatedIdentityProps>(
            p => p.LinkKey, FederatedIdentityProps.MakeLinkKey(Provider, sub));
        link!.Props.ExternalEmail.Should().Be(email, "the address stays on the link record");
    }

    [Fact]
    public async Task A_verified_email_is_the_login_and_the_email_of_the_new_account()
    {
        var sub = Unique("ver-sub");
        var email = $"{Unique("ver")}@idp.example";
        var ext = ExternalAuthResult.Success(externalId: sub, displayName: "Verified", email: email)
            .WithEmailVerified(true);

        var result = await SignInAsync(ext);

        result.Succeeded.Should().BeTrue(result.ErrorMessage);
        var user = await _fx.Redb.UserProvider.GetUserByIdAsync(result.UserId);
        user!.Login.Should().Be(email);
        user.Email.Should().Be(email);
        var props = await _fx.Redb.Query<UserProps>().WhereRedb(o => o.Key == result.UserId).FirstOrDefaultAsync();
        props!.Props.EmailVerified.Should().BeTrue();
    }

    [Fact]
    public async Task An_unverified_email_of_an_existing_local_user_offers_no_linking()
    {
        var email = $"{Unique("local")}@corp.example";
        var local = await _fx.Redb.UserProvider.CreateUserAsync(new CreateUserRequest
        {
            Login = Unique("localuser"),
            Password = "Local@Pass123",
            Name = "Local",
            Email = email,
            Enabled = true
        });

        var sub = Unique("clash-sub");
        var ext = ExternalAuthResult.Success(externalId: sub, displayName: "Clash", email: email);

        var result = await SignInAsync(ext);

        result.IsEmailConflict.Should().BeFalse("linking must not be offered on an address nobody proved");
        result.Succeeded.Should().BeTrue(result.ErrorMessage);
        result.UserId.Should().NotBe(local.Id);
        (await _fx.Redb.UserProvider.GetUserByIdAsync(result.UserId))!.Email.Should().BeNullOrEmpty();
    }

    [Fact]
    public async Task A_verified_email_of_an_existing_local_user_still_offers_linking()
    {
        var email = $"{Unique("local2")}@corp.example";
        await _fx.Redb.UserProvider.CreateUserAsync(new CreateUserRequest
        {
            Login = Unique("localuser2"),
            Password = "Local@Pass123",
            Name = "Local",
            Email = email,
            Enabled = true
        });

        var ext = ExternalAuthResult.Success(externalId: Unique("clash2-sub"), email: email).WithEmailVerified(true);

        var result = await SignInAsync(ext);

        result.IsEmailConflict.Should().BeTrue();
    }

    [Fact]
    public async Task A_later_unverified_email_does_not_change_the_linked_account()
    {
        var sub = Unique("keep-sub");
        var verifiedEmail = $"{Unique("keep")}@idp.example";
        var first = await SignInAsync(ExternalAuthResult.Success(externalId: sub, email: verifiedEmail).WithEmailVerified(true));
        first.Succeeded.Should().BeTrue(first.ErrorMessage);

        var otherEmail = $"{Unique("other")}@idp.example";
        var second = await SignInAsync(ExternalAuthResult.Success(externalId: sub, email: otherEmail));

        second.Succeeded.Should().BeTrue(second.ErrorMessage);
        second.UserId.Should().Be(first.UserId);
        var user = await _fx.Redb.UserProvider.GetUserByIdAsync(first.UserId);
        user!.Login.Should().Be(verifiedEmail, "existing accounts are not renamed");
        user.Email.Should().Be(verifiedEmail);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task The_phone_is_stored_but_marked_verified_only_when_the_provider_vouches(bool? vouched, bool expected)
    {
        var sub = Unique("ph-sub");
        var phone = "+1555" + Random.Shared.Next(1000000, 9999999);
        var ext = ExternalAuthResult.Success(externalId: sub, displayName: "Phone", phone: phone)
            .WithPhoneNumberVerified(vouched);

        var result = await SignInAsync(ext);

        result.Succeeded.Should().BeTrue(result.ErrorMessage);
        (await _fx.Redb.UserProvider.GetUserByIdAsync(result.UserId))!.Phone.Should().Be(phone);
        var props = await _fx.Redb.Query<UserProps>().WhereRedb(o => o.Key == result.UserId).FirstOrDefaultAsync();
        props!.Props.PhoneNumberVerified.Should().Be(expected);
    }

    [Fact]
    public async Task A_later_unvouched_phone_clears_the_mark_and_the_same_phone_keeps_it()
    {
        var sub = Unique("ph2-sub");
        var phone = "+1555" + Random.Shared.Next(1000000, 9999999);
        var first = await SignInAsync(ExternalAuthResult.Success(externalId: sub, phone: phone).WithPhoneNumberVerified(true));
        first.Succeeded.Should().BeTrue(first.ErrorMessage);

        var same = await SignInAsync(ExternalAuthResult.Success(externalId: sub, phone: phone));
        same.UserId.Should().Be(first.UserId);
        (await _fx.Redb.Query<UserProps>().WhereRedb(o => o.Key == first.UserId).FirstOrDefaultAsync())!
            .Props.PhoneNumberVerified.Should().BeTrue("the number did not change");

        var other = "+1666" + Random.Shared.Next(1000000, 9999999);
        var changed = await SignInAsync(ExternalAuthResult.Success(externalId: sub, phone: other));
        changed.UserId.Should().Be(first.UserId);
        (await _fx.Redb.UserProvider.GetUserByIdAsync(first.UserId))!.Phone.Should().Be(other);
        (await _fx.Redb.Query<UserProps>().WhereRedb(o => o.Key == first.UserId).FirstOrDefaultAsync())!
            .Props.PhoneNumberVerified.Should().BeFalse("nobody vouched for the new number");
    }

    [Theory]
    [InlineData(null, false, null)]
    [InlineData(null, true, true)]
    [InlineData("true", false, true)]
    [InlineData("True", false, true)]
    [InlineData("false", true, false)]
    [InlineData("yes", true, false)]
    public void Oidc_reads_email_verified_and_the_switch_only_fills_a_missing_claim(
        string? claim, bool trustWithoutClaim, bool? expected)
    {
        OidcFederatedAuthProvider.ReadEmailVerified(claim, trustWithoutClaim).Should().Be(expected);
    }

    [Fact]
    public void The_switch_is_off_by_default()
    {
        new FederationProviderConfig
        {
            ProviderId = "p",
            DisplayName = "P",
            Authority = "https://idp.example",
            ClientId = "c",
            ClientSecret = "s"
        }.TrustEmailWithoutClaim.Should().BeFalse();
    }

    [Fact]
    public void GitHub_takes_only_an_address_it_lists_as_verified()
    {
        GitHubFederatedAuthProvider.GitHubEmail E(string email, bool primary, bool verified) =>
            new() { email = email, primary = primary, verified = verified };

        var list = new[] { E("public@x.example", false, true), E("primary@x.example", true, true), E("new@x.example", false, false) };

        GitHubFederatedAuthProvider.SelectVerifiedEmail("public@x.example", list).Should().Be("public@x.example");
        GitHubFederatedAuthProvider.SelectVerifiedEmail("new@x.example", list).Should().Be("primary@x.example");
        GitHubFederatedAuthProvider.SelectVerifiedEmail(null, list).Should().Be("primary@x.example");
        GitHubFederatedAuthProvider.SelectVerifiedEmail("a@x.example", [E("a@x.example", true, false)]).Should().BeNull();
        GitHubFederatedAuthProvider.SelectVerifiedEmail("a@x.example", null).Should().BeNull();
    }
}
