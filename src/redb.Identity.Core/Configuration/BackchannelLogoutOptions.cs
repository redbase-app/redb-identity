namespace redb.Identity.Core.Configuration;

/// <summary>
/// Which addresses a client's <c>backchannel_logout_uri</c> (OIDC Back-Channel Logout 1.0) may point at. The server
/// POSTs a <c>logout_token</c> there when a session of that client ends; the address is checked by the outbound URL
/// guard when it is registered (management API, dynamic registration) and again before every POST.
/// <para>
/// On 4.7.x the check is off by default (<see cref="Defaults"/>): plain HTTP and private addresses are allowed, as in
/// earlier 4.7 releases. Set <see cref="RequireHttps"/> to <see langword="true"/> and
/// <see cref="AllowPrivateNetworkTargets"/> to <see langword="false"/> to turn it on; do so, or set an initial access
/// token, when dynamic registration is open. A later release turns the check on by default.
/// </para>
/// </summary>
public sealed class BackchannelLogoutOptions
{
    /// <summary>The defaults of this release line, decided in one place.</summary>
    internal static (bool RequireHttps, bool AllowPrivateNetworkTargets) Defaults => (false, true);

    /// <summary>
    /// Require <c>https</c> for <c>backchannel_logout_uri</c>. Default on 4.7.x: <see langword="false"/>.
    /// </summary>
    public bool RequireHttps { get; set; } = Defaults.RequireHttps;

    /// <summary>
    /// Allow <c>backchannel_logout_uri</c> to resolve to loopback, private (RFC 1918), link-local or otherwise
    /// non-public addresses. Default on 4.7.x: <see langword="true"/>. With dynamic registration open and this
    /// allowed, any registrant can make the server POST to such an address.
    /// </summary>
    public bool AllowPrivateNetworkTargets { get; set; } = Defaults.AllowPrivateNetworkTargets;
}
