namespace redb.Identity.Core.Configuration;

/// <summary>
/// Which addresses a client's <c>backchannel_logout_uri</c> (OIDC Back-Channel Logout 1.0) may point at. The server
/// POSTs a <c>logout_token</c> there when a session of that client ends, so the address is checked by the outbound
/// URL guard when it is registered (management API, dynamic registration) and again before every POST.
/// </summary>
public sealed class BackchannelLogoutOptions
{
    /// <summary>
    /// Require <c>https</c> for <c>backchannel_logout_uri</c>. Default: <see langword="true"/>. Set to
    /// <see langword="false"/> only for relying parties on a trusted network that serve plain HTTP.
    /// </summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>
    /// Allow <c>backchannel_logout_uri</c> to resolve to loopback, private (RFC 1918), link-local or otherwise
    /// non-public addresses. Default: <see langword="false"/>. Enable it when relying parties are reached on an
    /// internal network (a container network, a private subnet); then any registrant can make the server POST to
    /// such an address, so keep dynamic registration behind an initial access token.
    /// </summary>
    public bool AllowPrivateNetworkTargets { get; set; }
}
