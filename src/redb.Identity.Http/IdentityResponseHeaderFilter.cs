using redb.Route.Abstractions;
using redb.Route.Core;
using redb.Route.Http;

namespace redb.Identity.Http;

/// <summary>
/// The header filter of every HTTP endpoint of the facade (<c>headerFilterStrategy=#identityResponseHeaders</c>).
/// A request comes in as the component's default takes it; a response carries only the header names listed in
/// <see cref="ResponseHeaders"/>, the ones the facade, Core and the management controllers set on purpose. Any other
/// header on the exchange, whoever put it there, stays on the server.
/// <para>
/// A header a new endpoint needs in its response is added to the list. Tests assert both ways: no response of the
/// facade carries a name outside the list, and the names the endpoints set arrive on their responses.
/// </para>
/// </summary>
public sealed class IdentityResponseHeaderFilter : HttpHeaderFilterStrategy
{
    /// <summary>The name the facade registers the filter under in its route context.</summary>
    public const string RegistryName = "identityResponseHeaders";

    /// <summary>The one instance; it holds no state.</summary>
    public static IdentityResponseHeaderFilter Instance { get; } = new();

    /// <summary>The response header names the facade sends.</summary>
    public static IReadOnlySet<string> ResponseHeaders { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Location",
        "Set-Cookie",
        "Content-Type",
        "Content-Disposition",
        "Cache-Control",
        "Pragma",
        "Vary",
        "ETag",
        "WWW-Authenticate",
        "Retry-After",
        "DPoP-Nonce",
        "Idempotency-Replayed",
        "X-Correlation-Id",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Content-Security-Policy",
        "Referrer-Policy",
    };

    private IdentityResponseHeaderFilter() : base(EndpointRole.Consumer)
    {
    }

    /// <inheritdoc />
    public override bool FilterOutgoing(string name, object? value, IExchange exchange)
        => base.FilterOutgoing(name, value, exchange) || !ResponseHeaders.Contains(name);
}
