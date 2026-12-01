using System.Text;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using redb.Identity.Contracts.Common;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace redb.Identity.Core.OpenIddict.Handlers;

/// <summary>
/// Shared logic for extracting client credentials from <c>Authorization: Basic</c> header.
/// Per RFC 6749 §2.3.1. Used by the Token, Introspection, Revocation, Device Authorization and
/// Pushed Authorization endpoints.
/// </summary>
internal static class BasicAuthHelper
{
    /// <summary>
    /// Challenge sent with <c>invalid_client</c> when the client authenticated through the
    /// <c>Authorization</c> header (RFC 6749 §5.2).
    /// </summary>
    internal const string Challenge = "Basic realm=\"identity\"";

    /// <summary>
    /// True when the request carries an <c>Authorization: Basic</c> header, readable or not.
    /// </summary>
    internal static bool HasBasicHeader(redb.Route.Abstractions.IExchange exchange) =>
        exchange.In.Headers.TryGetValue("Authorization", out var headerValue)
        && headerValue is string auth
        && auth.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase);

    internal static void Apply(BaseValidatingContext context, OpenIddictRequest? request)
    {
        if (request is null)
            return;

        var exchange = context.Transaction.GetRouteExchange();
        if (exchange is null || !HasBasicHeader(exchange))
            return;

        var encoded = ((string)exchange.In.Headers["Authorization"]!)["Basic ".Length..].Trim();

        // The client attempted authentication through the header, so a value that cannot be read
        // (not canonical base64, or no client_id:client_secret pair) is a failed client
        // authentication, answered with invalid_client (RFC 6749 §5.2), not a missing client_id.
        string? decoded = Base64Canonical.TryDecode(encoded, out var bytes) ? Encoding.UTF8.GetString(bytes) : null;
        var colonIdx = decoded?.IndexOf(':') ?? -1;
        if (decoded is null || colonIdx <= 0)
        {
            context.Reject(
                error: OpenIddictConstants.Errors.InvalidClient,
                description: "The Authorization header does not carry readable Basic client credentials.");
            return;
        }

        request.ClientId = Uri.UnescapeDataString(decoded[..colonIdx]);
        request.ClientSecret = Uri.UnescapeDataString(decoded[(colonIdx + 1)..]);
    }
}

/// <summary>
/// Extracts client credentials from <c>Authorization: Basic</c> on the Token endpoint.
/// </summary>
internal sealed class ExtractClientCredentialsHandler
    : IOpenIddictServerHandler<ExtractTokenRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractTokenRequestContext>()
            .UseSingletonHandler<ExtractClientCredentialsHandler>()
            .SetOrder(int.MinValue + 50_001)
            .Build();

    public ValueTask HandleAsync(ExtractTokenRequestContext context)
    {
        BasicAuthHelper.Apply(context, context.Request);
        return default;
    }
}

/// <summary>
/// Extracts client credentials from <c>Authorization: Basic</c> on the Introspection endpoint.
/// Per RFC 7662 §2.1.
/// </summary>
internal sealed class ExtractIntrospectionClientCredentialsHandler
    : IOpenIddictServerHandler<ExtractIntrospectionRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractIntrospectionRequestContext>()
            .UseSingletonHandler<ExtractIntrospectionClientCredentialsHandler>()
            .SetOrder(int.MinValue + 50_001)
            .Build();

    public ValueTask HandleAsync(ExtractIntrospectionRequestContext context)
    {
        BasicAuthHelper.Apply(context, context.Request);
        return default;
    }
}

/// <summary>
/// Extracts client credentials from <c>Authorization: Basic</c> on the Revocation endpoint.
/// Per RFC 7009 §2.1.
/// </summary>
internal sealed class ExtractRevocationClientCredentialsHandler
    : IOpenIddictServerHandler<ExtractRevocationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractRevocationRequestContext>()
            .UseSingletonHandler<ExtractRevocationClientCredentialsHandler>()
            .SetOrder(int.MinValue + 50_001)
            .Build();

    public ValueTask HandleAsync(ExtractRevocationRequestContext context)
    {
        BasicAuthHelper.Apply(context, context.Request);
        return default;
    }
}

/// <summary>
/// Extracts client credentials from <c>Authorization: Basic</c> on the Device Authorization endpoint.
/// Per RFC 8628 §3.1.
/// </summary>
internal sealed class ExtractDeviceClientCredentialsHandler
    : IOpenIddictServerHandler<ExtractDeviceAuthorizationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractDeviceAuthorizationRequestContext>()
            .UseSingletonHandler<ExtractDeviceClientCredentialsHandler>()
            .SetOrder(int.MinValue + 50_001)
            .Build();

    public ValueTask HandleAsync(ExtractDeviceAuthorizationRequestContext context)
    {
        BasicAuthHelper.Apply(context, context.Request);
        return default;
    }
}

/// <summary>
/// Extracts client credentials from <c>Authorization: Basic</c> on the Pushed Authorization endpoint.
/// Per RFC 9126 §2.
/// </summary>
internal sealed class ExtractPushedAuthorizationClientCredentialsHandler
    : IOpenIddictServerHandler<ExtractPushedAuthorizationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<ExtractPushedAuthorizationRequestContext>()
            .UseSingletonHandler<ExtractPushedAuthorizationClientCredentialsHandler>()
            .SetOrder(int.MinValue + 50_001)
            .Build();

    public ValueTask HandleAsync(ExtractPushedAuthorizationRequestContext context)
    {
        BasicAuthHelper.Apply(context, context.Request);
        return default;
    }
}
