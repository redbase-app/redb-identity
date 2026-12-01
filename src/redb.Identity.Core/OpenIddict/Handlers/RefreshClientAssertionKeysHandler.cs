using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using redb.Core.Models.Entities;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace redb.Identity.Core.OpenIddict.Handlers;

/// <summary>
/// RFC 7523 client assertions verified with keys from the client's <c>jwks_uri</c>: when the assertion names a
/// <c>kid</c> that the cached set does not hold, the set is fetched again once, so a client that rotated its keys
/// is not refused until the cache expires. The refresh is bounded by <see cref="ClientKeyResolver"/> (at most one
/// fetch per <c>ClientKeys.MinimumRefreshInterval</c> per address, shared by concurrent callers), so a caller that
/// sends assertions with made-up <c>kid</c> values cannot drive fetches. A client with an inline JWKS is left alone:
/// its inline set is the only source.
/// </summary>
internal sealed class RefreshClientAssertionKeysHandler : IOpenIddictServerHandler<ValidateTokenContext>
{
    // Resolved only once a client assertion is being validated: the handler runs for every token validation,
    // including hosts (degraded mode, resource-side validation) that register no application manager.
    private readonly IServiceProvider _services;

    public RefreshClientAssertionKeysHandler(IServiceProvider services)
        => _services = services ?? throw new ArgumentNullException(nameof(services));

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
            .UseScopedHandler<RefreshClientAssertionKeysHandler>()
            // Right after OpenIddict has put the client's key set into the validation parameters.
            .SetOrder(OpenIddictServerHandlers.Protection.ResolveTokenValidationParameters.Descriptor.Order + 100)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(ValidateTokenContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var assertion = context.Request?.ClientAssertion;
        if (string.IsNullOrEmpty(assertion) || !string.Equals(assertion, context.Token, StringComparison.Ordinal))
            return;

        var reader = new JsonWebTokenHandler();
        if (!reader.CanReadToken(assertion)) return;
        var jwt = reader.ReadJsonWebToken(assertion);
        if (string.IsNullOrEmpty(jwt.Kid)) return;

        var clientId = context.Request!.ClientId ?? jwt.Issuer;
        if (string.IsNullOrEmpty(clientId)) return;
        if (_services.GetService(typeof(IOpenIddictApplicationManager)) is not IOpenIddictApplicationManager applications
            || _services.GetService(typeof(IClientKeyResolver)) is not IClientKeyResolver keyResolver)
            return;
        if (await applications.FindByClientIdAsync(clientId, context.CancellationToken).ConfigureAwait(false)
            is not RedbObject<ApplicationProps> application)
            return;
        if (!string.IsNullOrWhiteSpace(application.Props.JsonWebKeySet) || string.IsNullOrWhiteSpace(application.Props.JwksUri))
            return;

        var parameters = context.TokenValidationParameters;
        if (parameters.IssuerSigningKeys?.Any(k => string.Equals(k.KeyId, jwt.Kid, StringComparison.Ordinal)) == true)
            return;

        var keys = await keyResolver.GetSigningKeysAsync(application, forceRefresh: true, context.CancellationToken)
            .ConfigureAwait(false);
        parameters.IssuerSigningKeys = keys;
    }
}
