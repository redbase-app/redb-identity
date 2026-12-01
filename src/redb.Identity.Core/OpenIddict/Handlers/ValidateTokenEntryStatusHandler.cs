using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Validation;
using redb.Core;
using redb.Identity.Core.Models;
using static OpenIddict.Validation.OpenIddictValidationEvents;

namespace redb.Identity.Core.OpenIddict.Handlers;

/// <summary>
/// The token entry check of the resource side (management API, SCIM, account endpoints): the token must still be
/// valid in the store. It takes the place of OpenIddict's built-in entry check at the same order and reads only the
/// token's object row: its base <c>value_bool</c> is <see langword="true"/> while the token is valid and
/// <see langword="false"/> once it is revoked, redeemed or otherwise ended (kept by the store, see
/// <c>TokenStatus</c>). A token that is not found (deleted, or in the trash) is refused. A row written before that
/// mirror existed has <c>value_bool</c> NULL and is checked by the full read of the entry and its status.
/// It does not refuse an entry carrying a ReferenceId, as the built-in step does: no reference access or refresh
/// tokens exist here, and ReferenceTokenGuardTests fails the day they are turned on.
/// </summary>
internal sealed class ValidateTokenEntryStatusHandler : IOpenIddictValidationHandler<ValidateTokenContext>
{
    public static OpenIddictValidationHandlerDescriptor Descriptor { get; }
        = OpenIddictValidationHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
            .UseScopedHandler<ValidateTokenEntryStatusHandler>()
            .SetOrder(OpenIddictValidationHandlers.Protection.ValidateTokenEntry.Descriptor.Order)
            .SetType(OpenIddictValidationHandlerType.Custom)
            .Build();

    private readonly IRedbService _redb;
    private readonly IOpenIddictTokenManager _tokenManager;

    public ValidateTokenEntryStatusHandler(IRedbService redb, IOpenIddictTokenManager tokenManager)
    {
        ArgumentNullException.ThrowIfNull(redb);
        ArgumentNullException.ThrowIfNull(tokenManager);
        _redb = redb;
        _tokenManager = tokenManager;
    }

    public async ValueTask HandleAsync(ValidateTokenContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // The built-in entry steps (RestoreTokenEntryProperties, ValidateTokenEntry) are off, so the context's
        // TokenId stays unset: the id comes from the principal, as those steps take it. A token without an id
        // claim has no entry (OpenIddict issues such tokens only with token storage off; this server always
        // stores them) and is passed, as RestoreTokenEntryProperties passes it.
        var tokenId = context.Principal?.GetTokenId();
        if (string.IsNullOrEmpty(tokenId))
            return;

        if (await IsValidAsync(tokenId, context.CancellationToken).ConfigureAwait(false))
            return;

        context.Logger.LogInformation("The token '{TokenId}' is no longer valid.", tokenId);
        context.Reject(
            error: OpenIddictConstants.Errors.InvalidToken,
            description: "The specified token is no longer valid.");
    }

    private async ValueTask<bool> IsValidAsync(string tokenId, CancellationToken cancellationToken)
    {
        if (!long.TryParse(tokenId, out var id))
            return false;

        var row = await _redb.Query<TokenProps>()
            .WhereRedb(o => o.Id == id)
            .Select(o => new { o.Id, o.ValueBool })
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        if (row is null)
            return false;
        if (row.ValueBool is { } valid)
            return valid;

        var token = await _tokenManager.FindByIdAsync(tokenId, cancellationToken).ConfigureAwait(false);
        return token is not null
            && await _tokenManager.HasStatusAsync(token, OpenIddictConstants.Statuses.Valid, cancellationToken)
                .ConfigureAwait(false);
    }
}
