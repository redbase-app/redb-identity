using OpenIddict.Abstractions;
using redb.Core.Models.Entities;
using redb.Identity.Core.Models;

namespace redb.Identity.Core.Stores;

/// <summary>
/// The one way to set a token's status. Besides <see cref="TokenProps.Status"/> it keeps the object row's base
/// <c>value_bool</c> in step: <see langword="true"/> only for <c>valid</c>, <see langword="false"/> for every other
/// status. The resource side then checks a token by reading that one row (no values). A row written before this
/// mirror existed has <c>value_bool</c> NULL and is checked by the full read.
/// <para>
/// Every write of a token's status goes through <see cref="Set"/> in the same save; a test fails when
/// <c>Props.Status</c> of a token is assigned anywhere else.
/// </para>
/// </summary>
internal static class TokenStatus
{
    internal static void Set(RedbObject<TokenProps> token, string? status)
    {
        ArgumentNullException.ThrowIfNull(token);
        token.Props.Status = status;
        token.value_bool = string.Equals(status, OpenIddictConstants.Statuses.Valid, StringComparison.Ordinal);
    }
}
