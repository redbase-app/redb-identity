using System;
using System.Linq.Expressions;
using System.Threading.Tasks;
using redb.Core;
using redb.Core.Exceptions;
using redb.Core.Models.Entities;

namespace redb.Identity.Core.Security;

/// <summary>
/// The row of a single-use secret (a password reset, e-mail verification or change-email token, a one-time code), as a
/// verification decides on it. Each of these stores checks the row (consumed, expired, the secret) and then marks it
/// consumed in one transaction; the check holds only when no other verification of the same secret can change the
/// row in between.
/// </summary>
internal static class SingleUseRow
{
    /// <summary>
    /// Inside the caller's transaction: finds the row with <paramref name="match"/>, takes its row lock by object id
    /// and reads it again. The caller decides on the row this returns, which no other verification can change until
    /// the transaction ends; a verification that waited for the lock reads the row as the one before it left it.
    /// Null when no row matches, or when the row is gone by the time the lock is taken. Outside a transaction the
    /// lock refuses with <see cref="InvalidOperationException"/>.
    /// </summary>
    public static async Task<RedbObject<TProps>?> FindLockedAsync<TProps>(IRedbService redb, Expression<Func<TProps, bool>> match)
        where TProps : class, new()
    {
        var found = await redb.Query<TProps>()
            .Where(match)
            .FirstOrDefaultAsync()
            .ConfigureAwait(false);
        if (found is null)
            return null;

        var id = found.Id;
        try
        {
            await redb.LockForUpdateRequiredAsync(id).ConfigureAwait(false);
        }
        catch (RedbLockNotAcquiredException)
        {
            return null;
        }

        return await redb.Query<TProps>()
            .WhereRedb(o => o.Id == id)
            .FirstOrDefaultAsync()
            .ConfigureAwait(false);
    }
}
