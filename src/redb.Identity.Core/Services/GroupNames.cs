using System.Text;

namespace redb.Identity.Core.Services;

/// <summary>
/// The unique key of a group name. A group name is unique across the whole group tree, compared
/// without regard to surrounding whitespace, letter case or the Unicode form it was typed in: the
/// <c>groups</c> claim, the scope gates (<c>ScopeRequiredGroups</c>) and the LDAP and SCIM mappings all
/// identify a group by its name, so two groups that a person would read as the same name must not
/// exist. The key is stored in the group object's <c>ValueUnique</c>; the name itself keeps the form
/// it was given in.
/// </summary>
public static class GroupNames
{
    /// <summary>Trim, Unicode NFC, then lower-invariant.</summary>
    public static string Key(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.Trim().Normalize(NormalizationForm.FormC).ToLowerInvariant();
    }
}
