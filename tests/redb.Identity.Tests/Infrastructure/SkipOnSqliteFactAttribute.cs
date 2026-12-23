using Xunit;

namespace redb.Identity.Tests.Infrastructure;

/// <summary>
/// A fact that is skipped, with <paramref name="reason"/>, when the selected provider is SQLite, and runs on the others.
/// Only for a defect of the product on SQLite that the reason names; the skip goes when the product is fixed. Not for a
/// test that fails on SQLite for a reason of its own.
/// </summary>
public sealed class SkipOnSqliteFactAttribute : FactAttribute
{
    public SkipOnSqliteFactAttribute(string reason)
    {
        if (TestRedbSetup.SelectedProvider == TestRedbSetup.Provider.Sqlite)
            Skip = reason;
    }
}
