using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Exceptions;
using redb.Identity.Core.Models;
using redb.Identity.Core.Services;
using redb.Route.Abstractions;

namespace redb.Identity.Core.Module;

/// <summary>
/// Gives every group that has no name key yet its key (<see cref="GroupNames.Key"/> in
/// <c>ValueUnique</c>), at every start. Groups created before names were unique have none.
/// <para>
/// Groups are taken oldest first and saved one by one, each on its own, so the oldest group keeps a
/// contested name. A group whose name is already the key of another group keeps no key, stays
/// usable, and is logged as an error with both ids at every start until an operator renames or
/// removes one of them; the next start then gives it its key. Nothing stops the start.
/// </para>
/// </summary>
internal sealed class GroupNameKeyListener : IRouteLifecycleListener
{
    private readonly IServiceProvider _sp;

    public GroupNameKeyListener(IServiceProvider sp) => _sp = sp;

    public async Task OnContextStarting(IRouteContext context, CancellationToken ct)
    {
        await using var scope = _sp.CreateAsyncScope();
        var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>()
            .CreateLogger<GroupNameKeyListener>();

        await RunAsync(redb, new GroupService(redb), logger, ct).ConfigureAwait(false);
    }

    /// <summary>One pass; returns the number of groups left without a key because their name is taken.</summary>
    internal static async Task<int> RunAsync(
        IRedbService redb, IGroupService groups, ILogger logger, CancellationToken ct)
    {
        List<redb.Core.Models.Entities.RedbObject<GroupProps>> unkeyed;
        try
        {
            unkeyed = await redb.Query<GroupProps>()
                .WhereRedb(o => o.ValueUnique == null)
                .ToListAsync()
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "redb.Identity: could not read the groups that have no name key; group names are not checked at this start.");
            return 0;
        }

        var conflicts = 0;
        foreach (var group in unkeyed.OrderBy(g => g.Id))
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(group.name)) continue;

            group.ValueUnique = GroupNames.Key(group.name);
            try
            {
                await redb.SaveAsync(group).ConfigureAwait(false);
            }
            catch (RedbUniqueViolationException ex) when (ex.Kind == RedbUniqueViolationKind.ObjectKey)
            {
                conflicts++;
                var holder = await groups.FindGroupByNameAsync(group.name, ct).ConfigureAwait(false);
                logger.LogError(
                    "redb.Identity: group {Id} '{Name}' has the same name as group {HolderId} '{HolderName}' "
                    + "(names are compared without case and surrounding whitespace). It keeps working but has no "
                    + "name key; rename or remove one of the two, the next start gives it its key.",
                    group.Id, group.name, holder?.Id, holder?.name);
            }
        }

        if (conflicts > 0)
            logger.LogWarning(
                "redb.Identity: {Count} group(s) share a name with another group; see the errors above.", conflicts);

        return conflicts;
    }
}
