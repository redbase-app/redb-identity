using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using redb.Route.Abstractions;
using redb.Route.Components;
using redb.Route.Core;
using redb.Route.Http;

namespace redb.Identity.Core.Module;

/// <summary>
/// Registration for a process that runs redb.Identity in a host of its own, without a Tsak worker.
/// </summary>
public static class RedbIdentityHostServiceCollectionExtensions
{
    /// <summary>
    /// Registers what the Identity modules take from the process: the shared HTTP server manager
    /// (one Kestrel per port, as a Tsak worker has it) and the direct-vm registry through which the
    /// modules call each other. Idempotent. Redb itself and logging are registered by the host as usual
    /// (<c>AddRedb...</c>, <c>AddLogging</c>); the Identity services are not registered here, the modules
    /// build them from the configuration sections when <see cref="RedbIdentityHost.StartAsync"/> runs.
    /// </summary>
    public static IServiceCollection AddRedbIdentityHost(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddRedbRouteHttpHosting();
        services.TryAddSingleton<SharedVmRegistry>();
        return services;
    }
}

/// <summary>
/// redb.Identity running in a host of its own: one route context with the Identity core module and the
/// facades the host chose, started from the <c>Identity</c> and <c>IdentityTransport</c> configuration
/// sections, the same sections a Tsak worker hands the modules.
/// </summary>
/// <example>
/// <code>
/// var services = new ServiceCollection();
/// services.AddLogging();
/// services.AddSingleton&lt;IConfiguration&gt;(configuration);
/// services.AddRedb...(...);                 // the redb provider of the host
/// services.AddRedbIdentityHost();
/// await using var provider = services.BuildServiceProvider();
///
/// await using var identity = await RedbIdentityHost.StartAsync(provider, configuration,
///     redb.Identity.Http.InitRoute.main);
/// // ... serve until shutdown; disposing the host stops it.
/// </code>
/// </example>
public sealed class RedbIdentityHost : IAsyncDisposable
{
    /// <summary>Configuration section read by the Identity core module.</summary>
    public const string IdentitySection = "Identity";

    /// <summary>Configuration section read by the facades (ports, TLS, paths).</summary>
    public const string TransportSection = "IdentityTransport";

    /// <summary>Route context id of the host, the one a Tsak worker gives the core module.</summary>
    public const string ContextId = "identity";

    private readonly RouteContext _context;
    private int _disposed;

    private RedbIdentityHost(RouteContext context) => _context = context;

    /// <summary>
    /// The started route context. Its registry holds what the modules publish, for instance the scope
    /// factory of the Identity container under <c>identity-sp:default</c>.
    /// </summary>
    public IRouteContext Context => _context;

    /// <summary>
    /// Starts redb.Identity in this process.
    /// <para>In order it: checks the host and the configuration and fails with a message that names the
    /// missing registration or key; creates a route context with the host's logger factory; copies the
    /// <c>Identity</c> and <c>IdentityTransport</c> sections into the context; runs the entry point of
    /// redb.Identity.Core.Module, then each facade in the order given; starts the context, which creates
    /// the schema and seeds on first start and opens the ports; and fails when a route did not start.</para>
    /// <para>Checked before anything starts: logging and <see cref="RedbIdentityHostServiceCollectionExtensions.AddRedbIdentityHost"/>
    /// are registered; <c>Identity:Issuer</c> is an absolute URI; a key source is chosen,
    /// <c>Identity:UsePropsSigningKeyStore</c> (keys kept in redb) or <c>Identity:AllowEphemeralKeys</c>
    /// (development, keys die with the process); <c>IdentityTransport</c> is present when a facade is given.</para>
    /// </summary>
    /// <param name="provider">The host's container: redb, logging and <c>AddRedbIdentityHost()</c>.</param>
    /// <param name="configuration">The configuration holding the two sections.</param>
    /// <param name="facades">Entry points of the facades to serve, for example
    /// <c>redb.Identity.Http.InitRoute.main</c>. None gives the core alone, reachable over direct-vm.</param>
    /// <returns>The running host. Dispose it to stop: routes stop taking work, running exchanges drain,
    /// then the ports close and the Identity container is disposed.</returns>
    /// <exception cref="InvalidOperationException">The host or the configuration is incomplete, or a route
    /// failed to start; nothing is left running.</exception>
    public static async Task<RedbIdentityHost> StartAsync(
        IServiceProvider provider,
        IConfiguration configuration,
        params Func<IRouteContext, IRouteContext>[] facades)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(facades);

        var loggerFactory = provider.GetService<ILoggerFactory>()
            ?? throw new InvalidOperationException(
                "redb.Identity host: no ILoggerFactory in the container. Call services.AddLogging() before " +
                "building the provider; without it the modules' start-up log is lost.");
        if (provider.GetService<SharedVmRegistry>() is null || provider.GetService<SharedHttpServerManager>() is null)
            throw new InvalidOperationException(
                "redb.Identity host: the container lacks the direct-vm registry or the shared HTTP server " +
                "manager. Call services.AddRedbIdentityHost() before building the provider.");

        var identity = configuration.GetSection(IdentitySection);
        if (!identity.Exists())
            throw new InvalidOperationException(
                $"redb.Identity host: the configuration has no '{IdentitySection}' section. " +
                $"Set at least '{IdentitySection}:Issuer' and a key source.");

        var issuer = identity["Issuer"];
        if (string.IsNullOrWhiteSpace(issuer) || !Uri.TryCreate(issuer, UriKind.Absolute, out _))
            throw new InvalidOperationException(
                $"redb.Identity host: '{IdentitySection}:Issuer' is {(string.IsNullOrWhiteSpace(issuer) ? "missing" : $"'{issuer}', not an absolute URI")}. " +
                "Set it to the public address clients see, for example https://id.example.com/.");

        if (!IsTrue(identity["UsePropsSigningKeyStore"]) && !IsTrue(identity["AllowEphemeralKeys"]))
            throw new InvalidOperationException(
                $"redb.Identity host: no signing key source. Set '{IdentitySection}:UsePropsSigningKeyStore' " +
                $"to true (keys kept in redb, for production) or '{IdentitySection}:AllowEphemeralKeys' to " +
                "true (development; tokens die with the process).");

        if (facades.Length > 0 && !configuration.GetSection(TransportSection).Exists())
            throw new InvalidOperationException(
                $"redb.Identity host: facades were given but the configuration has no '{TransportSection}' " +
                $"section, so they would listen on their default ports. Set for example " +
                $"'{TransportSection}:Http:PublicPort'.");

        var context = new RouteContext(provider, ContextId, loggerFactory);
        try
        {
            context.SetProperty<IDictionary<string, object?>>(IdentitySection, ToDictionary(identity));
            var transport = configuration.GetSection(TransportSection);
            if (transport.Exists())
                context.SetProperty<IDictionary<string, object?>>(TransportSection, ToDictionary(transport));

            InitRoute.main(context);
            foreach (var facade in facades)
                facade(context);

            await context.Start().ConfigureAwait(false);

            var errored = context.Routes.Where(r => r.Status == RouteStatus.Errored).Select(r => r.RouteId).ToList();
            if (errored.Count > 0)
                throw new InvalidOperationException(
                    "redb.Identity host: routes failed to start: " + string.Join(", ", errored) +
                    ". The log of the context names the cause.");

            return new RedbIdentityHost(context);
        }
        catch
        {
            await context.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Stops the routes, drains running exchanges, closes the ports and disposes the Identity container.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        await _context.DisposeAsync().ConfigureAwait(false);
    }

    private static bool IsTrue(string? value) => bool.TryParse(value, out var b) && b;

    // A configuration section as the nested dictionary a Tsak worker hands a module: a leaf is its string
    // value, a section with children is a dictionary (array items keep their "0", "1", ... keys, which the
    // module binders read back as list positions).
    private static IDictionary<string, object?> ToDictionary(IConfigurationSection section)
    {
        var result = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var child in section.GetChildren())
            result[child.Key] = child.GetChildren().Any() ? ToDictionary(child) : child.Value;
        return result;
    }
}
