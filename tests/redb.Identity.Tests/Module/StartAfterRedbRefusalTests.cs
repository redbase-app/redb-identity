using System.Collections.Concurrent;
using AwesomeAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using redb.Core;
using redb.Core.Exceptions;
using redb.Identity.Core.Module;
using redb.Identity.Tests.Embedding;
using redb.Identity.Tests.Infrastructure;
using Xunit;
using Xunit.Abstractions;

namespace redb.Identity.Tests.Module;

/// <summary>
/// The route context runs every start listener even when one fails. Before the fix, when redb refused
/// the database at Identity's schema step, Identity still created its e-mail index on <c>_users</c>, its
/// audit and delivery tables and its seed rows on that database. The refusal here is the one SQLite
/// gives for a file of a newer build that does not allow this one: <c>PRAGMA user_version</c> above the
/// package's and no <c>_schema_compat</c> row. Runs on SQLite Pro, on a file of its own.
/// </summary>
public sealed class StartAfterRedbRefusalTests : IAsyncLifetime
{
    private readonly ITestOutputHelper _out;
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"redb-identity-refusal-{Guid.NewGuid():N}.db");

    public StartAfterRedbRefusalTests(ITestOutputHelper output) => _out = output;

    public Task InitializeAsync() => Task.CompletedTask;

    public Task DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        foreach (var file in new[] { _path, _path + "-wal", _path + "-shm" })
        {
            try { File.Delete(file); }
            catch (IOException) { /* still held: the temp folder keeps it */ }
        }
        return Task.CompletedTask;
    }

    [Fact]
    public async Task After_a_redb_refusal_identity_leaves_the_database_as_it_is()
    {
        await CreateRedbBaseOfANewerBuildAsync();
        var before = await SnapshotAsync();
        _out.WriteLine($"before: {before}");
        before.EmailIndex.Should().Be(0);
        before.AuditTable.Should().Be(0);
        before.OutboxTable.Should().Be(0);

        var log = new ConcurrentQueue<string>();
        var services = new ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Information).AddProvider(new ListLoggerProvider(log)));
        services.AddRedbProSqliteFileForTests(_path);
        services.AddRedbIdentityHost();
        await using (var provider = services.BuildServiceProvider())
        {
            var port = EmbeddingSmokeTests.FreePort();
            var start = async () =>
            {
                await using var host = await RedbIdentityHost.StartAsync(
                    provider, EmbeddingSmokeTests.Configuration($"http://localhost:{port}/", port));
            };

            var thrown = (await start.Should().ThrowAsync<Exception>()).Which;
            _out.WriteLine($"start failed: {thrown.GetType().Name}: {EmbeddingSmokeTests.Short(thrown.Message)}");
            Flatten(thrown).OfType<RedbSchemaNewerException>().Should().NotBeEmpty("redb refuses the file of a newer build");
        }

        foreach (var line in log) _out.WriteLine(line);

        var after = await SnapshotAsync();
        _out.WriteLine($"after: {after}");
        after.Should().Be(before, "after the redb refusal Identity creates no index, no table, no scheme and no object");

        log.Should().Contain(l => l.Contains("IdentityUniqueIndexesInitListener") && l.Contains("skipped"));
        log.Should().Contain(l => l.Contains("IdentityAuditLogTableInitListener") && l.Contains("skipped"));
        log.Should().Contain(l => l.Contains("IdentityDeliveryOutboxInitListener") && l.Contains("skipped"));
        log.Should().Contain(l => l.Contains("SeedSystemRolesListener") && l.Contains("skipped"));
        log.Should().Contain(l => l.Contains("SeedAdminPasswordHostedService") && l.Contains("skipped"));
    }

    /// <summary>A redb base without Identity, then marked as written by a newer build that does not allow this one.</summary>
    private async Task CreateRedbBaseOfANewerBuildAsync()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRedbProSqliteFileForTests(_path);
        await using (var provider = services.BuildServiceProvider())
        {
            await using var scope = provider.CreateAsyncScope();
            var redb = scope.ServiceProvider.GetRequiredService<IRedbService>();
            await redb.InitializeAsync(ensureCreated: true);
        }
        SqliteConnection.ClearAllPools();

        await using var connection = new SqliteConnection(TestRedbSetup.BuildSqliteConnectionString(_path));
        await connection.OpenAsync();
        if (await ScalarAsync(connection, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_schema_compat'") > 0)
            await ExecuteAsync(connection, "DELETE FROM _schema_compat");
        var newerVersion = global::redb.SQLite.RedbService.SchemaVersion + 1;
        await ExecuteAsync(connection, $"PRAGMA user_version = {newerVersion}");
        SqliteConnection.ClearAllPools();
    }

    private async Task<Snapshot> SnapshotAsync()
    {
        await using var connection = new SqliteConnection(TestRedbSetup.BuildSqliteConnectionString(_path));
        await connection.OpenAsync();
        var snapshot = new Snapshot(
            EmailIndex: await ScalarAsync(connection, "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='UX_users_email'"),
            AuditTable: await ScalarAsync(connection, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='identity_audit_log'"),
            OutboxTable: await ScalarAsync(connection, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='identity_delivery_outbox'"),
            Schemes: await ScalarAsync(connection, "SELECT COUNT(*) FROM _schemes"),
            Objects: await ScalarAsync(connection, "SELECT COUNT(*) FROM _objects"),
            UserVersion: await ScalarAsync(connection, "PRAGMA user_version"));
        SqliteConnection.ClearAllPools();
        return snapshot;
    }

    private static async Task<long> ScalarAsync(SqliteConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt64(await command.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task ExecuteAsync(SqliteConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }

    private static IEnumerable<Exception> Flatten(Exception exception)
    {
        yield return exception;
        var inner = exception is AggregateException aggregate ? aggregate.InnerExceptions : (IEnumerable<Exception>)
            (exception.InnerException is null ? Array.Empty<Exception>() : new[] { exception.InnerException });
        foreach (var child in inner)
        foreach (var nested in Flatten(child))
            yield return nested;
    }

    private sealed record Snapshot(long EmailIndex, long AuditTable, long OutboxTable, long Schemes, long Objects, long UserVersion);

    private sealed class ListLoggerProvider : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> _lines;
        public ListLoggerProvider(ConcurrentQueue<string> lines) => _lines = lines;
        public ILogger CreateLogger(string categoryName) => new ListLogger(_lines, categoryName);
        public void Dispose() { }

        private sealed class ListLogger : ILogger
        {
            private readonly ConcurrentQueue<string> _lines;
            private readonly string _category;
            public ListLogger(ConcurrentQueue<string> lines, string category) { _lines = lines; _category = category; }
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;
            public void Log<TState>(LogLevel level, EventId id, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
                => _lines.Enqueue($"[{level}] {_category}: {formatter(state, exception)}");
        }
    }
}
