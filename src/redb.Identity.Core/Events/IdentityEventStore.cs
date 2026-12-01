using System.Collections.Concurrent;
using System.Text.Json.Serialization;
using redb.Core;
using redb.Core.Query;

namespace redb.Identity.Core.Events;

/// <summary>
/// The flat SQL of the event pipeline: the audit row and the delivery outbox
/// (<c>identity_delivery_outbox</c>). No statement lives in a processor; each one is a section of an
/// embedded per-dialect resource (<c>sql/events/{pg,mssql,sqlite}.sql</c>), run through redb's
/// <see cref="IRedbService.Context"/> so it shares the connection and transaction handling of redb.
/// <para>
/// Every time the outbox stores or compares comes from the database clock, inside the statement: two
/// nodes whose clocks disagree still agree on who holds a lease and on what is due.
/// </para>
/// </summary>
public sealed class IdentityEventStore
{
    private static readonly ConcurrentDictionary<string, IReadOnlyDictionary<string, string>> Statements = new();

    private readonly IRedbService _redb;
    private readonly IReadOnlyDictionary<string, string> _sql;

    public IdentityEventStore(IRedbService redb, ISqlDialect dialect)
    {
        _redb = redb ?? throw new ArgumentNullException(nameof(redb));
        ArgumentNullException.ThrowIfNull(dialect);
        _sql = StatementsFor(dialect.ProviderName);
    }

    /// <summary>Creates the outbox table and its indexes when they are missing; idempotent.</summary>
    public Task EnsureOutboxAsync(CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["create_outbox"], Array.Empty<object>(), ct);

    /// <summary>One row of <c>identity_audit_log</c>.</summary>
    public Task InsertAuditAsync(object[] values, CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["insert_audit"], values, ct);

    /// <summary>
    /// The outbox rows of one event, all or none: one transaction of their own. The audit row is not in
    /// it: it is written first and stays when this fails.
    /// </summary>
    public async Task InsertOutboxAsync(IReadOnlyList<OutboxEntry> entries, CancellationToken ct = default)
    {
        if (entries.Count == 0) return;
        await using var tx = await _redb.Context.BeginTransactionAsync(cancellationToken: ct).ConfigureAwait(false);
        foreach (var e in entries)
        {
            await _redb.Context.ExecuteAsync(_sql["insert_outbox"],
                new object[] { e.DeliveryId, e.EventId, e.Kind, e.Destination, e.EventType, e.Payload }, ct)
                .ConfigureAwait(false);
        }
        await tx.CommitAsync().ConfigureAwait(false);
    }

    /// <summary>Pending rows that are due and not leased, oldest first, at most <paramref name="limit"/>.</summary>
    public Task<List<OutboxRow>> DueAsync(int limit, CancellationToken ct = default)
        => _redb.Context.QueryAsync<OutboxRow>(_sql["due"], new object[] { limit }, ct);

    /// <summary>
    /// Takes a lease on one row for <paramref name="leaseSeconds"/>; true when this node holds it. The row must
    /// still have the <paramref name="attempts"/> the caller read: a pass that read it before another pass's
    /// attempt loses the claim instead of sending the next attempt under the number of the previous one.
    /// </summary>
    public async Task<bool> TryClaimAsync(long id, int attempts, int leaseSeconds, string node, CancellationToken ct = default)
        => await _redb.Context.ExecuteAsync(_sql["claim"], new object[] { id, leaseSeconds, node, attempts }, ct).ConfigureAwait(false) == 1;

    public Task MarkDeliveredAsync(long id, string node, CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["delivered"], new object[] { id, node }, ct);

    public Task ScheduleRetryAsync(long id, string node, int delayMilliseconds, string error, CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["retry"], new object[] { id, node, delayMilliseconds, Truncate(error) }, ct);

    public Task MarkFailedAsync(long id, string node, string error, CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["failed"], new object[] { id, node, Truncate(error) }, ct);

    /// <summary>
    /// The destination went away before delivery (subscription deleted or disabled, audit target
    /// removed): an operator's own act, not a failure.
    /// </summary>
    public Task MarkCancelledAsync(long id, string node, string reason, CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["cancelled"], new object[] { id, node, Truncate(reason) }, ct);

    /// <summary>
    /// Deletes one batch of finished rows past their retention (delivered after
    /// <paramref name="delivered"/>, failed and cancelled after <paramref name="finished"/>) and returns how
    /// many went. Pending rows are never deleted.
    /// </summary>
    public Task<int> CleanupAsync(TimeSpan delivered, TimeSpan finished, int batch, CancellationToken ct = default)
        => _redb.Context.ExecuteAsync(_sql["cleanup"],
            new object[] { Seconds(delivered), Seconds(finished), batch }, ct);

    /// <summary>The pending rows and the age of the oldest of them, by the database clock.</summary>
    public async Task<OutboxStats> StatsAsync(CancellationToken ct = default)
        => (await _redb.Context.QueryAsync<OutboxStats>(_sql["stats"], Array.Empty<object>(), ct).ConfigureAwait(false))
            .FirstOrDefault() ?? new OutboxStats();

    /// <summary>Rows newest first; an empty filter means any value.</summary>
    public Task<List<OutboxDelivery>> ListAsync(string status, string kind, string destination, int limit, int offset,
        CancellationToken ct = default)
        => _redb.Context.QueryAsync<OutboxDelivery>(_sql["list"],
            new object[] { status, kind, destination, limit, offset }, ct);

    /// <summary>
    /// Makes a failed or cancelled row due again with its attempts reset; true when the row was one of
    /// those. A pending or delivered row is left as it is.
    /// </summary>
    public async Task<bool> RedeliverAsync(long id, CancellationToken ct = default)
        => await _redb.Context.ExecuteAsync(_sql["redeliver"], new object[] { id }, ct).ConfigureAwait(false) == 1;

    /// <summary>The status of one row, or null when there is no such row.</summary>
    public async Task<string?> StatusOfAsync(long id, CancellationToken ct = default)
        => await _redb.Context.ExecuteScalarAsync<string>(_sql["status_of"], new object[] { id }, ct).ConfigureAwait(false);

    private static int Seconds(TimeSpan span) => (int)Math.Min(int.MaxValue, Math.Max(0, span.TotalSeconds));

    private static string Truncate(string s) => s.Length <= 1000 ? s : s[..1000];

    internal static IReadOnlyDictionary<string, string> StatementsFor(string provider)
        => Statements.GetOrAdd(ResourceOf(provider), Load);

    private static string ResourceOf(string provider) => provider switch
    {
        _ when provider.Equals("PostgreSQL", StringComparison.OrdinalIgnoreCase) => "redb.Identity.Core.sql.events.pg.sql",
        _ when provider.Equals("MSSql", StringComparison.OrdinalIgnoreCase)
               || provider.Equals("SqlServer", StringComparison.OrdinalIgnoreCase) => "redb.Identity.Core.sql.events.mssql.sql",
        _ when provider.Equals("SQLite", StringComparison.OrdinalIgnoreCase) => "redb.Identity.Core.sql.events.sqlite.sql",
        _ => throw new NotSupportedException($"redb.Identity: no event-store statements for the SQL dialect '{provider}'."),
    };

    private static IReadOnlyDictionary<string, string> Load(string resource)
    {
        using var stream = typeof(IdentityEventStore).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException($"redb.Identity: embedded resource '{resource}' is missing.");
        using var reader = new StreamReader(stream);
        var text = reader.ReadToEnd();

        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        string? name = null;
        var body = new System.Text.StringBuilder();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.StartsWith("-- @name ", StringComparison.Ordinal))
            {
                if (name is not null) result[name] = body.ToString().Trim();
                name = line["-- @name ".Length..].Trim();
                body.Clear();
                continue;
            }
            if (name is not null) body.AppendLine(line);
        }
        if (name is not null) result[name] = body.ToString().Trim();
        return result;
    }
}

/// <summary>The backlog of the outbox.</summary>
public sealed class OutboxStats
{
    /// <summary>Rows not yet delivered, failed or cancelled.</summary>
    [JsonPropertyName("pending")] public long Pending { get; set; }

    /// <summary>Seconds since the oldest pending row was written; 0 with none.</summary>
    [JsonPropertyName("oldest_seconds")] public double OldestSeconds { get; set; }
}

/// <summary>One outbox row as the management API shows it. The payload is not part of it.</summary>
public sealed class OutboxDelivery
{
    [JsonPropertyName("id")] public long Id { get; set; }
    [JsonPropertyName("delivery_id")] public object? DeliveryId { get; set; }
    [JsonPropertyName("event_id")] public object? EventId { get; set; }
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("destination")] public string Destination { get; set; } = "";
    [JsonPropertyName("event_type")] public string EventType { get; set; } = "";
    [JsonPropertyName("status")] public string Status { get; set; } = "";
    [JsonPropertyName("attempts")] public int Attempts { get; set; }
    [JsonPropertyName("last_error")] public string? LastError { get; set; }
    [JsonPropertyName("created_at")] public string? CreatedAt { get; set; }
    [JsonPropertyName("next_attempt_at")] public string? NextAttemptAt { get; set; }
    [JsonPropertyName("finished_at")] public string? FinishedAt { get; set; }
}

/// <summary>One outbox row to write.</summary>
public sealed record OutboxEntry(Guid DeliveryId, Guid EventId, string Kind, string Destination, string EventType, string Payload);

/// <summary>One due outbox row, as the worker reads it.</summary>
public sealed class OutboxRow
{
    [JsonPropertyName("id")] public long Id { get; set; }
    [JsonPropertyName("delivery_id")] public object? DeliveryId { get; set; }
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("destination")] public string Destination { get; set; } = "";
    [JsonPropertyName("event_type")] public string EventType { get; set; } = "";
    [JsonPropertyName("payload")] public string Payload { get; set; } = "";
    [JsonPropertyName("attempts")] public int Attempts { get; set; }

    /// <summary>The delivery id as text, whatever the provider returned it as.</summary>
    public string DeliveryIdText => DeliveryId switch
    {
        Guid g => g.ToString("N"),
        string s => Guid.TryParse(s, out var g) ? g.ToString("N") : s,
        _ => DeliveryId?.ToString() ?? "",
    };
}
