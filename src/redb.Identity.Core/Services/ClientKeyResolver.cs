using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using redb.Core.Models.Entities;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Models;

namespace redb.Identity.Core.Services;

/// <summary>
/// Default <see cref="IClientKeyResolver"/>: the inline JWKS when the client has one, otherwise a cached fetch of
/// the client's <c>jwks_uri</c>.
/// <para>
/// The fetch can be set off by an unauthenticated caller (a client assertion or a request object naming any client),
/// so it is bounded per address:
/// <list type="bullet">
///   <item>a fetched set is reused for <see cref="ClientKeysOptions.CacheLifetime"/>;</item>
///   <item>at most one fetch is started per <see cref="ClientKeysOptions.MinimumRefreshInterval"/>, whatever asks
///   for it (an expired cache, a forced refresh after an unknown <c>kid</c>, a retry after a failure), so a failed
///   fetch is not retried per request;</item>
///   <item>concurrent callers share the one fetch in flight;</item>
///   <item>a fetch ends after <see cref="ClientKeysOptions.FetchTimeout"/> and reads at most
///   <see cref="ClientKeysOptions.MaxDocumentBytes"/>;</item>
///   <item><see cref="OutboundUrlGuard"/> checks the address before every fetch, since it may resolve differently
///   from one fetch to the next.</item>
/// </list>
/// A failed fetch keeps the last good set until a later fetch succeeds; with none, the client has no keys and the
/// caller refuses the request. The log names the client and the failure class, never the document.
/// </para>
/// </summary>
internal sealed class ClientKeyResolver : IClientKeyResolver
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ClientKeysOptions _options;
    private readonly ILogger<ClientKeyResolver> _logger;
    private readonly TimeProvider _time;

    /// <summary>One entry per <c>jwks_uri</c>; they hold the cached set, so they live as long as this singleton.</summary>
    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public ClientKeyResolver(
        IHttpClientFactory httpClientFactory,
        IOptions<RedbIdentityOptions> identityOptions,
        ILogger<ClientKeyResolver> logger,
        TimeProvider? timeProvider = null)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _options = identityOptions?.Value?.ClientKeys ?? throw new ArgumentNullException(nameof(identityOptions));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
    }

    public async ValueTask<IReadOnlyCollection<SecurityKey>> GetSigningKeysAsync(
        RedbObject<ApplicationProps> application,
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        var set = await GetJsonWebKeySetAsync(application, forceRefresh, cancellationToken).ConfigureAwait(false);
        // Copy: a cached set may be handed out again.
        return set?.GetSigningKeys().ToArray() ?? [];
    }

    public async ValueTask<JsonWebKeySet?> GetJsonWebKeySetAsync(
        RedbObject<ApplicationProps> application,
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(application);

        // Inline wins and is the only source when present: operator-controlled, no network call. A CONFIGURED inline
        // set is final even when it yields nothing — falling back to jwks_uri would hide a typo behind a working login.
        var json = application.Props.JsonWebKeySet;
        if (!string.IsNullOrWhiteSpace(json))
        {
            try
            {
                return JsonWebKeySet.Create(json);
            }
            catch (Exception e)
            {
                _logger.LogWarning(e,
                    "Client {ClientId} has an unparseable inline JWKS; treating it as having no keys.",
                    application.Props.ClientId);
                return null;
            }
        }

        var jwksUri = application.Props.JwksUri;
        if (string.IsNullOrWhiteSpace(jwksUri)) return null;

        var added = false;
        var entry = _entries.GetOrAdd(jwksUri, _ => { added = true; return new Entry(); });
        if (added && _entries.Count > _options.MaxCachedKeySets) Trim(jwksUri);

        Task<JsonWebKeySet?> fetch;
        lock (entry)
        {
            var now = _time.GetUtcNow();
            entry.LastUsed = now;
            var fresh = entry.Keys is not null && now - entry.FetchedAt < _options.CacheLifetime;
            if (fresh && !forceRefresh) return entry.Keys;
            if (entry.InFlight is null)
            {
                // One fetch per interval, whatever asked for it; a failure is not retried per request.
                if (now - entry.LastAttempt < _options.MinimumRefreshInterval) return entry.Keys;
                entry.LastAttempt = now;
                entry.InFlight = FetchAsync(jwksUri, application.Props.ClientId, entry);
            }
            fetch = entry.InFlight;
        }

        // The shared fetch has its own timeout; a caller that gives up does not cancel it for the others.
        var result = await fetch.WaitAsync(cancellationToken).ConfigureAwait(false);
        if (result is not null) return result;
        lock (entry) return entry.Keys; // a failed fetch keeps the last good set

    }

    private async Task<JsonWebKeySet?> FetchAsync(string jwksUri, string? clientId, Entry entry)
    {
        await Task.Yield();
        JsonWebKeySet? fetched = null;
        try
        {
            var rejection = await OutboundUrlGuard.ValidateAsync(
                jwksUri, _options.RequireHttps, _options.AllowPrivateNetworkTargets, CancellationToken.None)
                .ConfigureAwait(false);
            if (rejection != OutboundUrlGuard.Rejection.None)
            {
                // Refused before any socket is opened: the URL came from the client record.
                _logger.LogWarning("Refusing to fetch jwks_uri for client {ClientId}: {Reason}.",
                    clientId, OutboundUrlGuard.Describe(rejection));
                return null;
            }

            var http = _httpClientFactory.CreateClient(HttpClientName);
            http.Timeout = _options.FetchTimeout;
            // Caps the buffered body so a hostile endpoint cannot stream an unbounded response at us.
            http.MaxResponseContentBufferSize = _options.MaxDocumentBytes;
            // HttpClient.Timeout cancels the request; WaitAsync bounds the wait even if a handler ignores that.
            var document = await http.GetStringAsync(jwksUri).WaitAsync(_options.FetchTimeout).ConfigureAwait(false);
            var set = JsonWebKeySet.Create(document);
            // A set that verifies nothing is no better than none: keep the last good set.
            if (set.GetSigningKeys().Count == 0)
            {
                _logger.LogWarning("Failed to fetch JWKS for client {ClientId}: {Failure}.", clientId, "no usable signing keys");
                return null;
            }
            fetched = set;
            return fetched;
        }
        catch (Exception e)
        {
            // Unreachable, slow, refused or malformed: no new keys. Only the class of the failure is logged.
            _logger.LogWarning("Failed to fetch JWKS for client {ClientId}: {Failure}.", clientId, FailureClass(e));
            return null;
        }
        finally
        {
            lock (entry)
            {
                if (fetched is not null)
                {
                    entry.Keys = fetched;
                    entry.FetchedAt = _time.GetUtcNow();
                }
                entry.InFlight = null;
            }
        }
    }

    /// <summary>
    /// Brings the cache back to <see cref="ClientKeysOptions.MaxCachedKeySets"/>: entries whose cache lifetime has
    /// passed (or that never got a set) go first, then the least recently used. An entry with a fetch in flight, and
    /// the one just added, stay.
    /// </summary>
    private void Trim(string keep)
    {
        var now = _time.GetUtcNow();
        var candidates = new List<(string Uri, bool Expired, DateTimeOffset LastUsed)>();
        foreach (var (uri, e) in _entries)
        {
            if (uri == keep) continue;
            lock (e)
            {
                if (e.InFlight is not null) continue;
                candidates.Add((uri, e.Keys is null || now - e.FetchedAt >= _options.CacheLifetime, e.LastUsed));
            }
        }
        foreach (var c in candidates.OrderByDescending(c => c.Expired).ThenBy(c => c.LastUsed))
        {
            if (_entries.Count <= _options.MaxCachedKeySets) break;
            if (!_entries.TryGetValue(c.Uri, out var e)) continue;
            lock (e)
            {
                if (e.InFlight is not null) continue;
                _entries.TryRemove(new KeyValuePair<string, Entry>(c.Uri, e));
            }
        }
    }

    private static string FailureClass(Exception e) => e switch
    {
        TaskCanceledException or TimeoutException => "timeout",
        HttpRequestException { StatusCode: { } status } => $"HTTP {(int)status}",
        HttpRequestException => "connection failed",
        ArgumentException or System.Text.Json.JsonException => "not a JSON Web Key Set",
        _ => e.GetType().Name,
    };

    /// <summary>Number of addresses currently cached (for tests and diagnostics).</summary>
    internal int CachedKeySetCount => _entries.Count;

    /// <summary>Named <see cref="HttpClient"/> used for client JWKS fetches.</summary>
    internal const string HttpClientName = "redb-identity-client-keys";

    private sealed class Entry
    {
        public JsonWebKeySet? Keys;
        public DateTimeOffset FetchedAt;
        public DateTimeOffset LastAttempt = DateTimeOffset.MinValue;
        public DateTimeOffset LastUsed;
        public Task<JsonWebKeySet?>? InFlight;
    }
}
