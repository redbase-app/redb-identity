using System.Data.Common;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using redb.Core;
using redb.Core.Services;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.OpenIddict;
using redb.Identity.Core.Routes.Processors;
using redb.Identity.Core.Services;
using redb.Route;
using redb.Route.Abstractions;
using redb.Route.Core;
using redb.Route.Mail;
using redb.Route.RedbCore.Models;
using redb.Route.RedbCore.Repositories;
using redb.Route.RedbCore.Transactions;
using redb.Route.Transactions;
using redb.Identity.Contracts.Routes;
using redb.Identity.Contracts.Common;

namespace redb.Identity.Core.Routes;

/// <summary>
/// Core route builder for the redb Identity Server.
/// Registers all 15 direct-vm:// endpoints with error handling, throttle, and event dispatch.
/// </summary>
public class IdentityCoreRouteBuilder : RouteBuilder
{
    private readonly IServiceProvider _sp;
    private readonly string? _redbName;
    private readonly RedbIdentityOptions _options;
    private readonly IdentityAuditOptions _auditOptions;

    /// <summary>The thread pool profile of the wire taps that carry events to the events route.</summary>
    internal const string EventTapPool = "identity-audit";
    private readonly IProcessor? _managementAuth;
    private readonly IProcessor? _scimAuth;

    /// <summary>
    /// How many times a transient <see cref="DbException"/> is redelivered. Two places must agree on
    /// it — <c>MaximumRedeliveries</c> and the <c>RetryWhile</c> predicate that replaces it — so they
    /// read the same constant instead of each carrying its own literal. See the handler below.
    /// </summary>
    private const int MaxDbRedeliveries = 3;

    /// <summary>
    /// The gate at the entrance of the management, self-service and SCIM surface. Created once per
    /// Configure() with the security logger; every route on that surface takes it as its first processor
    /// through <see cref="WithIdempotentTx"/> or explicitly. See <see cref="RequireManagementContextProcessor"/>.
    /// </summary>
    private RequireManagementContextProcessor? _requireManagementContext;

    private RequireManagementContextProcessor RequireManagementContext
        => _requireManagementContext
           ?? throw new InvalidOperationException("The management-context gate is created at the start of Configure(); a management route was wired before it.");

    public IdentityCoreRouteBuilder(
        IServiceProvider sp,
        IOptions<RedbIdentityOptions> options,
        IOptions<IdentityAuditOptions>? auditOptions = null,
        IProcessor? managementAuth = null,
        IProcessor? scimAuth = null)
    {
        _sp = sp;
        _options = options.Value;
        _auditOptions = auditOptions?.Value ?? new IdentityAuditOptions();
        _redbName = _options.RedbInstanceName;
        _managementAuth = managementAuth;
        _scimAuth = scimAuth;
    }

    protected override void Configure()
    {
        var handler = _sp.GetRequiredService<RedbRouteOpenIddictServerHandler>();
        var timeProvider = _sp.GetService<TimeProvider>() ?? TimeProvider.System;

        // One subscription cache per route set: the events route reads it, the webhook management
        // processor drops it on every change. The registered instance when AddRedbIdentityServer ran.
        var webhookCache = _sp.GetService<redb.Identity.Core.Events.WebhookSubscriptionCache>()
            ?? new redb.Identity.Core.Events.WebhookSubscriptionCache(timeProvider, _options.Delivery.SubscriptionCache);
        var uniqueViolationMetrics = _sp.GetService<redb.Identity.Core.Metrics.IdentityMetrics>();

        // Every event leaves its route on a wire tap to the events route. The taps share one bounded pool
        // profile: at most Identity:Audit:TapConcurrency events in the events route at once per tap; past
        // the queue the request that raised the event runs it itself, so a slow audit write slows the
        // requests instead of piling up work without bound.
        Context?.AddThreadPoolProfile(EventTapPool, new redb.Route.Configuration.ThreadPoolProfile
        {
            MaxConcurrency = Math.Max(1, _auditOptions.TapConcurrency),
        });

        // ── Builder-level error handling ──

        // DB errors: transient ones are retried, deterministic ones are not.
        //
        // One handler and not two: the context registers a global handler per exception type and refuses a
        // second for DbException, so the distinction has to be made inside.
        //
        // A unique-constraint violation collides on the third attempt exactly as it did on the first, so
        // RetryWhile keeps the retries for real outages. And it is a conflict, not an outage: answering
        // 503 tells the caller "the database is down, come back later" about something only they can fix
        // and that will never fix itself. This handler sees the violations the driver raises itself: the
        // _users table (login, UX_users_email), reached by users and SCIM. A SCIM demo reusing one e-mail
        // address used to be told the database was unavailable, and the hunt started there instead of
        // ending there. A violated [RedbUnique] key arrives as RedbUniqueViolationException and has its
        // own handler below.
        OnException<DbException>()
            .MaximumRedeliveries(MaxDbRedeliveries)
            .RedeliveryDelay(TimeSpan.FromMilliseconds(200))
            .UseExponentialBackOff()
            .BackOffMultiplier(2.0)
            // A retry starts the route over, and by then the body is what the steps before the failure left in it:
            // on a transacted route that fails at commit, the processor's own answer. Replayed as the request, it
            // came back as a validation error ("Id is required") for an outage. The retry gets the request again.
            .UseOriginalBody()
            // The bound is carried INSIDE the predicate, and that is not a duplicate of the line above.
            // RetryWhile does not narrow MaximumRedeliveries — it REPLACES it: OnExceptionProcessor
            // takes the predicate instead of the count check, inside a `while (true)` with no outer
            // bound. A predicate asking only "is this not a unique violation?" retries an ordinary
            // outage forever, and since the delay doubles every round the route stops answering
            // altogether. MaximumRedeliveries stays above as the documented policy and as the bound
            // that applies the day this predicate goes away.
            .RetryWhile(e => !IdentityProcessorHelpers.IsUniqueViolation(e.Exception)
                             && e.In.GetHeader<int>("CamelRedeliveryCounter") < MaxDbRedeliveries)
            .Handled()
            .LogStackTrace()
            .Process(e =>
            {
                var outMsg = EnsureOut(e);

                if (IdentityProcessorHelpers.IsUniqueViolation(e.Exception))
                {
                    AnswerDuplicate(e, uniqueViolationMetrics);
                    return;
                }

                outMsg.Body = ErrorResponse("server_error", "Database temporarily unavailable.");
                outMsg.Headers["redbHttp.ResponseCode"] = 503;
            });

        // A violated [RedbUnique] key that the processor did not catch itself: the loser of a concurrent
        // create, whose check before the insert saw nothing. The typed exception needs a handler of its
        // own. It carries the driver exception as its cause, but the handler is chosen by the closest
        // type over the whole chain: RedbUniqueViolationException is one step from Exception, while
        // Npgsql's PostgresException is two steps from DbException, so on PostgreSQL the catch-all below
        // won and the caller was told 500 about a conflict. Not retried: it collides again every time.
        OnException<redb.Core.Exceptions.RedbUniqueViolationException>()
            .Handled()
            .LogStackTrace()
            .Process(e => AnswerDuplicate(e, uniqueViolationMetrics));

        // Catch-all: unexpected errors → generic server_error, no internals leaked
        OnException<Exception>()
            .Handled()
            .LogStackTrace()
            .Process(e =>
            {
                var outMsg = EnsureOut(e);
                outMsg.Body = ErrorResponse("server_error", "An unexpected error occurred.");
                outMsg.Headers["redbHttp.ResponseCode"] = 500;
            });

        // ── Protocol endpoints ──

        // C2 — single shared trusted-proxy resolver. Sanitizes redbHttp.RemoteAddress on
        // routes consumed by per-IP throttling / per-IP lockout BEFORE any of those see it.
        // Secure-by-default: when ReverseProxies.TrustForwardedFor is false (default) the
        // processor is a no-op. See ReverseProxyOptions for trust model.
        var trustedProxy = new TrustedProxyResolverProcessor(
            _options.ReverseProxies,
            _sp.GetService<ILoggerFactory>()?.CreateLogger<TrustedProxyResolverProcessor>());

        // C1 — Per-IP / per-(IP+username) rate limit. Built only when enabled in config so
        // that disabled-installations have zero overhead. Camel-style conditional pipeline:
        // the route chain is split at trustedProxy and the optional Process(...) calls are
        // appended via local IRouteDefinition references before the OnException/business
        // processors are attached.
        var rlEnabled = _options.RateLimit.Enabled;
        // E5: security-channel logger — rate-limit breaches and per-(IP+user) failure
        // ceilings are audit-class signals and flow through RedbIdentity.Security so
        // downstream log-routing can mirror them to SIEM/audit sinks.
        var securityLogger = _sp.GetService<ILoggerFactory>() is { } lf
            ? Security.IdentitySecurityLog.CreateLogger(lf)
            : null;
        // The management surface refuses exchanges without a management context; the gate is one
        // instance shared by every route on that surface, created before the first of them is wired.
        _requireManagementContext = new RequireManagementContextProcessor(securityLogger);
        var rlLogger = securityLogger;
        var perIpThrottle = rlEnabled
            ? new RateLimitProcessor(
                _sp,
                bucketTag: "any",
                limitSelector: o => o.PerIpPerMinute,
                windowSelector: _ => TimeSpan.FromMinutes(1),
                logger: rlLogger)
            : null;
        // The credential check of the login route, wrapped by the per-(IP+username) failure counter when rate
        // limiting is on: the counter reads the request before the check and the check's answer after it.
        IProcessor loginCheck = new LoginProcessor(_sp);
        if (rlEnabled)
            loginCheck = new LoginFailureRecorderProcessor(_sp, loginCheck, securityLogger);

        // 1. Token — issuance is atomic: the token entry and the authorization entry either both
        // land or neither does.
        //
        // This wrap USED to be impossible. The OpenIddict stores (RedbTokenStore,
        // RedbAuthorizationStore) resolve IRedbService from Identity's child container, and in the
        // .tpkg topology that container used to open a host scope of its own per DI scope — a SECOND
        // connection. The route transaction runs on the connection redb.Route caches on the exchange,
        // so the stores wrote OUTSIDE it (no atomicity), and the second connection then blocked on the
        // row locks the first one held while the first awaited the call that opened the second.
        // Deadlock, cleared only by the 30s transaction timeout. Not a
        // SQLite quirk: it happens on Npgsql as well; SQLite (single writer) only made it louder.
        //
        // HostRedbScope now binds IRedbService to the exchange's instance (see IdentityExchangeAccessor),
        // so the stores enlist in this transaction instead of fighting it. Same reason the addon
        // scenario works: an addon that wraps its own route in WithRedbTx and calls
        // direct-vm://identity-token now gets ONE atomic commit across its own write and the token issue.
        //
        // Note on the password grant: Argon2id verify (~250 ms at OWASP parameters) happens inside this
        // route, hence inside the transaction window. The redb transaction is deferred — the write lock
        // is taken at the first WRITE, which is after the verify — but this is the thing to watch under
        // load on SQLite, where there is a single writer per database.
        // RouteId goes INSIDE From(...), before the wrap: WithRedbTx returns the transaction
        // definition, and an id set on that would not land on the route the registry looks up.
        var tokenRoute = WithRedbTx(From(IdentityEndpoints.Token)
                .RouteId(IdentityEndpoints.RouteIds.Token))
            .Process(trustedProxy);
        if (perIpThrottle is not null) tokenRoute = tokenRoute.Process(perIpThrottle);
        tokenRoute
            .OnException<InvalidOperationException>()
                .OnWhen(e => IsOAuthError(e.Exception))
                .Handled()
                .Process(MapOAuthExceptionToRfc6749Response)
            .EndOnException()
            .Throttle(
                ExtractClientIdForThrottle,
                _options.TokenThrottleMaxPerPeriod,
                _options.TokenThrottlePeriod)
                .RejectOnOverflow()
            // F3: emit `identity.token-request` metric (count + latency histogram) and a
            // matching OTEL span. Static step-name keeps Prometheus cardinality bounded.
            .Traced("identity.token-request")
                .Metered("identity.token-request", new TokenEndpointProcessor(handler, timeProvider))
            .EndTraced()
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 2. Authorize (WireTap). Not route-transacted, and correctly so: the only write is a single
        // authorization-code entry through OpenIddict's authorization store — one store operation,
        // atomic on its own. There is no multi-row write here for a route transaction to make atomic.
        // (This is a different situation from Token, which DOES write two coupled entries — token +
        // authorization — and is therefore wrapped; see its note above.)
        From(IdentityEndpoints.Authorize)
            .RouteId(IdentityEndpoints.RouteIds.Authorize)
            .Process(new AuthorizeEndpointProcessor(handler))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 3. Userinfo (read-only, no WireTap)
        From(IdentityEndpoints.Userinfo)
            .RouteId(IdentityEndpoints.RouteIds.Userinfo)
            .Process(new UserinfoEndpointProcessor(handler));

        // 4. Introspect (DoTry/DoCatch expired tokens, read-only).
        // H6 (RFC 7662): emits TokenIntrospected audit event for every well-formed call,
        // so the route DOES WireTap to events even though it does not mutate state itself.
        From(IdentityEndpoints.Introspect)
            .RouteId(IdentityEndpoints.RouteIds.Introspect)
            .DoTry()
                .Process(new IntrospectionEndpointProcessor(handler))
            .DoCatch<SecurityTokenExpiredException>()
                .Process(e => { e.Out ??= e.In; e.Out.Body = new redb.Identity.Contracts.Tokens.IntrospectionResponse { Active = false }; })
            .End()
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 5. Revoke (WireTap). Not route-transacted, correctly: a single token-status write through
        // OpenIddict's token store — one atomic store operation, no multi-row write for a route
        // transaction to guard. Do NOT add WithRedbTx here expecting an atomicity gain; there is none
        // to be had.
        From(IdentityEndpoints.Revoke)
            .RouteId(IdentityEndpoints.RouteIds.Revoke)
            .Process(new RevocationEndpointProcessor(handler, timeProvider))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 6. Discovery (read-only, no WireTap)
        From(IdentityEndpoints.Discovery)
            .RouteId(IdentityEndpoints.RouteIds.Discovery)
            .Process(new DiscoveryEndpointProcessor(handler));

        // 7. JWKS (read-only, no WireTap)
        //    When the PROPS signing-key store is enabled, the JWKS is served LIVE from the
        //    store on every request so admin /signing-keys/rotate and /retire reflect
        //    immediately — see LiveJwksProcessor. Otherwise we fall back to OpenIddict's
        //    static JWKS handler that picks from the frozen options.SigningCredentials list.
        if (_options.UsePropsSigningKeyStore)
        {
            var signingKeyStore = _sp.GetRequiredService<redb.Identity.Core.Keys.ISigningKeyStore>();
            From(IdentityEndpoints.Jwks)
                .RouteId(IdentityEndpoints.RouteIds.Jwks)
                .Process(new LiveJwksProcessor(signingKeyStore));
        }
        else
        {
            From(IdentityEndpoints.Jwks)
                .RouteId(IdentityEndpoints.RouteIds.Jwks)
                .Process(new JwksEndpointProcessor(handler));
        }

        // 8. Device Authorization (RFC 8628). Device-code persist + state update both go
        // through OpenIddict stores (DI-scoped IRedbService) — atomicity is at the store
        // level. Route-level redb-tx wrap removed (see Token endpoint note).
        if (_options.Features.EnableDeviceCodeFlow)
        {
            From(IdentityEndpoints.Device)
                .RouteId(IdentityEndpoints.RouteIds.Device)
                .Process(new DeviceEndpointProcessor(handler))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            // 9. End-User Verification (RFC 8628 §3.3).
            From(IdentityEndpoints.Verification)
                .RouteId(IdentityEndpoints.RouteIds.Verification)
                .Process(new VerificationEndpointProcessor(handler))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // Pushed Authorization Requests (RFC 9126 / Z6). PAR persists a one-time request_uri
        // via OpenIddict's authorization store on its own DI-scoped IRedbService — same
        // pattern as Authorize. Throttled per-IP same as Token because PAR is a back-channel
        // POST that can be brute-forced. Route-level redb-tx wrap removed (see Token note).
        if (_options.Features.EnablePushedAuthorization)
        {
            var parRoute = From(IdentityEndpoints.PushedAuthorization)
                .RouteId(IdentityEndpoints.RouteIds.PushedAuthorization)
                .Process(trustedProxy);
            if (perIpThrottle is not null) parRoute = parRoute.Process(perIpThrottle);
            parRoute
                .Throttle(
                    ExtractClientIdForThrottle,
                    _options.TokenThrottleMaxPerPeriod,
                    _options.TokenThrottlePeriod)
                    .RejectOnOverflow()
                .Traced("identity.par-request")
                    .Metered("identity.par-request", new PushedAuthorizationEndpointProcessor(handler))
                .EndTraced()
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // Dynamic Client Registration (RFC 7591). No Idempotency-Key cache: a registrant has no caller identity of its
        // own to key a replay by (the initial access token is one shared value, open registration has none); a
        // repeated registration registers again. NOTE on tx: DynamicRegistrationProcessor
        // ONLY calls _context.GetIdentityService<IOpenIddictApplicationManager>() — the
        // application persist + secret-hash both flow through OpenIddict's DI-scoped
        // RedbApplicationStore (a different IRedbService, different SqliteRedbConnection)
        // than the per-exchange one any route-level WithRedbTx wraps. The wrap was therefore
        // a no-op atomicity-wise but held the SQLite single-writer lock during the
        // ~30-second OpenIddict pipeline, causing every concurrent writer to time out with
        // SQLITE_BUSY (the failure mode the diag run captured). Removed.
        if (_options.Features.EnableDynamicRegistration)
        {
            From(IdentityEndpoints.DynamicRegister)
                .RouteId(IdentityEndpoints.RouteIds.DynamicRegister)
                .Throttle(
                    e => e.In.GetHeader<string>("redbHttp.RemoteAddress") ?? "anonymous",
                    _options.DynamicRegistrationThrottleMaxPerPeriod,
                    _options.DynamicRegistrationThrottlePeriod)
                    .RejectOnOverflow()
                .Process(new DynamicRegistrationProcessor(
                    Context!,
                    _sp.GetRequiredService<IOptions<RedbIdentityOptions>>(),
                    timeProvider: null,
                    loggerFactory: _sp.GetService<ILoggerFactory>()))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            // Z2 (RFC 7592): Client configuration endpoint. Read/Update/Delete gated by the
            // registration_access_token issued at DCR time. ClientRegistrationManagementProcessor
            // does its primary read+write via OpenIddict's ApplicationManager (DI-scoped,
            // separate IRedbService → separate SqliteRedbConnection); the per-exchange IRedbService
            // at line 153 is used only for minor side-effects. A route-level WithRedbTx held the
            // SQLite writer lock on the per-exchange connection while OpenIddict's manager
            // opened a SECOND connection on the same DB file for the actual DELETE — self-
            // deadlock, 5s busy_timeout × ~7 retries = ~34s observed on RFC 7592 DELETE. Same
            // pattern as account/register. Atomicity at OpenIddict store level is preserved.
            From(IdentityEndpoints.DynamicRegisterManage)
                .RouteId(IdentityEndpoints.RouteIds.DynamicRegisterManage)
                .Process(new ClientRegistrationManagementProcessor(Context!, _redbName, _options))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // 10. Login (credential verification → session cookie set by HTTP facade).
        //
        // Deliberately NOT route-transacted, and this one is a trap worth spelling out. Login always
        // runs Argon2id verify (~250 ms, up to seconds under load) BEFORE it writes anything. A
        // route-level WithRedbTx opens the transaction at the top of the route, so on SQLite (single
        // writer) it would hold the write lock across that whole CPU-bound verify, serialising every
        // concurrent login — a real, measured stall, not a theoretical one.
        //
        // And there is nothing to make atomic anyway: the sole transactional write is one
        // SessionService.CreateAsync (a single SaveAsync, atomic on its own). The password auto-rehash
        // is fire-and-forget on its own scope by design and must not be pulled into a login
        // transaction. So a wrap here would buy zero atomicity at the cost of a writer-lock over
        // Argon2id. If a future change makes login write multiple coupled rows, wrap THAT write inside
        // the processor (a segment transaction after the verify), never the whole route.
        var loginRoute = From(IdentityEndpoints.Login)
            .RouteId(IdentityEndpoints.RouteIds.Login)
            .Process(trustedProxy);
        if (perIpThrottle is not null) loginRoute = loginRoute.Process(perIpThrottle);
        // F3: identity.login span+meter — covers credential check + failure-recorder. The
        // LoginFailureRecorder is intentionally inside the same span so brute-force lockout
        // increments are visible in distributed traces.
        loginRoute
            .Traced("identity.login")
                .Metered("identity.login", loginCheck)
            .EndTraced()
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 11. MFA TOTP verification (code → session with mfaVerified)
        // B3: dedup by (jti, code) — defends against retransmits / captured-request replay,
        // legitimate retry with a different code still passes through.
        // The B1 row-lock + FailedAttempts++ inside the processor remain the brute-force guard.
        var mfaIdempotentRepo = new RedbIdempotentRepository(
            _sp.GetRequiredService<IServiceScopeFactory>(),
            new RedbIdempotentOptions
            {
                ProcessorName = "identity-mfa-verify",
                Ttl = TimeSpan.FromMinutes(15) // matches MfaState TTL ceiling
            });
        var mfaStateProtector = _sp.GetRequiredService<MfaStateProtector>();

        // MfaVerify: NOT route-transacted, because the processor already opens its OWN segment
        // transaction exactly where it is needed — BeginTransactionAsync around
        // LockForUpdate(mfaObj) + verify + persist(FailedAttempts/Lockout). That is the correct
        // pattern (a transaction around the write, not around the whole route), and it is cheap here
        // because MFA verify is TOTP, not Argon2id. A route-level WithRedbTx would NEST an outer
        // transaction over that inner one — strictly worse than leaving the inner one to do its job.
        From(IdentityEndpoints.MfaVerify)
            .RouteId(IdentityEndpoints.RouteIds.MfaVerify)
            .Process(trustedProxy)
            .IdempotentConsumer(e =>
            {
                var body = e.In.Body as IDictionary<string, object?>;
                var token = body?.TryGetValue("mfa_state", out var s) == true ? s?.ToString() : null;
                var code = body?.TryGetValue("code", out var c) == true ? c?.ToString() : null;
                if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(code))
                    return string.Empty; // bad request — let processor return invalid_request
                var st = mfaStateProtector.Unprotect(token);
                if (st is null || st.Jti == Guid.Empty)
                    return string.Empty; // expired/invalid/legacy state — let processor handle
                return $"mfa-verify:{st.Jti:N}:{code}";
            }, mfaIdempotentRepo, skipDuplicate: true)
            // F3: identity.mfa-verify — security-critical step, span enables forensic timeline
            // reconstruction; histogram detects slow TOTP-secret-protector decryption.
            .Traced("identity.mfa-verify")
                .Metered("identity.mfa-verify", new MfaVerifyProcessor(_sp))
            .EndTraced()
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 11b. MFA challenge dispatch (SMS/Email OTP send)
        From(IdentityEndpoints.MfaChallenge)
            .RouteId(IdentityEndpoints.RouteIds.MfaChallenge)
            .Process(trustedProxy)
            .Process(new MfaChallengeProcessor(_sp))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 11c. B9 / BUG-9 — Auth0-style gated method enumeration.
        From(IdentityEndpoints.MfaListMethods)
            .RouteId(IdentityEndpoints.RouteIds.MfaListMethods)
            .Process(trustedProxy)
            .Process(new MfaListMethodsProcessor(_sp));

        // 11d. Phase 9d — cross-context broker queries served to other Tsak contexts
        //      (currently only the redb.Identity.Http facade in 'identity.http').
        //      All three are read-only, in-memory after warm-up, and bypass throttle/audit
        //      because the caller is a trusted in-process facade, not external traffic.
        From(IdentityEndpoints.CorsCheck)
            .RouteId(IdentityEndpoints.RouteIds.CorsCheck)
            .Process(new CorsCheckProcessor(_sp));

        From(IdentityEndpoints.ValidatePostLogoutRedirect)
            .RouteId(IdentityEndpoints.RouteIds.ValidatePostLogoutRedirect)
            .Process(new ValidatePostLogoutRedirectProcessor(_sp));

        From(IdentityEndpoints.MfaMethodsFromState)
            .RouteId(IdentityEndpoints.RouteIds.MfaMethodsFromState)
            .Process(new MfaMethodsFromStateProcessor(_sp));

        // 12. MFA recovery code verification — marks recovery code consumed.
        // Same as MfaVerify: NOT route-transacted because the processor opens its own segment
        // transaction around LockForUpdate(mfaObj) + match + mark-consumed, which is exactly where
        // the atomicity is needed (so two concurrent uses of one code cannot both succeed). No
        // Argon2id in the window; a route-level wrap would only nest over that inner transaction.
        From(IdentityEndpoints.MfaRecovery)
            .RouteId(IdentityEndpoints.RouteIds.MfaRecovery)
            .Process(trustedProxy)
            .Process(new MfaRecoveryProcessor(_sp))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13. MFA management (setup, confirm, disable, status)
        // B8: RequireSelfOrAdminProcessor enforces self-vs-admin so a token with the
        // self-service scope (identity:account) cannot mutate another user's MFA. An exchange
        // without a management context is refused twice over: by RequireManagementContext at the
        // route entrance and by this processor itself — direct-vm is a transport, not a trust level.
        // E2: Idempotency-Key cache placed AFTER mfaSelfOrAdmin so authorization is always
        // re-checked on replays (a revoked token must not unlock cached responses).
        // The granular MFA scopes admit as admin, as the scope table promises: identity:mfa:write for every
        // operation, identity:mfa:read for status.
        var mfaSelfOrAdmin = new RequireSelfOrAdminProcessor(
            _options.ManagementScope,
            _options.AccountScope,
            securityLogger,
            new RequireSelfOrAdminProcessor.SurfaceScopes(
                redb.Identity.Contracts.Configuration.IdentityScopes.MfaWrite,
                redb.Identity.Contracts.Configuration.IdentityScopes.MfaRead,
                new HashSet<string>(StringComparer.Ordinal) { "status" }));

        // MfaManage (setup / confirm / disable): NOT route-transacted. Each operation is a single
        // MFA-object mutation through MfaSetupProcessor — one write, atomic on its own — so there is
        // no multi-row write for a route transaction to guard. The idempotency pre/post below are
        // independent of any DB transaction (they cache the response), so they stay.
        var mfaManageRoute = From(IdentityEndpoints.MfaManage)
            .RouteId(IdentityEndpoints.RouteIds.MfaManage)
            .Process(RequireManagementContext)
            .Process(mfaSelfOrAdmin);
        var mfaManagePre = BuildIdempotencyPre("mfa-manage");
        if (mfaManagePre is not null) mfaManageRoute = mfaManageRoute.Process(mfaManagePre);
        mfaManageRoute = mfaManageRoute.Process(new MfaSetupProcessor(_sp));
        var mfaManagePost = BuildIdempotencyPost();
        if (mfaManagePost is not null) mfaManageRoute = mfaManageRoute.Process(mfaManagePost);
        mfaManageRoute.WireTap(IdentityEndpoints.Events, EventTapPool);

        // ── Management endpoints (all with WireTap) ──

        // 8. Manage Apps — E2: Idempotency-Key cache, no redb-tx wrap (wrapInRedbTx:false).
        // ApplicationManagementProcessor does its work through OpenIddict's ApplicationManager, and
        // each Create/Update/Delete is a single atomic manager operation — there is no multi-row
        // write here for a route transaction to make atomic. The idempotency cache below is
        // independent of any DB transaction, so it stays. (Historically a route wrap here also
        // deadlocked the manager's own connection against the route lock — the connection-binding
        // fix that restored WithRedbTx on Token would remove that hazard, but there is still no
        // atomicity to gain, so the wrap stays off on purpose.)
        WithIdempotentTx(
            From(IdentityEndpoints.ManageApps).RouteId(IdentityEndpoints.RouteIds.ManageApps),
            "manage-apps",
            new ApplicationManagementProcessor(Context!, _redbName, _options),
            wrapInRedbTx: false)
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 9. Manage Scopes — E1: tx-wrapped. E2: Idempotency-Key cache.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageScopes).RouteId(IdentityEndpoints.RouteIds.ManageScopes),
            "manage-scopes",
            new ScopeManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 10. Manage Users — E1: tx-wrapped (multi-row writes for users + props). E2: Idempotency-Key cache.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageUsers).RouteId(IdentityEndpoints.RouteIds.ManageUsers),
            "manage-users",
            new UserManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 11. Manage Tokens — E1: tx-wrapped (revoke/cleanup batches). E2: Idempotency-Key cache.
        var backgroundDeletion = _sp.GetService<IBackgroundDeletionService>();
        var cleanupProcessor = new TokenCleanupProcessor(Context!, _sp.GetRequiredService<IOptions<RedbIdentityOptions>>(), _redbName, backgroundDeletion);
        WithIdempotentTx(
            From(IdentityEndpoints.ManageTokens).RouteId(IdentityEndpoints.RouteIds.ManageTokens),
            "manage-tokens",
            new TokenManagementProcessor(Context!, _redbName, cleanupProcessor))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 12. Manage Groups — E1: tx-wrapped. E2: Idempotency-Key cache.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageGroups).RouteId(IdentityEndpoints.RouteIds.ManageGroups),
            "manage-groups",
            new GroupManagementProcessor(Context!, _redbName, backgroundDeletion))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13. Manage Consents — E1: tx-wrapped. E2: Idempotency-Key cache.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageConsents).RouteId(IdentityEndpoints.RouteIds.ManageConsents),
            "manage-consents",
            new ConsentManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13b. H9 — Audit query (read-only, no tx/idempotency/WireTap).
        From(IdentityEndpoints.ManageAudit)
            .RouteId(IdentityEndpoints.RouteIds.ManageAudit)
            .Process(RequireManagementContext)
            .Process(new AuditQueryProcessor(Context!, _redbName));

        // 13b-iv. Signing-key lifecycle (list / rotate / retire). Mounted unconditionally
        // so the admin surface is the same regardless of whether the PROPS store is enabled
        // — when disabled, the processor just returns an empty list / "no active store"
        // error. WireTap fires SigningKeyRotated / SigningKeyRetired audit events.
        {
            var signingKeyStore = _sp.GetService<redb.Identity.Core.Keys.ISigningKeyStore>();
            if (signingKeyStore is not null)
            {
                From(IdentityEndpoints.ManageSigningKeys)
                    .RouteId(IdentityEndpoints.RouteIds.ManageSigningKeys)
                    .Process(RequireManagementContext)
                    .Process(new SigningKeysManagementProcessor(signingKeyStore))
                    .WireTap(IdentityEndpoints.Events, EventTapPool);
            }
        }

        // 13b-i. N7-3 — Admin impersonation overlay (start/stop). Does not mint tokens;
        // emits audit events only. No tx / no idempotency cache (purely an audit beacon).
        From(IdentityEndpoints.ManageImpersonation)
            .RouteId(IdentityEndpoints.RouteIds.ManageImpersonation)
            .Process(RequireManagementContext)
            .Process(new ImpersonationManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13c. H5 — Manage Claim Mappers (declarative claims). E1: tx, E2: Idempotency-Key cache.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageClaimMappers).RouteId(IdentityEndpoints.RouteIds.ManageClaimMappers),
            "manage-claim-mappers",
            new ClaimMapperManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13d. H5 — Manage Claim Scopes (reusable mapper bundles + Application↔Scope assignments).
        WithIdempotentTx(
            From(IdentityEndpoints.ManageClaimScopes).RouteId(IdentityEndpoints.RouteIds.ManageClaimScopes),
            "manage-claim-scopes",
            new ClaimScopeManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13e. S2 — Manage Claim Definitions (schema with required + type + regex).
        WithIdempotentTx(
            From(IdentityEndpoints.ManageClaimDefinitions).RouteId(IdentityEndpoints.RouteIds.ManageClaimDefinitions),
            "manage-claim-definitions",
            new ClaimDefinitionsManagementProcessor(Context!, _redbName, _sp.GetRequiredService<ILoggerFactory>().CreateLogger<ClaimDefinitionsManagementProcessor>()))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13f. B.3 — Manage Roles (registry + assignments).
        WithIdempotentTx(
            From(IdentityEndpoints.ManageRoles).RouteId(IdentityEndpoints.RouteIds.ManageRoles),
            "manage-roles",
            new RoleManagementProcessor(Context!, _redbName, _sp.GetRequiredService<ILoggerFactory>().CreateLogger<RoleManagementProcessor>()))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 13g. W1 — Manage Webhook subscriptions (admin CRUD).
        WithIdempotentTx(
            From(IdentityEndpoints.ManageWebhooks).RouteId(IdentityEndpoints.RouteIds.ManageWebhooks),
            "manage-webhooks",
            new WebhookManagementProcessor(Context!, _redbName, _sp.GetRequiredService<ILoggerFactory>().CreateLogger<WebhookManagementProcessor>(), webhookCache))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 14. Logout — E1: tx-wrapped (revokes session + tokens).
        var logoutLogger = _sp.GetRequiredService<ILoggerFactory>().CreateLogger<LogoutProcessor>();
        var oidcServerOptions = _sp.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>();
        var logoutConfirmation = _sp.GetRequiredService<LogoutConfirmationProtector>();
        WithRedbTx(From(IdentityEndpoints.Logout)
            .RouteId(IdentityEndpoints.RouteIds.Logout))
            .Process(new LogoutProcessor(Context!, oidcServerOptions, logoutConfirmation, _redbName, logoutLogger))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 14b. Consent grant (user-facing approval from consent page) — E1: tx-wrapped.
        WithRedbTx(From(IdentityEndpoints.ConsentGrant)
            .RouteId(IdentityEndpoints.RouteIds.ConsentGrant))
            .Process(new ConsentGrantProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 15. Manage Sessions — E1: tx-wrapped. E2: Idempotency-Key cache.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageSessions).RouteId(IdentityEndpoints.RouteIds.ManageSessions),
            "manage-sessions",
            new SessionManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 15a. W6-0: Backchannel revoked-sids list — `add` and `since` operations.
        // E1: tx-wrapped. E2: Idempotency-Key cache (RPs may retry add on transient errors).
        WithIdempotentTx(
            From(IdentityEndpoints.RevokedSids).RouteId(IdentityEndpoints.RouteIds.RevokedSids),
            "revoked-sids",
            new RevokedSidsManagementProcessor(
                Context!,
                _sp.GetRequiredService<IOptions<RedbIdentityOptions>>(),
                _redbName,
                timeProvider))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 15b. /me/sessions — H3-SSO (v1.0 DoD §6 scoped-subset). Self-service list/revoke
        // of the caller's own sessions. User id is derived from the authenticated token
        // subject; request body is NOT trusted for user targeting. Supports both
        // `identity:manage` and `identity:account` scopes — admins calling the /me endpoint
        // get their own sessions, identical to non-admin callers. Cross-user administration
        // remains on the admin route above.
        WithRedbTx(
            From(IdentityEndpoints.MeSessions).RouteId(IdentityEndpoints.RouteIds.MeSessions))
            .Process(RequireManagementContext)
            .Process(new MeSessionsProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // 15c. /me/profile + /me/password + /me/mfa + /me/consents — H3 (v1.0 DoD §6).
        // Self-service "complete SSO account console" surface. Each processor derives
        // the user id from the authenticated token subject (NEVER from the request
        // body) so that admin callers using their own access token can only manage
        // their own profile through these routes. Cross-user administration stays on
        // the corresponding admin endpoints (/users, /mfa, /users/{id}/consents).
        // MeProfile / MePassword / Password* / EmailVerify* / ChangeEmail* :
        // these processors take BOTH per-exchange IRedbService AND _sp (DI scope) for stores
        // like IPasswordHistoryStore / IEmailVerificationTokenStore / IChangeEmailTokenStore /
        // ISigningKeyStore that internally call _scopeFactory.CreateAsyncScope() and resolve
        // their own IRedbService — a SECOND SqliteRedbConnection on the same DB file. A route-
        // level WithRedbTx held the writer lock on conn A while the store opened conn B for
        // its INSERT/UPDATE, causing 5 s busy_timeout × ~7 retries = ~34s on every invocation
        // (confirmed for AccountRegister via [Diag-AR] anchor: 34,204 ms in historyStore.RecordAsync
        // alone). Per-exchange atomicity for the processor's own writes is preserved
        // (each redb.SaveAsync still uses one short tx) — only the cross-store atomicity goes,
        // which was never enforceable anyway because the store ran on a separate connection.
        From(IdentityEndpoints.MeProfile).RouteId(IdentityEndpoints.RouteIds.MeProfile)
            .Process(RequireManagementContext)
            .Process(new MeProfileProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        From(IdentityEndpoints.MePassword).RouteId(IdentityEndpoints.RouteIds.MePassword)
            .Process(RequireManagementContext)
            .Process(new MePasswordProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // N-4 (Session C): anonymous password-recovery endpoints. Anti-enumeration is
        // enforced inside the processor (always 200/success). trustedProxy + perIpThrottle
        // are layered upstream so brute-force enumeration of the email field is rate-limited
        // per real client IP (X-Forwarded-For respected only behind trusted proxies).
        var passwordForgotRoute = From(IdentityEndpoints.PasswordForgot)
            .RouteId(IdentityEndpoints.RouteIds.PasswordForgot)
            .Process(trustedProxy);
        if (perIpThrottle is not null) passwordForgotRoute = passwordForgotRoute.Process(perIpThrottle);
        passwordForgotRoute
            .Process(new PasswordForgotProcessor(Context!, _sp, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        var passwordResetRoute = From(IdentityEndpoints.PasswordReset)
            .RouteId(IdentityEndpoints.RouteIds.PasswordReset)
            .Process(trustedProxy);
        if (perIpThrottle is not null) passwordResetRoute = passwordResetRoute.Process(perIpThrottle);
        passwordResetRoute
            .Process(new PasswordResetProcessor(Context!, _sp, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // N-4 (Session C, N4-6): e-mail-verification routes. Feature-gated by
        // RedbIdentityOptions.EmailVerification.Enabled (default OFF) so existing
        // deployments without an IEmailNotificationChannel keep the same route count.
        // /me/verify-email/send is authenticated (Me* convention); /account/verify-email/confirm
        // is anonymous and rate-limited identically to password-recovery.
        if (_options.EmailVerification.Enabled)
        {
            From(IdentityEndpoints.MeEmailVerifySend).RouteId(IdentityEndpoints.RouteIds.MeEmailVerifySend)
                .Process(RequireManagementContext)
                .Process(new EmailVerifySendProcessor(Context!, _sp, _redbName))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            var emailVerifyConfirmRoute = From(IdentityEndpoints.EmailVerifyConfirm)
                .RouteId(IdentityEndpoints.RouteIds.EmailVerifyConfirm)
                .Process(trustedProxy);
            if (perIpThrottle is not null)
                emailVerifyConfirmRoute = emailVerifyConfirmRoute.Process(perIpThrottle);
            emailVerifyConfirmRoute
                .Process(new EmailVerifyConfirmProcessor(Context!, _sp, _redbName))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // N-4 (Session E, N4-7): strict verify-then-commit change-of-e-mail routes.
        // Feature-gated by RedbIdentityOptions.ChangeEmail.Enabled (default OFF).
        // /me/change-email/request is authenticated (Me* convention); /change-email/confirm
        // is anonymous and rate-limited identically to password-recovery / verify-email.
        if (_options.ChangeEmail.Enabled)
        {
            From(IdentityEndpoints.MeChangeEmailRequest).RouteId(IdentityEndpoints.RouteIds.MeChangeEmailRequest)
                .Process(RequireManagementContext)
                .Process(new ChangeEmailRequestProcessor(Context!, _sp, _redbName))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            var changeEmailConfirmRoute = From(IdentityEndpoints.ChangeEmailConfirm)
                .RouteId(IdentityEndpoints.RouteIds.ChangeEmailConfirm)
                .Process(trustedProxy);
            if (perIpThrottle is not null)
                changeEmailConfirmRoute = changeEmailConfirmRoute.Process(perIpThrottle);
            changeEmailConfirmRoute
                .Process(new ChangeEmailConfirmProcessor(Context!, _sp, _redbName))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // N-3 (sub-step N3-7): anonymous self-service account registration. Feature-gated
        // by RedbIdentityOptions.Registration.Enabled (default OFF) so corporate / SCIM-
        // provisioned deployments do not silently expose a public sign-up surface. When
        // enabled the route shares the same trustedProxy + perIpThrottle envelope as the
        // password-recovery routes so brute-force enumeration of the e-mail field via
        // duplicate-account probes is rate-limited per real client IP.
        // AccountRegister write-path uses two distinct IRedbService instances:
        // (1) the per-exchange one for CreateUserAsync + SaveAsync(propsObj), AND
        // (2) PropsPasswordHistoryStore's own CreateAsyncScope() resolution for the
        //     password-history record + cleanup query.
        // A route-level WithRedbTx wraps only (1) on its per-exchange connection but holds
        // the SQLite writer lock for the whole route — (2) opens a SECOND SqliteConnection
        // on the same DB file and self-deadlocks against (1), eating ~30s of busy_timeout
        // retries before the swallow-catch in AccountRegisterProcessor finally lets the
        // route return 200. Confirmed via [Diag-AR] timing anchors: 34,204ms spent in
        // historyStore.RecordAsync alone, every other step <10ms. Atomicity loss is
        // benign here: CreateUserAsync is atomic in itself; SaveAsync(propsObj) failing
        // afterwards leaves the user with a valid _users row but no OIDC props (login
        // still works); password history is best-effort by contract (swallowed catch).
        if (_options.Registration.Enabled)
        {
            var accountRegisterRoute = From(IdentityEndpoints.AccountRegister)
                .RouteId(IdentityEndpoints.RouteIds.AccountRegister)
                .Process(trustedProxy);
            if (perIpThrottle is not null)
                accountRegisterRoute = accountRegisterRoute.Process(perIpThrottle);
            accountRegisterRoute
                .Process(new AccountRegisterProcessor(Context!, _sp, _redbName))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // MeMfa / MeWebAuthn / MfaWebAuthn — all three processors resolve IRedbService
        // through _sp (DI scope), so a route-level redb-tx wrap on the per-exchange
        // connection covered nothing. Removed (see Token note).
        From(IdentityEndpoints.MeMfa).RouteId(IdentityEndpoints.RouteIds.MeMfa)
            .Process(RequireManagementContext)
            .Process(new MeMfaProcessor(_sp))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // MFA-3: WebAuthn routes are gated on the master switch. When disabled the controller
        // surface still binds (returns 404 if no route) but no in-process route exists.
        if (_options.WebAuthn.Enabled)
        {
            From(IdentityEndpoints.MeWebAuthn).RouteId(IdentityEndpoints.RouteIds.MeWebAuthn)
                .Process(RequireManagementContext)
                .Process(new MeWebAuthnProcessor(_sp))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            From(IdentityEndpoints.MfaWebAuthn).RouteId(IdentityEndpoints.RouteIds.MfaWebAuthn)
                .Process(new WebAuthnAssertProcessor(_sp))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        WithRedbTx(
            From(IdentityEndpoints.MeConsents).RouteId(IdentityEndpoints.RouteIds.MeConsents))
            .Process(RequireManagementContext)
            .Process(new MeConsentsProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // H8 (DoD §4 gap (b)/(d)): self-service federated identity link/unlink/list.
        WithRedbTx(
            From(IdentityEndpoints.MeFederatedIdentities).RouteId(IdentityEndpoints.RouteIds.MeFederatedIdentities))
            .Process(RequireManagementContext)
            .Process(new MeFederatedIdentitiesProcessor(Context!, _sp, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // H8 (DoD §4 gap (e)): admin CRUD over PROPS-stored federation providers.
        // E1 tx + E2 Idempotency-Key cache, mirroring the ClaimMapperManagement wiring above.
        WithIdempotentTx(
            From(IdentityEndpoints.ManageFederationProviders).RouteId(IdentityEndpoints.RouteIds.ManageFederationProviders),
            "manage-federation-providers",
            new FederationProviderManagementProcessor(Context!, _redbName))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // ── SCIM 2.0 endpoints (RFC 7644) ──

        if (_options.Features.EnableScim)
        {
            // E1: SCIM provisioning is RFC 7644 mutation API — tx-wrapped end-to-end.
            // E2: Idempotency-Key cache for safe retries.
            WithIdempotentTx(
                From(IdentityEndpoints.ScimUsers).RouteId(IdentityEndpoints.RouteIds.ScimUsers),
                "scim-users",
                new ScimUserProcessor(Context!, _redbName))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            WithIdempotentTx(
                From(IdentityEndpoints.ScimGroups).RouteId(IdentityEndpoints.RouteIds.ScimGroups),
                "scim-groups",
                new ScimGroupProcessor(Context!, _redbName, backgroundDeletion: backgroundDeletion))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            // H1 (RFC 7644 §3.7): SCIM Bulk endpoint. Each inner op is dispatched to its
            // own SCIM route (which is itself WithIdempotentTx), so partial-success
            // semantics fall out for free — the bulk processor never runs inside a single
            // outer transaction.
            if (_options.Features.EnableScimBulk)
            {
                From(IdentityEndpoints.ScimBulk).RouteId(IdentityEndpoints.RouteIds.ScimBulk)
                    .Process(RequireManagementContext)
                    .Process(new ScimBulkProcessor(Context!,
                        _options.ScimBulkMaxOperations,
                        _options.ScimBulkMaxPayloadSize))
                    .WireTap(IdentityEndpoints.Events, EventTapPool);
            }
        }

        // ── Federation endpoints (OIDC external IdP) ──

        if (_options.Features.EnableFederation && _options.FederationProviders.Count > 0)
        {
            From(IdentityEndpoints.FederationChallenge)
                .RouteId(IdentityEndpoints.RouteIds.FederationChallenge)
                .Process(new FederationChallengeProcessor(_sp))
                .WireTap(IdentityEndpoints.Events, EventTapPool);

            // Federation callback creates/updates federated user + identity link.
            // FederationCallbackProcessor takes ONLY IServiceProvider (no IRouteContext);
            // it does ALL its DB work via `_sp.CreateScope().GetService<IRedbService>()` —
            // a SECOND SqliteRedbConnection on the same DB file. A route-level WithRedbTx
            // wrapped the per-exchange connection while the processor's scope opened conn B
            // for user provisioning + session creation, self-deadlocking at ~15s (HTTP
            // client gives up first) — observed in demo_federation_{e2e,github}.ps1 as
            // "callback returned 0" (connection abort, no provisioning happened). Same
            // pure-group-A pattern as Token/Login/etc.
            From(IdentityEndpoints.FederationCallback)
                .RouteId(IdentityEndpoints.RouteIds.FederationCallback)
                .Process(new FederationCallbackProcessor(_sp))
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // ── Cross-context auth processors (consumed by the HTTP facade module) ──
        //
        // The HTTP facade lives in a separate Tsak context (.tpkg) with its own ALC
        // and cannot construct ManagementBearerAuthProcessor itself (the type is
        // internal to Core and depends on scoped OpenIddict validation services).
        // Exposing the auth step as direct-vm consumers lets the facade call them
        // inline via .To(...) — synchronous, zero-copy, same exchange — and removes
        // the need for any cross-module static state.

        if (_managementAuth is not null)
            From(IdentityEndpoints.AuthManagement)
                .RouteId(IdentityEndpoints.RouteIds.AuthManagement)
                .Process(_managementAuth);

        if (_scimAuth is not null)
            From(IdentityEndpoints.AuthScim)
                .RouteId(IdentityEndpoints.RouteIds.AuthScim)
                .Process(_scimAuth);

        // F5 — granular scope check, transport-neutral. Always registered: unlike the auth processors
        // above it needs nothing injected, and a facade calling an address that is not there would fail
        // open at the route layer, which is the one direction an authorization gate must never fail.
        From(IdentityEndpoints.AuthzCheck)
            .RouteId(IdentityEndpoints.RouteIds.AuthzCheck)
            .Process(new AuthorizationCheckProcessor());

        // ── B1: emergency-admin bootstrap ──
        // Always registered (even when disabled) so the HTTP facade does not 404 at the
        // route-dispatch layer; the processor itself short-circuits with a 404-shaped body
        // when BootstrapOptions.Enabled=false. Wrapped in WithRedbTx so any failure between
        // scope/group/user/membership/client/flag rolls back atomically — the spec's primary
        // acceptance criterion. WireTap to events for audit (ClientRegistered + bootstrap
        // marker in event-data).
        var bootstrapOpts = _sp.GetRequiredService<IOptions<RedbIdentityOptions>>();
        var bootstrapLoggerFactory = _sp.GetService<ILoggerFactory>();
        WithRedbTx(From(IdentityEndpoints.BootstrapAdmin)
            .RouteId(IdentityEndpoints.RouteIds.BootstrapAdmin))
            .Process(new BootstrapAdminProcessor(Context!, bootstrapOpts, timeProvider, bootstrapLoggerFactory))
            .WireTap(IdentityEndpoints.Events, EventTapPool);

        // ── Event dispatch + Audit ──

        // 16. Events consumer (receives WireTap copies → audit targets)
        var evtLogger = _sp.GetRequiredService<ILoggerFactory>()
            .CreateLogger<EventDispatchProcessor>();
        var eventsRoute = From(IdentityEndpoints.Events)
            .RouteId(IdentityEndpoints.RouteIds.Events)
            .Process(new EventDispatchProcessor(evtLogger, _auditOptions, timeProvider));

        // R1: built-in relational sink — always-on when audit is enabled and PersistToProps=true
        // (option name retained for backwards compat; actual storage is now the flat
        // `identity_audit_log` table created at boot by IdentityAuditLogTableInitListener,
        // not REDB props). Authoritative local trail for `GET /api/v1/identity/audit`;
        // external multicast targets run afterwards and are independent.
        if (_auditOptions is { Enabled: true, PersistToProps: true })
        {
            var sinkLogger = _sp.GetRequiredService<ILoggerFactory>()
                .CreateLogger<AuditRelationalSinkProcessor>();
            eventsRoute = eventsRoute.Process(new AuditRelationalSinkProcessor(Context!, sinkLogger, _redbName));
        }

        // W1: outbound webhook delivery — runs after the audit sink so the
        // local trail is durable BEFORE we fan out to subscribers. Delivery
        // goes through redb.Route's IProducerTemplate so the subscription URL
        // is opaque (https://, kafka://, amqp://, …) — Core stays
        // transport-agnostic; the producer the URI resolves to picks the wire.
        //
        // ProducerTemplate is constructed LAZILY by the processor on first
        // event (using IRouteContext captured at processor-construction time).
        // Eager construction here would null-deref ProducerTemplate.ctor for
        // tests that pass a null context to Configure — those are pure
        // route-shape probes that never actually deliver.
        // Webhooks: the event is put into the outbox (identity_delivery_outbox), one row per matching
        // subscription, after the audit row; the delivery worker below sends it. Nothing is sent from
        // here, so a slow subscriber never holds this route.
        eventsRoute = eventsRoute.Process(new WebhookEnqueueProcessor(
            Context!, _redbName, webhookCache,
            _sp.GetRequiredService<ILoggerFactory>().CreateLogger<WebhookEnqueueProcessor>()));

        // External audit targets (Identity:Audit:Targets): one outbox row per enabled target, sent by the
        // same worker with retries, so a target that is down neither holds this route nor loses the event.
        var enabledTargets = AuditTargetEnqueueProcessor.EnabledTargets(_auditOptions);
        if (enabledTargets.Count > 0)
        {
            eventsRoute = eventsRoute.Process(new AuditTargetEnqueueProcessor(
                Context!, _redbName, enabledTargets,
                _sp.GetRequiredService<ILoggerFactory>().CreateLogger<AuditTargetEnqueueProcessor>()));
        }

        // The delivery worker: leader-only under a Tsak cluster (.Cluster(true)); every row is also
        // leased by the database, so several nodes without a cluster policy never send one row twice.
        var delivery = _options.Delivery;
        if (delivery.PollInterval > TimeSpan.Zero && delivery.PollInterval != Timeout.InfiniteTimeSpan)
        {
            From(TimerDsl.Every("webhook-delivery")
                    .Period((int)Math.Max(1, delivery.PollInterval.TotalMilliseconds))
                    .Delay((int)Math.Max(1, delivery.PollInterval.TotalMilliseconds)))
                .RouteId(IdentityEndpoints.RouteIds.WebhookDelivery)
                .Cluster(true)
                .Process(new WebhookDeliveryWorker(_sp, Context!, delivery, timeProvider,
                    _sp.GetRequiredService<ILoggerFactory>().CreateLogger<WebhookDeliveryWorker>(),
                    auditTargets: enabledTargets));
        }

        // Finished outbox rows past their retention go in batches; pending rows never do. Leader-only.
        if (delivery.CleanupInterval > TimeSpan.Zero && delivery.CleanupInterval != Timeout.InfiniteTimeSpan)
        {
            From(TimerDsl.Every("delivery-cleanup")
                    .Period((int)Math.Min(int.MaxValue, delivery.CleanupInterval.TotalMilliseconds))
                    .Delay(60_000))
                .RouteId(IdentityEndpoints.RouteIds.DeliveryCleanup)
                .Cluster(true)
                .Process(new OutboxCleanupProcessor(_sp, delivery,
                    _sp.GetRequiredService<ILoggerFactory>().CreateLogger<OutboxCleanupProcessor>()));
        }

        // The backlog gauges read the outbox on every node, whichever runs the worker.
        if (_sp.GetService<redb.Identity.Core.Events.DeliveryBacklog>() is { } backlog)
            _sp.GetService<redb.Identity.Core.Metrics.IdentityMetrics>()?.ObserveDeliveryBacklog(backlog);

        // ── Token cleanup timer ──

        // 17. Periodic cleanup of expired tokens and orphaned authorizations
        var cleanupInterval = _options.TokenCleanupInterval;
        if (cleanupInterval > TimeSpan.Zero && cleanupInterval != Timeout.InfiniteTimeSpan)
        {
            From(TimerDsl.Every("token-cleanup")
                    .Period((int)cleanupInterval.TotalMilliseconds)
                    .Delay(30_000))
                .RouteId("identity-token-cleanup")
                .Cluster(true) // A5: leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(cleanupProcessor)
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // ── Session cleanup timer ──

        // 18. Periodic cleanup of revoked sessions older than retention
        var sessionCleanupInterval = _options.SessionCleanupInterval;
        if (sessionCleanupInterval > TimeSpan.Zero && sessionCleanupInterval != Timeout.InfiniteTimeSpan)
        {
            var sessionCleanupProcessor = new SessionCleanupProcessor(
                Context!, _sp.GetRequiredService<IOptions<RedbIdentityOptions>>(), _redbName, backgroundDeletion);

            From(TimerDsl.Every("session-cleanup")
                    .Period((int)sessionCleanupInterval.TotalMilliseconds)
                    .Delay(60_000))
                .RouteId("identity-session-cleanup")
                .Cluster(true) // A5: leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(sessionCleanupProcessor)
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // ── Revoked-SIDs cleanup timer (W6-0) ──

        // 18a. Periodic cleanup of expired entries in the backchannel revoked-sids list.
        // Runs leader-only on the timer; soft-deletes via IBackgroundDeletionService when
        // available (cluster-safe claim pattern), otherwise direct hard-delete.
        var revokedSidsCleanupInterval = _options.RevokedSidsCleanupInterval;
        if (revokedSidsCleanupInterval > TimeSpan.Zero && revokedSidsCleanupInterval != Timeout.InfiniteTimeSpan)
        {
            var revokedSidsCleanupProcessor = new RevokedSidsCleanupProcessor(
                Context!, _sp.GetRequiredService<IOptions<RedbIdentityOptions>>(),
                _redbName, backgroundDeletion, timeProvider);

            From(TimerDsl.Every("revoked-sids-cleanup")
                    .Period((int)revokedSidsCleanupInterval.TotalMilliseconds)
                    .Delay(75_000))
                .RouteId(IdentityEndpoints.RouteIds.RevokedSidsCleanup)
                .Cluster(true) // A5: leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(revokedSidsCleanupProcessor)
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // ── Idempotency record cleanup timer ──

        // 18d. Periodic deletion of idempotency records past their time to live. The cache ignores them already;
        // without this timer they would stay in the database for good.
        var idempotencyCleanupInterval = _options.IdempotencyCleanupInterval;
        if (_options.Idempotency.Enabled
            && idempotencyCleanupInterval > TimeSpan.Zero && idempotencyCleanupInterval != Timeout.InfiniteTimeSpan)
        {
            var idempotencyCleanupProcessor = new IdempotencyRecordCleanupProcessor(
                Context!, _sp.GetRequiredService<IOptions<RedbIdentityOptions>>(),
                _redbName, backgroundDeletion, timeProvider);

            From(TimerDsl.Every("idempotency-cleanup")
                    .Period((int)idempotencyCleanupInterval.TotalMilliseconds)
                    .Delay(105_000))
                .RouteId("identity-idempotency-cleanup")
                .Cluster(true) // A5: leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(idempotencyCleanupProcessor)
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // ── Signing-key rotation timer ──

        // 18e. Automatic rotation of the props signing-key store: a successor is minted ahead of the active
        // key's NotAfter and published before it is used. Leader-only; the store's conditional write keeps one
        // active key per kind even when two nodes run it at once (a leader change between ticks).
        var rotation = _options.SigningKeyRotation;
        if (_options.UsePropsSigningKeyStore && rotation.Enabled
            && rotation.CheckInterval > TimeSpan.Zero && rotation.CheckInterval != Timeout.InfiniteTimeSpan)
        {
            var rotationProcessor = new SigningKeyRotationProcessor(
                _sp.GetRequiredService<redb.Identity.Core.Keys.ISigningKeyStore>(),
                _options,
                _sp.GetRequiredService<ILoggerFactory>().CreateLogger<SigningKeyRotationProcessor>());

            From(TimerDsl.Every("signing-key-rotation")
                    .Period((int)Math.Min(rotation.CheckInterval.TotalMilliseconds, int.MaxValue))
                    .Delay(60_000))
                .RouteId("identity-signing-key-rotation")
                .Cluster(true) // leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(rotationProcessor);
        }

        // ── MFA OTP cleanup timer (B3) ──

        // 18b. Periodic cleanup of expired MfaOtpProps rows (SMS/Email OTP server-side store).
        // Verify already rejects expired rows at read time; this timer is purely storage hygiene.
        var mfaOtpCleanupInterval = _options.MfaOtpCleanupInterval;
        if (mfaOtpCleanupInterval > TimeSpan.Zero && mfaOtpCleanupInterval != Timeout.InfiniteTimeSpan)
        {
            var mfaOtpCleanupProcessor = new MfaOtpCleanupProcessor(
                Context!, _redbName, backgroundDeletion);

            From(TimerDsl.Every("mfa-otp-cleanup")
                    .Period((int)mfaOtpCleanupInterval.TotalMilliseconds)
                    .Delay(90_000))
                .RouteId("identity-mfa-otp-cleanup")
                .Cluster(true) // A5: leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(mfaOtpCleanupProcessor)
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }

        // ── Pepper rotation report ──

        // 18b'. While previous peppers are configured, the leader logs once after start and then daily how many users
        // still hold recovery codes under each of them, so the operator knows when a value can be removed.
        // The provider is resolved when the timer first fires, as the MFA and link stores do on first use, so a host
        // that never touches the pepper does not have to configure one.
        if (_options.RecoveryCodePreviousPeppers is { Length: > 0 })
        {
            var pepperReportProcessor = new PepperUsageReportProcessor(
                Context!, _redbName, () => _sp.GetRequiredService<RecoveryCodePepperProvider>(),
                _sp.GetRequiredService<ILoggerFactory>().CreateLogger<PepperUsageReportProcessor>());

            From(TimerDsl.Every("pepper-usage-report")
                    .Period((int)TimeSpan.FromDays(1).TotalMilliseconds)
                    .Delay(60_000))
                .RouteId("identity-pepper-usage-report")
                .Cluster(true) // leader-only when Tsak.Cluster.Enabled=true; silently ignored in standalone
                .Process(pepperReportProcessor);
        }

        // ── MFA-3: WebAuthn consumed-challenge cleanup timer ──

        // 18c. Periodic cleanup of WebAuthnConsumedChallengeProps rows past their TTL.
        // Replay protection is enforced at consume time by the unique index on ChallengeHash;
        // this timer is purely storage hygiene. Gated on the master WebAuthn switch.
        if (_options.WebAuthn.Enabled)
        {
            var webAuthnCleanupInterval = _options.WebAuthn.ChallengeCleanupInterval;
            if (webAuthnCleanupInterval > TimeSpan.Zero && webAuthnCleanupInterval != Timeout.InfiniteTimeSpan)
            {
                var webAuthnCleanupProcessor = new WebAuthnConsumedChallengeCleanupProcessor(
                    Context!, _redbName, backgroundDeletion);

                From(TimerDsl.Every("webauthn-challenge-cleanup")
                        .Period((int)webAuthnCleanupInterval.TotalMilliseconds)
                        .Delay(120_000))
                    .RouteId("identity-mfa-webauthn-challenge-cleanup")
                    .Cluster(true)
                    .Process(webAuthnCleanupProcessor)
                    .WireTap(IdentityEndpoints.Events, EventTapPool);
            }
        }

        // ── DataProtection XML key-ring refresh timer ──

        // 19. A1: per-replica reload of RedbXmlRepository snapshot from PROPS storage.
        // NOT .Cluster(true) — EVERY node must refresh its own local snapshot to pick up
        // keys rotated by other replicas; leader-only would defeat the purpose (other
        // nodes would still encrypt with stale keys until restart).
        var xmlRefreshInterval = _options.XmlRepositoryRefreshInterval;
        if (xmlRefreshInterval > TimeSpan.Zero && xmlRefreshInterval != Timeout.InfiniteTimeSpan)
        {
            From(TimerDsl.Every("identity-xml-refresh")
                    .Period((int)xmlRefreshInterval.TotalMilliseconds)
                    .Delay(120_000))
                .RouteId("identity-xml-refresh")
                .Process(new DataProtection.XmlRepositoryRefreshProcessor(_sp));
        }

        // ── N-4 (Session C): outbound transactional e-mail backbone ──

        // 20. SMTP send route. The SmtpEmailNotificationChannel publishes here; the route
        // forwards to MailKit via the redb.Route.Mail DSL. Built only when SMTP is
        // explicitly enabled — hosts that ship their own channel (in-memory tests,
        // SendGrid satellite, …) simply leave Smtp.Enabled = false and replace the
        // IEmailNotificationChannel registration.
        var smtp = _options.Smtp;
        if (smtp.Enabled && !string.IsNullOrWhiteSpace(smtp.Host))
        {
            var smtpBuilder = Smtp.Send(smtp.Host)
                .Port(smtp.Port)
                .Security(smtp.Security ?? "None")
                .From(smtp.FromAddress)
                .ContentType("text/html")
                .AlternativeBody()
                // Disconnect after every send. Transactional Identity mail is sparse
                // (forgot-password, verify-email) and pooled long-lived SMTP connections
                // routinely fail against test servers (GreenMail SO_TIMEOUT=30s) and real
                // relays alike — the cost of an extra TCP handshake per mail is dwarfed by
                // the operational headache of "Service shutting down" replays mid-flight.
                .Disconnect();
            if (!string.IsNullOrWhiteSpace(smtp.Username))
                smtpBuilder = smtpBuilder.Username(smtp.Username);
            if (!string.IsNullOrWhiteSpace(smtp.Password))
                smtpBuilder = smtpBuilder.Password(smtp.Password);
            if (smtp.SkipCertificateValidation)
                smtpBuilder = smtpBuilder.TrustAllCertificates();

            From(IdentityEndpoints.EmailSend)
                .RouteId(IdentityEndpoints.RouteIds.EmailSend)
                .To(smtpBuilder)
                .WireTap(IdentityEndpoints.Events, EventTapPool);
        }
    }

    // ── Helpers ──

    /// <summary>
    /// E1: Wraps a route in <c>redb</c> transaction boundary so that all writes performed
    /// during route execution commit/rollback atomically at the standard
    /// <c>TransactedProcessor</c> route boundary. Idempotent — safe to call once per route.
    /// Uses the configured <see cref="RedbIdentityOptions.RedbInstanceName"/> when present.
    /// </summary>
    /// <summary>
    /// E1: Wraps a route in a <c>redb</c> transaction boundary so that all writes performed
    /// during route execution commit/rollback atomically at the standard
    /// <c>TransactedProcessor</c> route boundary.
    /// <para>
    /// Requires <see cref="RedbIdentityOptions.RedbInstanceName"/> to be configured. Only the
    /// <b>named</b> resolution path is safe for transactions: it gives every exchange its own
    /// per-exchange scoped <see cref="IRedbService"/> (see
    /// <see cref="redb.Route.RedbCore.Extensions.RedbRouteExtensions.GetRedbService(IRouteContext, string, IExchange?)"/>),
    /// so the transaction never bleeds across concurrent exchanges. The anonymous singleton
    /// <c>IRedbService</c> is shared and would serialize all in-flight requests onto a single
    /// connection, so we deliberately no-op when the name is missing (typically in unit tests
    /// that intentionally skip the named-factory registration).
    /// </para>
    /// </summary>
    private IRouteDefinition WithRedbTx(IRouteDefinition route)
    {
        if (string.IsNullOrEmpty(_redbName))
            return route; // No named per-exchange scope → cannot safely open a route-level tx.

        // The ambient TransactionScope IS the transaction now: redb enlists into it through the
        // core's AmbientConnectionRegistry, so one connection per database serves the whole
        // exchange and the scope owns commit and rollback. The former pairing —
        // Transacted(Suppress) + BeginRedbTransaction — existed only because the core used to
        // reject an explicit redb transaction while Transaction.Current was non-null; that
        // reason is gone and BeginRedbTransaction is obsolete.
        //
        // Consequence for processors: nothing inside a transacted route may call
        // redb.Context.BeginTransactionAsync() — the core throws there and points at
        // ExecuteAtomicAsync, which joins the ambient transaction instead.
        //
        // The timeout is stated rather than inherited. This scope covers Argon2id plus the whole
        // OpenIddict pipeline on the token route, which sits uncomfortably close to the
        // framework default of 30 s under load; and a default that belongs to another component
        // should not silently decide when an Identity request dies. Identity is single-database,
        // so a longer window brings no distributed-transaction escalation with it.
        return route.Transacted(new TransactionPolicy { Timeout = TimeSpan.FromMinutes(2) });
    }

    /// <summary>
    /// E2 — wraps an admin/SCIM mutation route in <c>Idempotency-Key</c> response caching.
    /// Inserts a PRE processor (cache lookup → short-circuit on hit) immediately after the
    /// transaction-scope opener returned by <see cref="WithRedbTx"/>, runs the supplied
    /// <paramref name="business"/> processor, then appends a POST processor that captures
    /// the response into the cache. Idempotency is a no-op when the named-redb factory is
    /// not configured (tests / dev) or when <see cref="IdempotencyOptions.Enabled"/> is
    /// <c>false</c> — in either case the route degrades to plain <see cref="WithRedbTx"/>.
    /// </summary>
    /// <summary>
    /// RFC 6749 §2.3 client identifier extractor for per-client throttle buckets on
    /// <c>/connect/token</c> and <c>/connect/par</c>. OAuth clients deliver
    /// <c>client_id</c> via one of two channels:
    /// <list type="number">
    ///   <item>HTTP Basic Auth header — confidential clients (RFC 6749 §2.3.1);</item>
    ///   <item>Form-encoded body parameter — public clients (RFC 6749 §3.2.1).</item>
    /// </list>
    /// The original extractor read only HTTP headers, which always returned <c>null</c> for
    /// either channel (the header name is <c>Authorization</c>, not <c>client_id</c>; and
    /// form params are body, not headers). Every token request therefore fell back to the
    /// literal string <c>"anonymous"</c> — collapsing the per-client throttle into a single
    /// shared bucket. Visible in <c>demo_throttle_rfc6585</c> ("KeyedThrottle isolation
    /// broken") and as collateral 429s in <c>demo_jwks_rotation</c> once unrelated demos ran
    /// faster than the throttle window could reset.
    /// </summary>
    internal static string ExtractClientIdForThrottle(IExchange e)
    {
        // (1) HTTP Basic Auth — RFC 6749 §2.3.1. Decode "Basic base64(client_id:client_secret)".
        if (e.In.Headers.TryGetValue("Authorization", out var authObj) && authObj is string auth
            && auth.Length > 6
            && auth.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var decoded = System.Text.Encoding.UTF8.GetString(Base64Canonical.Decode(auth.AsSpan(6).ToString()));
                var colon = decoded.IndexOf(':');
                var clientId = colon > 0 ? decoded[..colon] : decoded;
                if (!string.IsNullOrEmpty(clientId)) return clientId;
            }
            catch
            {
                // Malformed Basic — fall through to body lookup.
            }
        }

        // (2) Form-encoded body — RFC 6749 §3.2.1. The HTTP transport parses
        // application/x-www-form-urlencoded into IDictionary<string, object?>.
        if (e.In.Body is IDictionary<string, object?> body
            && body.TryGetValue("client_id", out var cid)
            && cid?.ToString() is { Length: > 0 } cidStr)
            return cidStr;

        return "anonymous";
    }

    private IRouteDefinition WithIdempotentTx(IRouteDefinition route, string scope, IProcessor business, bool wrapInRedbTx = true)
    {
        // wrapInRedbTx=false: routes whose business processor primarily writes through a
        // DI-scoped store / OpenIddict manager (which opens its OWN IRedbService and hence
        // its own SqliteRedbConnection) — wrapping in route-level redb-tx holds the writer
        // lock on the per-exchange connection while the store's separate connection races
        // for the same SQLite file, causing self-deadlock + busy_timeout cascades (~34s
        // observed). Idempotency pre/post still apply (their cache hits/writes go through
        // the per-exchange redb), they just no longer share a transaction with the body.
        var withTx = wrapInRedbTx ? WithRedbTx(route) : route;
        // First on the route: no management context, no idempotency lookup, no business processor.
        withTx = withTx.Process(RequireManagementContext);
        var pre = BuildIdempotencyPre(scope);
        if (pre is not null) withTx = withTx.Process(pre);
        withTx = withTx.Process(business);
        var post = BuildIdempotencyPost();
        if (post is not null) withTx = withTx.Process(post);
        return withTx;
    }

    /// <summary>
    /// E2 helper: builds the PRE idempotency processor for routes whose chain includes
    /// extra steps (Throttle, RequireSelfOrAdmin, etc.) that prevent using
    /// <see cref="WithIdempotentTx"/>. Returns <c>null</c> when idempotency is disabled or
    /// the named-redb factory is missing — callers conditionally append the result.
    /// </summary>
    private IProcessor? BuildIdempotencyPre(string scope)
    {
        if (!_options.Idempotency.Enabled) return null;
        var loggerFactory = _sp.GetService<ILoggerFactory>();
        return new IdempotencyProcessor(
            Context!, _redbName, scope, _options.Idempotency,
            _sp.GetService<TimeProvider>() ?? TimeProvider.System,
            loggerFactory?.CreateLogger<IdempotencyProcessor>());
    }

    /// <summary>E2 paired POST processor; see <see cref="BuildIdempotencyPre"/>.</summary>
    private IProcessor? BuildIdempotencyPost()
    {
        if (!_options.Idempotency.Enabled) return null;
        var loggerFactory = _sp.GetService<ILoggerFactory>();
        return new IdempotencyCaptureProcessor(
            Context!, _redbName, _options.Idempotency,
            _sp.GetService<TimeProvider>() ?? TimeProvider.System,
            loggerFactory?.CreateLogger<IdempotencyCaptureProcessor>());
    }

    private static void MapOAuthExceptionToRfc6749Response(IExchange exchange)
    {
        var ex = exchange.Exception;
        var error = ex?.Data["error"]?.ToString() ?? "server_error";
        var description = ex?.Data["error_description"]?.ToString() ?? ex?.Message ?? "An error occurred.";

        var outMsg = EnsureOut(exchange);
        outMsg.Body = ErrorResponse(error, description);
        outMsg.Headers["redbHttp.ResponseCode"] = 400;
    }

    /// <summary>
    /// Ensures <see cref="IExchange.Out"/> exists as a separate message. Never alias
    /// <c>Out</c> to <c>In</c>: writing the response into the request message corrupts
    /// the original body for anything that re-reads it later in the pipeline.
    /// </summary>
    private static IMessage EnsureOut(IExchange exchange)
    {
        if (exchange.Out is null)
        {
            exchange.Pattern = ExchangePattern.InOut;
            exchange.Out = exchange.In.Clone();
            exchange.Out.Body = null;
            exchange.Out.Headers.Clear();
        }
        return exchange.Out;
    }

    private static object ErrorResponse(string error, string description) =>
        new Dictionary<string, object?>
        {
            ["error"] = error,
            ["error_description"] = description
        };

    /// <summary>
    /// The answer to a unique-key violation that reached the builder-level handlers: 409 with the same
    /// vocabulary the management processors use for a duplicate, so a caller sees one answer for one
    /// situation regardless of which surface produced it.
    /// </summary>
    internal static void AnswerDuplicate(IExchange exchange, redb.Identity.Core.Metrics.IdentityMetrics? metrics)
    {
        IdentityProcessorHelpers.CountUniqueViolation(metrics, exchange.Exception);

        var outMsg = EnsureOut(exchange);
        outMsg.Body = ErrorResponse("duplicate", "A record with these values already exists.");
        outMsg.Headers["redbHttp.ResponseCode"] = 409;
    }

    private static bool IsOAuthError(Exception? ex)
        => ex?.Data.Contains("error") == true;
}
