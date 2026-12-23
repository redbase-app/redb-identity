using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using redb.Identity.Core.Configuration;
using redb.Identity.Core.Metrics;
using redb.Identity.Core.Services;
using redb.Route.Abstractions;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// C1 — Per-(IP+username) failure ceiling around the credential check (<see cref="LoginProcessor"/>). It reads the
/// username and the caller's address from the request before the check runs, and the result from the check's own
/// answer right after it.
/// <list type="bullet">
///   <item><description>Every attempt is counted before the check. At the ceiling the attempt is answered with
///   HTTP 429 + <c>Retry-After</c> and the check does not run, so the answer is the same for a right and a wrong
///   password.</description></item>
///   <item><description>An answer that proves the password (<c>success=true</c>, an MFA challenge, an expired
///   password) resets the count, so a legitimate sign-in clears the tally.</description></item>
///   <item><description>Any other answer (a wrong password, an error) leaves the attempt counted.</description></item>
/// </list>
/// </summary>
internal sealed class LoginFailureRecorderProcessor : IProcessor
{
    private readonly IServiceProvider _sp;
    private readonly IProcessor _login;
    private readonly ILogger _logger;

    /// <param name="sp">The services the rate-limit store and options come from.</param>
    /// <param name="login">The credential check this counter wraps.</param>
    /// <param name="logger">Where a reached ceiling is reported.</param>
    public LoginFailureRecorderProcessor(IServiceProvider sp, IProcessor login, ILogger? logger = null)
    {
        _sp = sp;
        _login = login;
        _logger = logger ?? NullLogger.Instance;
    }

    public async Task Process(IExchange exchange, CancellationToken ct = default)
    {
        var inBody = exchange.In.Body as IDictionary<string, object?>;
        var username = inBody?.TryGetValue("username", out var u) == true ? u?.ToString() : null;
        var ip = exchange.In.Headers.TryGetValue("redbHttp.RemoteAddress", out var v) ? v?.ToString() : null;

        var store = _sp.GetService<IRateLimitStore>();
        var rl = _sp.GetService<Microsoft.Extensions.Options.IOptions<RedbIdentityOptions>>()?.Value.RateLimit;
        if (store is null || rl is null || !rl.Enabled || string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(ip))
        {
            await _login.Process(exchange, ct).ConfigureAwait(false);
            return;
        }

        var key = $"ipuser:login:{ip}:{username.ToLowerInvariant()}";

        var decision = await store.TryIncrementAsync(key, rl.PerIpUsernameFailures, rl.PerIpUsernameWindow, ct);
        if (!decision.Allowed)
        {
            _logger.LogWarning(
                "Per-(IP+username) failure ceiling reached: ip={Ip} username={User} count={Count}",
                ip, username, decision.Count);
            // F3 + G4: emit `identity.rate_limit.rejections` with key_dimension=ip_user tag
            // — distinguishes credential-stuffing block-outs from generic per-IP throttle.
            _sp.GetService<IdentityMetrics>()?.RateLimitRejections.Add(
                1,
                new KeyValuePair<string, object?>("key_dimension", "ip_user"),
                new KeyValuePair<string, object?>("endpoint", "login"));
            RateLimitProcessor.EmitTooManyRequests(exchange, decision.RetryAfter, rl.DefaultRetryAfterSeconds);
            return;
        }

        await _login.Process(exchange, ct).ConfigureAwait(false);

        var answer = exchange.HasOut ? exchange.Out! : exchange.In;
        if (answer.Body is IDictionary<string, object?> answerBody && ProvesPassword(answerBody))
            await store.ResetAsync(key, ct);
    }

    private static bool ProvesPassword(IDictionary<string, object?> answer) =>
        IsTrue(answer, "success") || IsTrue(answer, "mfa_required") || IsTrue(answer, "password_expired");

    private static bool IsTrue(IDictionary<string, object?> answer, string key) =>
        answer.TryGetValue(key, out var value) && value is true;
}
