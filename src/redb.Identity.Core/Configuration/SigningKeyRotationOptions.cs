namespace redb.Identity.Core.Configuration;

/// <summary>
/// Automatic rotation of the keys the props signing-key store holds (<see cref="RedbIdentityOptions.UsePropsSigningKeyStore"/>).
/// <para>
/// A leader-only job looks at each kind of key (signing, encryption) every <see cref="CheckInterval"/>. When the
/// active key has less than <see cref="RotateBefore"/> left before its <c>NotAfter</c>, the job mints a successor
/// whose <c>NotBefore</c> lies <see cref="PublishAhead"/> in the future and demotes the current key. Until that
/// moment every node already trusts the successor (it validates and decrypts with it, and the JWKS publishes it),
/// while the current key still signs and encrypts; from that moment every node signs and encrypts with the
/// successor, and the old key keeps validating until its own <c>NotAfter</c>.
/// </para>
/// </summary>
public sealed class SigningKeyRotationOptions
{
    /// <summary>
    /// The clock skew allowed between nodes and relying parties, added to the longest token lifetime when the
    /// rotation window is derived or checked.
    /// </summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Run the rotation job. Default: <c>true</c>. With <c>false</c> nothing is minted ahead of time; a key that
    /// reaches its <c>NotAfter</c> is still replaced when no active key of its kind is left.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Validity of a newly minted key, from its <c>NotBefore</c> to its <c>NotAfter</c>. Default: 90 days. Keys
    /// already stored keep the <c>NotAfter</c> they were minted with.
    /// </summary>
    public TimeSpan KeyLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>
    /// How long before the active key's <c>NotAfter</c> its successor is minted. Default: <c>null</c>, derived as
    /// the longest token lifetime (refresh tokens included) + <see cref="ClockSkew"/> + <see cref="PublishAhead"/>
    /// + <see cref="CheckInterval"/>: every token issued under the old key then expires before the old key does.
    /// A smaller explicit value is accepted with a warning: tokens issued in the uncovered tail stop validating
    /// when the old key's window ends.
    /// </summary>
    public TimeSpan? RotateBefore { get; set; }

    /// <summary>
    /// How long a successor is published and trusted before it is used. Must exceed the JWKS cache lifetime
    /// (1 hour) plus <see cref="RecheckInterval"/>, so every node and every relying party knows the key before
    /// the first token signed with it. Default: 2 hours.
    /// </summary>
    public TimeSpan PublishAhead { get; set; } = TimeSpan.FromHours(2);

    /// <summary>How often the leader-only rotation job runs. Default: 1 hour.</summary>
    public TimeSpan CheckInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// How often each node compares the stored key set with the one its token options were built from, and
    /// rebuilds them on a difference. Bounds how long a key minted on another node stays unknown here, an
    /// explicit rotation included. Default: 10 minutes.
    /// </summary>
    public TimeSpan RecheckInterval { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>The longest lifetime of anything signed or encrypted with a store key.</summary>
    public static TimeSpan LongestTokenLifetime(RedbIdentityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new[]
        {
            options.AccessTokenLifetime,
            options.RefreshTokenLifetime,
            options.AuthorizationCodeLifetime,
            options.IdentityTokenLifetime,
            options.DeviceCodeLifetime,
        }.Max();
    }

    /// <summary>
    /// The window that covers every token issued under the old key: longest token lifetime + skew +
    /// <see cref="PublishAhead"/> + <see cref="CheckInterval"/>.
    /// </summary>
    public TimeSpan RequiredRotateBefore(RedbIdentityOptions options)
        => LongestTokenLifetime(options) + ClockSkew + PublishAhead + CheckInterval;

    /// <summary><see cref="RotateBefore"/> when set, otherwise <see cref="RequiredRotateBefore"/>.</summary>
    public TimeSpan EffectiveRotateBefore(RedbIdentityOptions options)
        => RotateBefore ?? RequiredRotateBefore(options);
}
