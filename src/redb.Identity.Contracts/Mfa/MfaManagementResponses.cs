using System.Collections.Generic;
using System.Text.Json.Serialization;
using redb.Identity.Contracts.Common;

namespace redb.Identity.Contracts.Mfa;

/// <summary>The MFA state of a user, answered by the management MFA status operation.</summary>
public sealed class MfaStatusResponse
{
    [JsonPropertyName("enabled")]
    public required bool Enabled { get; init; }

    /// <summary>Ids of the enrolled methods, e.g. <c>totp</c>.</summary>
    [JsonPropertyName("methods")]
    public required string[] Methods { get; init; }

    [JsonPropertyName("recovery_codes_remaining")]
    public required int RecoveryCodesRemaining { get; init; }
}

/// <summary>
/// The answer of starting an MFA enrollment. It carries what the user needs to finish it, shown this once:
/// the TOTP secret and its <c>otpauth://</c> URI, and the setup token the confirm call sends back. A method
/// may add its own members (the masked destination of an e-mail or SMS method).
/// </summary>
public sealed class MfaSetupResponse
{
    [JsonPropertyName("method")]
    public required string Method { get; init; }

    /// <summary>TOTP: the base32 shared secret; <c>null</c> for the other methods.</summary>
    [OneTimeSecret]
    [JsonPropertyName("secret_base32")]
    public string? SecretBase32 { get; init; }

    /// <summary>TOTP: the <c>otpauth://</c> URI for a QR code; it contains the secret.</summary>
    [OneTimeSecret]
    [JsonPropertyName("qr_uri")]
    public string? QrUri { get; init; }

    /// <summary>Opaque encrypted token the confirm call must send back with the first code.</summary>
    [OneTimeSecret]
    [JsonPropertyName("setup_token")]
    public string? SetupToken { get; init; }

    /// <summary>Members a method adds, written after the others, e.g. <c>masked_email</c>.</summary>
    [JsonExtensionData]
    public Dictionary<string, object>? Extra { get; init; }
}

/// <summary>The answer of confirming an MFA enrollment: the recovery codes, shown this once.</summary>
public sealed class MfaConfirmedResponse
{
    /// <summary>Always <c>true</c>: a wrong code answers with <see cref="ErrorResponse"/> instead.</summary>
    [JsonPropertyName("confirmed")]
    public bool Confirmed { get; } = true;

    [OneTimeSecret]
    [JsonPropertyName("recovery_codes")]
    public required string[] RecoveryCodes { get; init; }
}

/// <summary>The answer of disabling an MFA method.</summary>
public sealed class MfaDisabledResponse
{
    /// <summary>Always <c>true</c>.</summary>
    [JsonPropertyName("disabled")]
    public bool Disabled { get; } = true;
}

/// <summary>The answer of regenerating the recovery codes: the new codes, shown this once.</summary>
public sealed class MfaRecoveryCodesResponse
{
    [OneTimeSecret]
    [JsonPropertyName("recovery_codes")]
    public required string[] RecoveryCodes { get; init; }
}
