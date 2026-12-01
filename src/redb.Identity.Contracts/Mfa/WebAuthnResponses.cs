using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;
using redb.Identity.Contracts.Common;

namespace redb.Identity.Contracts.Mfa;

/// <summary>The WebAuthn state of the caller, answered by the self-service WebAuthn status operation.</summary>
public sealed class WebAuthnStatusResponse
{
    /// <summary><c>true</c> when the caller has at least one registered credential.</summary>
    [JsonPropertyName("enabled")]
    public required bool Enabled { get; init; }

    /// <summary>The number of registered credentials.</summary>
    [JsonPropertyName("credentials_count")]
    public required int CredentialsCount { get; init; }
}

/// <summary>The start of a WebAuthn registration: the creation options for the browser and the setup token.</summary>
public sealed class WebAuthnRegistrationOptionsResponse
{
    /// <summary>The <c>PublicKeyCredentialCreationOptions</c> to pass to <c>navigator.credentials.create</c>.</summary>
    [JsonPropertyName("options")]
    public required JsonElement Options { get; init; }

    /// <summary>The opaque setup token to send back with the attestation.</summary>
    [JsonPropertyName("setup_token")]
    [OneTimeSecret]
    public required string SetupToken { get; init; }
}

/// <summary>A completed WebAuthn registration.</summary>
public sealed class WebAuthnRegisteredResponse
{
    /// <summary>Always <c>true</c>.</summary>
    [JsonPropertyName("registered")]
    public bool Registered { get; } = true;

    /// <summary>The key of the new credential.</summary>
    [JsonPropertyName("credential_key")]
    public required string CredentialKey { get; init; }

    /// <summary>Fresh recovery codes when this registration enabled MFA, otherwise empty.</summary>
    [JsonPropertyName("recovery_codes")]
    [OneTimeSecret]
    public required string[] RecoveryCodes { get; init; }
}

/// <summary>The caller's registered WebAuthn credentials.</summary>
public sealed class WebAuthnCredentialList
{
    /// <summary>The credentials, in registration order.</summary>
    [JsonPropertyName("credentials")]
    public required List<WebAuthnCredentialResponse> Credentials { get; init; }
}

/// <summary>One registered WebAuthn credential.</summary>
public sealed class WebAuthnCredentialResponse
{
    /// <summary>The credential key, used to rename or delete it.</summary>
    [JsonPropertyName("key")]
    public required string Key { get; init; }

    /// <summary>The name the user gave it.</summary>
    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }

    /// <summary>The authenticator model identifier.</summary>
    [JsonPropertyName("aaguid")]
    public string? Aaguid { get; init; }

    /// <summary>When it was registered.</summary>
    [JsonPropertyName("registered_at")]
    public required DateTimeOffset RegisteredAt { get; init; }

    /// <summary>When it was last used to sign in.</summary>
    [JsonPropertyName("last_used_at")]
    public DateTimeOffset? LastUsedAt { get; init; }

    /// <summary>Whether the authenticator verified the user at registration.</summary>
    [JsonPropertyName("user_verified")]
    public required bool UserVerified { get; init; }

    /// <summary>Whether the credential may be backed up (a synced passkey).</summary>
    [JsonPropertyName("backup_eligible")]
    public required bool BackupEligible { get; init; }

    /// <summary>Whether the credential is backed up.</summary>
    [JsonPropertyName("backup_state")]
    public required bool BackupState { get; init; }
}

/// <summary>A renamed WebAuthn credential.</summary>
public sealed class WebAuthnRenamedResponse
{
    /// <summary>Always <c>true</c>.</summary>
    [JsonPropertyName("renamed")]
    public bool Renamed { get; } = true;
}

/// <summary>A deleted WebAuthn credential.</summary>
public sealed class WebAuthnDeletedResponse
{
    /// <summary>Always <c>true</c>.</summary>
    [JsonPropertyName("deleted")]
    public bool Deleted { get; } = true;
}
