using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Common;

/// <summary>
/// The answer to a repeated request with an <c>Idempotency-Key</c> whose first answer carried a one-time
/// secret (a member marked <see cref="OneTimeSecretAttribute"/>). The operation is not carried out again and
/// the secret is not shown again: it is not kept anywhere it could be shown from. The status code is the
/// one of the first answer, and the <c>Idempotency-Replayed: true</c> header is set as on every replay.
/// A client that lost the first answer rotates the secret again (or, for a created resource, reads the
/// resource and rotates its secret).
/// </summary>
public sealed class SecretWithheldReplayResponse
{
    /// <summary>Always <c>true</c>: this answer replays an operation already carried out.</summary>
    [JsonPropertyName("replayed")]
    public bool Replayed { get; init; } = true;

    /// <summary>Always <c>true</c>: the first answer carried a secret that is not shown again.</summary>
    [JsonPropertyName("secretWithheld")]
    public bool SecretWithheld { get; init; } = true;

    /// <summary>What happened, for a human reading the answer.</summary>
    [JsonPropertyName("description")]
    public string Description { get; init; } =
        "The operation was already carried out for this Idempotency-Key. Its answer carried a secret that is shown only once, so it is not shown again.";
}
