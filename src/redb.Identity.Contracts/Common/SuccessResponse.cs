using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Common;

/// <summary>
/// The answer of a management operation that has nothing to return but its outcome, such as a deletion:
/// <c>{"success":true}</c>. Operations that also end sessions or revoke consents add the count; a member
/// that does not apply is left out of the JSON, not written as <c>null</c>.
/// </summary>
public sealed class SuccessResponse
{
    /// <summary>Always <c>true</c>: a refusal answers with <see cref="ErrorResponse"/> instead.</summary>
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    /// <summary>Sessions of the user ended by the operation (user deletion, administrative password reset).</summary>
    [JsonPropertyName("sessionsRevoked")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? SessionsRevoked { get; init; }

    /// <summary>Consents revoked by the operation.</summary>
    [JsonPropertyName("revoked")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Revoked { get; init; }

    /// <summary><c>true</c> when the thing to delete was already gone, which the self-service deletion treats as done.</summary>
    [JsonPropertyName("alreadyAbsent")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? AlreadyAbsent { get; init; }
}
