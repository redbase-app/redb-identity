using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.ClaimMappers;

/// <summary>The answer of deleting a claim scope, with what the deletion removed along with it.</summary>
public sealed class ClaimScopeDeletedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    /// <summary>Assignments of the scope to applications, removed.</summary>
    [JsonPropertyName("cascadedAssignments")]
    public int CascadedAssignments { get; init; }

    /// <summary>Claim mappers of the scope, removed.</summary>
    [JsonPropertyName("cascadedMappers")]
    public int CascadedMappers { get; init; }
}
