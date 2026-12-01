using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>The answer of changing a member's role in a group.</summary>
public sealed class GroupMemberChangedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [JsonPropertyName("groupId")]
    public long GroupId { get; init; }

    [JsonPropertyName("userId")]
    public long UserId { get; init; }

    [JsonPropertyName("role")]
    public required string Role { get; init; }
}
