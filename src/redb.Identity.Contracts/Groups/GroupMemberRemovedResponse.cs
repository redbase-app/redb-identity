using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>The answer of removing a user from a group.</summary>
public sealed class GroupMemberRemovedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [JsonPropertyName("groupId")]
    public long GroupId { get; init; }

    [JsonPropertyName("userId")]
    public long UserId { get; init; }
}
