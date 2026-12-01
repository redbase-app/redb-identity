using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>The answer of adding a user to a group, with the id of the new membership.</summary>
public sealed class GroupMemberAddedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [JsonPropertyName("membershipId")]
    public long MembershipId { get; init; }

    [JsonPropertyName("groupId")]
    public long GroupId { get; init; }

    [JsonPropertyName("userId")]
    public long UserId { get; init; }

    [JsonPropertyName("role")]
    public required string Role { get; init; }
}
