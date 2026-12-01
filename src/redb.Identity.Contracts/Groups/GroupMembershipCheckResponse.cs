using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>The answer of <c>GET groups/{id}/members/{userId}/check</c>.</summary>
public sealed class GroupMembershipCheckResponse
{
    [JsonPropertyName("isMember")]
    public bool IsMember { get; init; }

    [JsonPropertyName("groupId")]
    public long GroupId { get; init; }

    [JsonPropertyName("userId")]
    public long UserId { get; init; }
}
