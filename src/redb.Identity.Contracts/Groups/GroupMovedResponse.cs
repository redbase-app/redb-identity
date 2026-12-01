using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>The answer of moving a group under another parent.</summary>
public sealed class GroupMovedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [JsonPropertyName("groupId")]
    public long GroupId { get; init; }

    [JsonPropertyName("newParentGroupId")]
    public long NewParentGroupId { get; init; }
}
