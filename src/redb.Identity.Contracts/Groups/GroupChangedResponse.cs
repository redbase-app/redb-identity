using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>The answer of a group update or deletion: <c>{"success":true,"groupId":42}</c>.</summary>
public sealed class GroupChangedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [JsonPropertyName("groupId")]
    public long GroupId { get; init; }
}
