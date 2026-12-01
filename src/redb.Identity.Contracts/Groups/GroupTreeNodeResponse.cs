using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>A group with its subtree: the answer of <c>GET groups/{id}/tree</c>.</summary>
public sealed class GroupTreeNodeResponse
{
    [JsonPropertyName("id")]
    public long Id { get; init; }

    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("parentId")]
    public long? ParentId { get; init; }

    [JsonPropertyName("groupType")]
    public string? GroupType { get; init; }

    [JsonPropertyName("description")]
    public string? Description { get; init; }

    /// <summary>Depth below the root the tree was read from.</summary>
    [JsonPropertyName("level")]
    public int Level { get; init; }

    [JsonPropertyName("children")]
    public List<GroupTreeNodeResponse> Children { get; init; } = new();
}
