using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Groups;

/// <summary>
/// A group as the management API answers it. The members are declared in the order they are written.
/// </summary>
public sealed class GroupResponse
{
    [JsonPropertyName("id")]
    public long Id { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("parentId")]
    public long? ParentId { get; set; }

    [JsonPropertyName("groupType")]
    public string? GroupType { get; set; }

    [JsonPropertyName("description")]
    public string? Description { get; set; }

    [JsonPropertyName("createdAt")]
    public DateTimeOffset? CreatedAt { get; set; }

    [JsonPropertyName("modifiedAt")]
    public DateTimeOffset? ModifiedAt { get; set; }

    /// <summary>
    /// B.2 — populated by the list-page search response with the count of
    /// direct memberships, drives the per-row badge. Left out of the JSON when not requested.
    /// </summary>
    [JsonPropertyName("memberCount")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? MemberCount { get; set; }
}
