using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Users;

/// <summary>The answer of starting an impersonation: the user the administrator now acts as.</summary>
public sealed class ImpersonationStartedResponse
{
    [JsonPropertyName("targetUserId")]
    public long TargetUserId { get; init; }

    [JsonPropertyName("targetLogin")]
    public string? TargetLogin { get; init; }
}

/// <summary>The answer of stopping an impersonation: <c>{"stopped":true}</c>.</summary>
public sealed class ImpersonationStoppedResponse
{
    [JsonPropertyName("stopped")]
    public bool Stopped { get; init; } = true;
}
