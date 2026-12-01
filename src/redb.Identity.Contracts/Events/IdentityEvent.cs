using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Events;

/// <summary>
/// Base identity event — all events carry these fields.
/// </summary>
public class IdentityEvent
{
    [JsonPropertyName("eventId")]
    public string EventId { get; set; } = Guid.NewGuid().ToString("N");

    [JsonPropertyName("eventType")]
    public string EventType { get; set; } = string.Empty;

    [JsonPropertyName("timestamp")]
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;

    [JsonPropertyName("userId")]
    public string? UserId { get; set; }

    [JsonPropertyName("clientId")]
    public string? ClientId { get; set; }

    /// <summary>
    /// Subject of the access token that made a management change: the client id for a client-credentials token,
    /// the user's public subject for a user token. Null for events not made through the management API.
    /// </summary>
    [JsonPropertyName("actorSubject")]
    public string? ActorSubject { get; set; }

    [JsonPropertyName("ipAddress")]
    public string? IpAddress { get; set; }

    [JsonPropertyName("userAgent")]
    public string? UserAgent { get; set; }

    [JsonPropertyName("details")]
    public Dictionary<string, object?>? Details { get; set; }
}
