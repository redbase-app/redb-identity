using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Webhooks;

/// <summary>A page of the delivery outbox (webhooks and audit targets), newest first, without payloads.</summary>
public sealed class WebhookDeliveryPage
{
    [JsonPropertyName("items")]
    public required List<WebhookDeliveryItem> Items { get; init; }

    [JsonPropertyName("offset")]
    public int Offset { get; init; }

    [JsonPropertyName("count")]
    public int Count { get; init; }
}

/// <summary>One row of the delivery outbox.</summary>
public sealed class WebhookDeliveryItem
{
    [JsonPropertyName("id")]
    public long Id { get; init; }

    [JsonPropertyName("deliveryId")]
    public string? DeliveryId { get; init; }

    [JsonPropertyName("eventId")]
    public string? EventId { get; init; }

    /// <summary><c>webhook</c> or an audit target kind.</summary>
    [JsonPropertyName("kind")]
    public required string Kind { get; init; }

    /// <summary>A subscription id or an audit target name.</summary>
    [JsonPropertyName("destination")]
    public required string Destination { get; init; }

    [JsonPropertyName("eventType")]
    public required string EventType { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("attempts")]
    public int Attempts { get; init; }

    [JsonPropertyName("lastError")]
    public string? LastError { get; init; }

    [JsonPropertyName("createdAt")]
    public string? CreatedAt { get; init; }

    [JsonPropertyName("nextAttemptAt")]
    public string? NextAttemptAt { get; init; }

    [JsonPropertyName("finishedAt")]
    public string? FinishedAt { get; init; }
}
