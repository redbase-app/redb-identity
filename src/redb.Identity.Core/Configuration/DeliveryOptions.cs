namespace redb.Identity.Core.Configuration;

/// <summary>
/// Delivery of events to webhook subscribers and to the external audit targets through the outbox table
/// <c>identity_delivery_outbox</c>.
/// <para>
/// Guarantee: at least once, no order. An event reaches the outbox in the same pass that writes its
/// audit row, after the request that caused it has committed; a delivery whose success was not
/// recorded (the node stopped between the answer and the status update) is sent again with the same
/// <c>X-RedbIdentity-Delivery</c> id. Receivers deduplicate by that id (or by the event's
/// <c>EventId</c>) and order by the event's <c>Timestamp</c>, not by arrival.
/// </para>
/// </summary>
public sealed class DeliveryOptions
{
    /// <summary>How often a node looks for due deliveries. Default: 2 seconds.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Due rows read per pass. Default: 50.</summary>
    public int BatchSize { get; set; } = 50;

    /// <summary>Deliveries in flight at once on one node. Default: 8.</summary>
    public int MaxParallel { get; set; } = 8;

    /// <summary>
    /// Deliveries in flight at once for one destination: a subscriber that hangs holds at most this
    /// many slots, the others keep the rest. Default: 2.
    /// </summary>
    public int MaxParallelPerDestination { get; set; } = 2;

    /// <summary>
    /// How long a claimed row stays reserved to the node that took it. Raised to the delivery timeout
    /// plus a margin when a subscription's timeout is longer. Default: 60 seconds.
    /// </summary>
    public TimeSpan Lease { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How long the list of enabled subscriptions is kept in memory. The webhook management API
    /// refreshes it on this node at once; other nodes see a change within this time. Default: 30 seconds.
    /// </summary>
    public TimeSpan SubscriptionCache { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>How long a delivered row is kept before the cleanup deletes it. Default: 7 days.</summary>
    public TimeSpan DeliveredRetention { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How long a failed or cancelled row is kept, for inspection and redelivery through the management
    /// API, before the cleanup deletes it. Default: 30 days.
    /// </summary>
    public TimeSpan FailedRetention { get; set; } = TimeSpan.FromDays(30);

    /// <summary>
    /// How often the cleanup runs (leader-only under a Tsak cluster); 0 or infinite turns it off.
    /// Default: 1 hour.
    /// </summary>
    public TimeSpan CleanupInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Rows one cleanup statement deletes, so no statement holds the table long. Default: 1000.</summary>
    public int CleanupBatchSize { get; set; } = 1000;

    /// <summary>
    /// The module reports itself <c>Degraded</c> when the oldest undelivered row is older than this: the
    /// worker is not running, or a destination has been down that long. Default: 5 minutes.
    /// </summary>
    public TimeSpan DegradedAfter { get; set; } = TimeSpan.FromMinutes(5);
}
