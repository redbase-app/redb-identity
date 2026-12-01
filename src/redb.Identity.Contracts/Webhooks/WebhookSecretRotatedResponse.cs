using System.Text.Json.Serialization;
using redb.Identity.Contracts.Common;

namespace redb.Identity.Contracts.Webhooks;

/// <summary>
/// The answer of rotating a webhook secret when the subscription could not be read back right after the
/// rotation. It carries the new HMAC secret, which is shown this once; the usual answer is the subscription
/// itself (<see cref="WebhookSubscriptionResponse"/>) with the secret included.
/// </summary>
public sealed class WebhookSecretRotatedResponse
{
    [JsonPropertyName("success")]
    public bool Success { get; init; } = true;

    [OneTimeSecret]
    [JsonPropertyName("hmacSecret")]
    public required string HmacSecret { get; init; }
}
