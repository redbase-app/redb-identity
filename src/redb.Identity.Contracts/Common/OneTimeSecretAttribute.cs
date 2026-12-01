namespace redb.Identity.Contracts.Common;

/// <summary>
/// Marks a result member that carries a value the caller is shown once: a generated secret, a bearer token
/// for later calls, an enrollment secret, recovery codes. An answer in which such a member is set is not kept
/// in the idempotency cache. A repeated request with the same <c>Idempotency-Key</c> is not carried out
/// again and answers with <see cref="SecretWithheldReplayResponse"/> instead of the secret.
/// </summary>
/// <remarks>
/// A member counts as set when it is not <c>null</c>, not an empty string and not an empty collection, so a
/// type that carries the secret only on some operations (a webhook subscription, which shows its HMAC secret
/// on create and rotation only) is kept in the cache whole on the other ones.
/// </remarks>
[AttributeUsage(AttributeTargets.Property, Inherited = true, AllowMultiple = false)]
public sealed class OneTimeSecretAttribute : Attribute
{
}
