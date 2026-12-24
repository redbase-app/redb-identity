namespace redb.Identity.Contracts.Routes;

/// <summary>
/// Exchange property names for the caller's identity as a facade established it: the client from Basic
/// authentication, the form body or the request path, the bearer token, and the session decoded from the
/// session cookie. They are exchange properties, not message headers, so no transport ever writes them
/// into a response or takes them from a request: a header of the same name is only a header. The values
/// travel with the exchange into Core (direct-vm) and onto its wire-tap copies.
/// </summary>
public static class IdentityRequestProperties
{
    /// <summary>The client id the request authenticated with or addressed (string).</summary>
    public const string ClientId = "identity:client_id";

    /// <summary>The bearer token of the request, without the <c>Bearer </c> prefix (string).</summary>
    public const string AccessToken = "identity:access_token";

    /// <summary>The user of the session cookie (long).</summary>
    public const string SessionUserId = "identity:session_user_id";

    /// <summary>The login of the session cookie (string).</summary>
    public const string SessionUsername = "identity:session_username";

    /// <summary>The session id of the session cookie (long).</summary>
    public const string SessionId = "identity:session_id";

    /// <summary>The session that was active when a re-authentication was forced; 0 for none (long).</summary>
    public const string ReauthMarkedSid = "identity:reauth_marked_sid";

    /// <summary>The value as a string, or null when absent or empty.</summary>
    public static string? GetString(IDictionary<string, object?> properties, string name)
        => properties.TryGetValue(name, out var value) && value?.ToString() is { Length: > 0 } text ? text : null;

    /// <summary>The value as a long, or null when absent or not a number.</summary>
    public static long? GetLong(IDictionary<string, object?> properties, string name)
    {
        if (!properties.TryGetValue(name, out var value)) return null;
        return value switch
        {
            long l => l,
            int i => i,
            string s when long.TryParse(s, System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out var parsed) => parsed,
            _ => null,
        };
    }
}
