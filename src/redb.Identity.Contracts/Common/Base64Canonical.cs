using System.Diagnostics.CodeAnalysis;

namespace redb.Identity.Contracts.Common;

/// <summary>
/// Base64 decoding that accepts only the canonical spelling: padded, no whitespace, and zero
/// unused bits in the last character (RFC 4648 section 3.5). .NET 10 decodes a value whose last
/// character carries non-zero unused bits, .NET 11 refuses it; decoding through this type gives
/// one answer on every runtime, and a credential or ticket has exactly one spelling.
/// </summary>
internal static class Base64Canonical
{
    /// <summary>
    /// Decodes <paramref name="value"/> when it is canonical base64; otherwise returns <c>false</c>.
    /// </summary>
    public static bool TryDecode(string? value, [NotNullWhen(true)] out byte[]? bytes)
    {
        bytes = null;
        if (value is null || value.Length % 4 != 0)
            return false;

        var buffer = new byte[value.Length / 4 * 3];
        if (!Convert.TryFromBase64String(value, buffer, out var written))
            return false;

        var decoded = buffer.AsSpan(0, written).ToArray();
        if (!string.Equals(Convert.ToBase64String(decoded), value, StringComparison.Ordinal))
            return false;

        bytes = decoded;
        return true;
    }

    /// <summary>
    /// Decodes <paramref name="value"/> when it is canonical base64; otherwise throws
    /// <see cref="FormatException"/>, as <see cref="Convert.FromBase64String"/> does for malformed input.
    /// </summary>
    public static byte[] Decode(string value) =>
        TryDecode(value, out var bytes)
            ? bytes
            : throw new FormatException("The value is not canonical base64.");
}
