using System.Text.Json;

namespace redb.Identity.Client.Internal;

/// <summary>
/// The one reader of the discovery document for every part of the client: the protocol addresses (token,
/// introspection, revocation, userinfo, JWKS) come from <c>{Authority}/.well-known/openid-configuration</c>, never
/// from the API base URL. The document is read at the first use and kept for the life of this instance; a failed
/// read is not kept, so the next call reads it again.
/// </summary>
internal sealed class AuthorityDiscovery
{
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private JsonElement? _document;

    public AuthorityDiscovery(HttpClient http, Uri? authority, string optionName)
    {
        _http = http;
        Authority = authority;
        OptionName = optionName;
    }

    /// <summary>The configured issuer; null when the option was not set.</summary>
    public Uri? Authority { get; }

    /// <summary>The option the issuer comes from, for the message when it is missing.</summary>
    public string OptionName { get; }

    /// <summary>The message every options validation and every unset use of the client gives.</summary>
    public static string MissingAuthorityMessage(string optionName) =>
        $"{optionName} is required: set it to the issuer of the Identity server (the console reads it from "
        + "Identity:Authority). The token and the other protocol endpoints come from its discovery document, not from "
        + "BaseUrl.";

    /// <summary>The address of the discovery document.</summary>
    public Uri DocumentAddress => new(
        $"{(Authority ?? throw new InvalidOperationException(MissingAuthorityMessage(OptionName))).AbsoluteUri.TrimEnd('/')}"
        + "/.well-known/openid-configuration");

    /// <summary>The discovery document, read once.</summary>
    public async Task<JsonElement> GetDocumentAsync(CancellationToken ct = default)
    {
        if (_document is { } cached)
            return cached;

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_document is { } again)
                return again;

            using var resp = await _http.GetAsync(DocumentAddress, ct).ConfigureAwait(false);
            var document = await resp.ReadJsonAsync<JsonElement>(ct).ConfigureAwait(false);
            _document = document.Clone();
            return _document.Value;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>An absolute endpoint the discovery document names, such as <c>token_endpoint</c>.</summary>
    public async Task<Uri> GetEndpointAsync(string name, CancellationToken ct = default)
    {
        var document = await GetDocumentAsync(ct).ConfigureAwait(false);
        if (document.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.String
            && Uri.TryCreate(value.GetString(), UriKind.Absolute, out var endpoint))
        {
            return endpoint;
        }

        throw new InvalidOperationException($"The discovery document at {DocumentAddress} names no absolute {name}.");
    }
}
