using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Options;
using redb.Identity.Client.Auth;
using redb.Identity.Client.Tests.TestKit;

namespace redb.Identity.Client.Tests.TestKit;

/// <summary>
/// Builds an <see cref="IdentityClient"/> wired to a captured <see cref="FakeHttpMessageHandler"/>
/// so each endpoint test can assert request URI / method / body and stub a JSON response.
/// </summary>
internal sealed class IdentityClientFixture
{
    public FakeHttpMessageHandler Handler { get; }
    public IdentityClient Client { get; }

    /// <summary>The issuer; its discovery document names the protocol endpoints on the same host as the API.</summary>
    public const string Authority = "https://identity.test/";

    public IdentityClientFixture(Func<HttpRequestMessage, HttpResponseMessage> responder)
    {
        Handler = new FakeHttpMessageHandler(req => Task.FromResult(responder(req)));
        var http = new HttpClient(new DiscoveryAnswer(Handler)) { BaseAddress = new Uri("https://identity.test/") };
        var opts = Options.Create(new IdentityClientOptions
        {
            BaseUrl = new Uri("https://identity.test/"),
            Authority = new Uri(Authority),
        });
        Client = new IdentityClient(http, opts);
    }

    /// <summary>
    /// Answers the discovery document itself and hands every other request to <see cref="Handler"/>, so the endpoint
    /// tests see only the requests they make.
    /// </summary>
    private sealed class DiscoveryAnswer(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.ToString() != $"{Authority}.well-known/openid-configuration")
                return base.SendAsync(request, ct);

            return Task.FromResult(FakeHttpMessageHandler.BuildResponse(HttpStatusCode.OK, $$"""
                {"issuer":"{{Authority}}",
                 "token_endpoint":"{{Authority}}connect/token",
                 "introspection_endpoint":"{{Authority}}connect/introspect",
                 "revocation_endpoint":"{{Authority}}connect/revocation",
                 "userinfo_endpoint":"{{Authority}}connect/userinfo",
                 "jwks_uri":"{{Authority}}.well-known/jwks"}
                """));
        }
    }

    public IdentityClientFixture(HttpStatusCode status, string? body = null, string mediaType = "application/json")
        : this(_ => FakeHttpMessageHandler.BuildResponse(status, body, mediaType))
    {
    }

    public static string Json<T>(T value) => JsonSerializer.Serialize(value, new JsonSerializerOptions(JsonSerializerDefaults.Web)
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    });
}
