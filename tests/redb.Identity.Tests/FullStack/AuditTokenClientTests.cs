using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Serialization;
using AwesomeAssertions;
using redb.Identity.Tests.Infrastructure;
using Xunit;

namespace redb.Identity.Tests.FullStack;

/// <summary>
/// The audit row of a token issued over HTTP names the client that asked for it, whichever way the client
/// authenticated: with the fields of the form or with Basic authentication.
/// </summary>
[Collection("ProductionHttp")]
public class AuditTokenClientTests(ProductionHttpFixture fx)
{
    private sealed class Row
    {
        [JsonPropertyName("client_id")] public string? ClientId { get; set; }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_token_issued_over_http_records_its_client(bool basic)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["scope"] = "identity:manage",
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token");
        if (basic)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(
                $"{ProductionHttpFixture.TestMgmtClientId}:{ProductionHttpFixture.TestMgmtSecret}")));
        }
        else
        {
            form["client_id"] = ProductionHttpFixture.TestMgmtClientId;
            form["client_secret"] = ProductionHttpFixture.TestMgmtSecret;
        }
        request.Content = new FormUrlEncodedContent(form);

        // A User-Agent of its own finds the row of this request among those of other tests.
        var userAgent = "audit-client/" + Guid.NewGuid().ToString("N");
        request.Headers.UserAgent.ParseAdd(userAgent);

        using var response = await fx.Http.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());

        (await TokenIssuedRowAsync(userAgent)).ClientId.Should().Be(ProductionHttpFixture.TestMgmtClientId);
    }

    /// <summary>The audit write runs on a WireTap after the answer, so the row is polled for.</summary>
    private async Task<Row> TokenIssuedRowAsync(string userAgent)
    {
        for (var i = 0; i < 50; i++)
        {
            var rows = await fx.UseRedbAsync(redb => redb.Context.QueryAsync<Row>(
                "SELECT client_id FROM identity_audit_log WHERE event_type = @p0 AND user_agent = @p1",
                "TokenIssued", userAgent));
            if (rows.FirstOrDefault() is { } row) return row;
            await Task.Delay(100);
        }
        throw new InvalidOperationException($"No TokenIssued audit row with the User-Agent '{userAgent}'.");
    }
}
