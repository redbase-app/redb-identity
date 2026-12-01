using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Common;

/// <summary>
/// The error document a management or account route answers with when it refuses a request:
/// <c>{"error":"not_found","error_description":"..."}</c>. The HTTP and gRPC facades map <see cref="Error"/>
/// to the status of the answer (404 for <c>not_found</c>, 400 for <c>validation_error</c>, and so on).
/// </summary>
public sealed class ErrorResponse
{
    /// <summary>The error code, e.g. <c>not_found</c>, <c>validation_error</c>, <c>invalid_operation</c>.</summary>
    [JsonPropertyName("error")]
    public required string Error { get; init; }

    /// <summary>A text for a person, naming what was refused. Written as <c>null</c> when there is none.</summary>
    [JsonPropertyName("error_description")]
    public required string? ErrorDescription { get; init; }
}
