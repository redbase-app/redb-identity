using System.Text.Json.Serialization;

namespace redb.Identity.Contracts.Validation;

/// <summary>
/// The refusal of a request that fails its declared validation rules: the first rule broken as the
/// description, every rule broken in <see cref="ValidationErrors"/>. The status mapper answers it with 400.
/// </summary>
public sealed class ValidationErrorResponse
{
    [JsonPropertyName("error")]
    public string Error { get; init; } = "validation_error";

    [JsonPropertyName("error_description")]
    public required string ErrorDescription { get; init; }

    [JsonPropertyName("validation_errors")]
    public required string[] ValidationErrors { get; init; }
}
