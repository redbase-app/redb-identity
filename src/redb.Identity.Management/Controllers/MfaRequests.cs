using System.ComponentModel.DataAnnotations;

namespace redb.Identity.Management.Controllers;

public class MfaSetupRequest
{
    [Range(1, long.MaxValue, ErrorMessage = "userId must be a positive integer.")]
    public long UserId { get; set; }
    public string? Username { get; set; }
}

public class MfaConfirmRequest
{
    [Range(1, long.MaxValue, ErrorMessage = "userId must be a positive integer.")]
    public long UserId { get; set; }

    [Required(AllowEmptyStrings = false, ErrorMessage = "code is required.")]
    public string Code { get; set; } = "";

    /// <summary>The setup token of the setup answer (<c>setup_token</c>); confirm applies the enrollment it carries.</summary>
    [Required(AllowEmptyStrings = false, ErrorMessage = "setupToken is required.")]
    public string SetupToken { get; set; } = "";
}

public class MfaUserIdRequest
{
    [Range(1, long.MaxValue, ErrorMessage = "userId must be a positive integer.")]
    public long UserId { get; set; }
}

/// <summary>SMS / Email setup request: caller supplies destination (phone or email).</summary>
public class MfaOtpSetupRequest
{
    [Range(1, long.MaxValue, ErrorMessage = "userId must be a positive integer.")]
    public long UserId { get; set; }
    public string? Username { get; set; }

    [Required(AllowEmptyStrings = false, ErrorMessage = "destination is required.")]
    public string Destination { get; set; } = "";
}

/// <summary>
/// Confirm SMS/Email setup. Caller must supply both the user-entered <c>Code</c> and the
/// encrypted <c>MfaState</c> returned by the prior /mfa/{method}/challenge call.
/// </summary>
public class MfaOtpConfirmRequest
{
    [Range(1, long.MaxValue, ErrorMessage = "userId must be a positive integer.")]
    public long UserId { get; set; }

    [Required(AllowEmptyStrings = false, ErrorMessage = "code is required.")]
    public string Code { get; set; } = "";

    [Required(AllowEmptyStrings = false, ErrorMessage = "mfaState is required.")]
    public string MfaState { get; set; } = "";
}

/// <summary>
/// Confirm e-mail setup: the code from the e-mail, the <c>MfaState</c> and the <c>SetupToken</c> that the
/// e-mail setup call returned.
/// </summary>
public class MfaEmailConfirmRequest
{
    [Range(1, long.MaxValue, ErrorMessage = "userId must be a positive integer.")]
    public long UserId { get; set; }

    [Required(AllowEmptyStrings = false, ErrorMessage = "code is required.")]
    public string Code { get; set; } = "";

    [Required(AllowEmptyStrings = false, ErrorMessage = "mfaState is required.")]
    public string MfaState { get; set; } = "";

    [Required(AllowEmptyStrings = false, ErrorMessage = "setupToken is required.")]
    public string SetupToken { get; set; } = "";
}
