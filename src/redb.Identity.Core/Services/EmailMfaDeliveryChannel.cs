using redb.Identity.Core.Exceptions;

namespace redb.Identity.Core.Services;

/// <summary>
/// Delivers the one-time code of e-mail MFA through the host's <see cref="IEmailNotificationChannel"/>
/// (the SMTP channel when <c>Smtp.Enabled</c> is on, or whatever channel the host registered), with the
/// <see cref="IdentityEmailTemplates.MfaCode"/> template. <see cref="MfaService"/> uses it for the "email"
/// channel when the host registered no <see cref="IMfaDeliveryChannel"/> of its own for e-mail.
/// </summary>
internal sealed class EmailMfaDeliveryChannel : IMfaDeliveryChannel
{
    private readonly IEmailNotificationChannel _mail;
    private readonly int _ttlMinutes;

    public EmailMfaDeliveryChannel(IEmailNotificationChannel mail, TimeSpan codeLifetime)
    {
        _mail = mail ?? throw new ArgumentNullException(nameof(mail));
        _ttlMinutes = Math.Max(1, (int)Math.Ceiling(codeLifetime.TotalMinutes));
    }

    public string ChannelId => "email";

    public string DisplayName => "Email";

    public async Task SendCodeAsync(string destination, string code, CancellationToken ct = default)
    {
        try
        {
            await _mail.SendTemplateAsync(destination, IdentityEmailTemplates.MfaCode,
                new Dictionary<string, string>
                {
                    ["code"] = code,
                    ["ttlMinutes"] = _ttlMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture),
                }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new MfaDeliveryException("email", null, "The e-mail with the verification code could not be sent.", ex);
        }
    }
}
