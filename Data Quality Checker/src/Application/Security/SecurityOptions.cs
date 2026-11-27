namespace DataQualityChecker.Application.Security;

/// <summary>
/// Security configuration controlling live row preview and HMAC secret provisioning.
/// </summary>
public sealed class SecurityOptions
{
    public const string SectionName = "Security";

    public bool DisableLivePreview { get; set; }

    public string? HmacSecret { get; set; }
}
