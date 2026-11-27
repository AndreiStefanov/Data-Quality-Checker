using System.Text.RegularExpressions;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Redacts database credentials, authorization tokens, URI userinfo, and SQL constraint error
/// literals from log messages, structured properties, and exceptions.
/// </summary>
public static partial class SensitiveValueScrubber
{
    private const string RedactedPlaceholder = "[REDACTED]";

    private static readonly string[] SensitiveKeyFragments =
    [
        "password",
        "pwd",
        "secret",
        "token",
        "connectionstring",
        "connstr",
        "apikey",
        "api_key",
        "accesskey",
        "accountkey",
        "privatekey",
        "passphrase",
        "credential",
        "authorization",
        "cookie",
        "actualvalue",
        "rawpk",
        "rawprimarykey",
        "pkvalue",
        "ssn",
        "email"
    ];

    public static bool IsSensitivePropertyName(string? propertyName)
    {
        if (string.IsNullOrWhiteSpace(propertyName))
        {
            return false;
        }

        var normalized = propertyName.Replace("-", string.Empty, StringComparison.Ordinal)
                                     .Replace(".", string.Empty, StringComparison.Ordinal)
                                     .Replace("_", string.Empty, StringComparison.Ordinal);

        foreach (var fragment in SensitiveKeyFragments)
        {
            if (normalized.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static string Scrub(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        return ScrubCore(input, ApplyScrubRegexes);
    }

    internal static string ScrubCore(string input, Func<string, string> transform)
    {
        ArgumentNullException.ThrowIfNull(transform);

        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        try
        {
            return transform(input);
        }
        catch (RegexMatchTimeoutException)
        {
            return RedactedPlaceholder;
        }
    }

    private static string ApplyScrubRegexes(string input)
    {
        var scrubbed = ConnectionStringSecretRegex().Replace(input, $"$1={RedactedPlaceholder}");
        scrubbed = AuthHeaderRegex().Replace(scrubbed, $"$1 {RedactedPlaceholder}");
        scrubbed = UriUserInfoRegex().Replace(scrubbed, $"$1{RedactedPlaceholder}@");
        scrubbed = PostgresDetailKeyRegex().Replace(scrubbed, $"Key ({RedactedPlaceholder})=({RedactedPlaceholder})");
        scrubbed = SqlServerDuplicateKeyRegex().Replace(scrubbed, $"The duplicate key value is ({RedactedPlaceholder})");

        return scrubbed;
    }

    [GeneratedRegex(
        @"(?i)([A-Za-z0-9_.-]*(?:Password|Pwd|Secret|Token|Api[_-]?Key|Access[_-]?Key|Account[_-]?Key|SharedAccessSignature|Private[_-]?Key|Passphrase|Credential|Client[_-]?Secret))\b\s*=\s*(?:""[^""]*""|'[^']*'|[^;\r\n]+?(?=\s*(?:;|$|\r|\n)))",
        RegexOptions.Compiled,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex ConnectionStringSecretRegex();

    [GeneratedRegex(
        @"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{6,}",
        RegexOptions.Compiled,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex AuthHeaderRegex();

    [GeneratedRegex(
        @"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]*:[^/\s@]+@",
        RegexOptions.Compiled,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex UriUserInfoRegex();

    [GeneratedRegex(
        @"(?i)Key\s*\([^)\r\n]+\)\s*=\s*\([^)\r\n]+\)",
        RegexOptions.Compiled,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex PostgresDetailKeyRegex();

    [GeneratedRegex(
        @"(?i)The duplicate key value is\s*\([^)\r\n]+\)",
        RegexOptions.Compiled,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex SqlServerDuplicateKeyRegex();
}
