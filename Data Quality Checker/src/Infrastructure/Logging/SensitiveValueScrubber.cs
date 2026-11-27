using System.Data.Common;
using System.Text.RegularExpressions;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Redacts database credentials, authorization tokens, URI userinfo, and SQL constraint error
/// literals from log messages, structured properties, and exceptions.
/// </summary>
public static partial class SensitiveValueScrubber
{
    internal const string RedactedPlaceholder = "[REDACTED]";
    private const string MalformedConnectionStringMessage =
        "The target database connection string is malformed or contains an unsupported option.";

    private static readonly string[] SensitiveKeyFragments =
    [
        "password",
        "pwd",
        "secret",
        "token",
        "connectionstring",
        "connstr",
        "apikey",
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

    /// <summary>
    /// Returns a safe, scrubbed user-facing error message for API ProblemDetails and CLI stderr,
    /// replacing connection-string parser ArgumentExceptions so unknown keywords/secrets never reflect.
    /// </summary>
    public static string ScrubExceptionMessage(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);

        if (ex is ArgumentException && IsConnectionStringParsingException(ex))
        {
            return MalformedConnectionStringMessage;
        }

        return Scrub(ex.Message);
    }

    private static bool IsConnectionStringParsingException(Exception ex)
    {
        var declaringType = ex.TargetSite?.DeclaringType;
        if (declaringType is not null)
        {
            if (typeof(DbConnectionStringBuilder).IsAssignableFrom(declaringType))
            {
                return true;
            }

            var ns = declaringType.Namespace;
            if (!string.IsNullOrEmpty(ns)
                && (ns.StartsWith("Npgsql", StringComparison.Ordinal)
                    || ns.StartsWith("Microsoft.Data.Sqlite", StringComparison.Ordinal)))
            {
                return true;
            }
        }

        var message = ex.Message;
        return message.Contains("Keyword not supported", StringComparison.OrdinalIgnoreCase)
            || message.Contains("initialization string", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Couldn't set", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Invalid value for key", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Format of the initialization", StringComparison.OrdinalIgnoreCase);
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
