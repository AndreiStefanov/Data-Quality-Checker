using System.Globalization;
using System.Text;
using DataQualityChecker.Domain.Security;

namespace DataQualityChecker.Application.Preview;

/// <summary>
/// Masks sensitive string values in live preview payloads by default (e.g., "a***@domain.com"),
/// preserving only safe surrogate integer/UUID primary-key identifiers for remediation triage.
/// </summary>
public static class ValueMasker
{
    public static IReadOnlyDictionary<string, object?> MaskRow(
        IDictionary<string, object> rawRow,
        string primaryKeyColumn,
        bool isPrimaryKeyPii,
        bool unmask)
    {
        ArgumentNullException.ThrowIfNull(rawRow);

        var result = new Dictionary<string, object?>(rawRow.Count, StringComparer.Ordinal);
        foreach (var (column, rawValue) in rawRow)
        {
            var normalized = rawValue is DBNull ? null : rawValue;
            if (unmask || normalized is null)
            {
                result[column] = normalized;
                continue;
            }

            var isPrimaryKeyColumn = IsPrimaryKeyColumnMatch(column, primaryKeyColumn);
            if (isPrimaryKeyColumn)
            {
                var isSurrogateCandidate = !isPrimaryKeyPii
                    && !PiiKeyGuard.IsPiiColumnName(primaryKeyColumn)
                    && !PiiKeyGuard.IsPiiColumnName(column);
                if (normalized is string pkStr)
                {
                    result[column] = isSurrogateCandidate && PiiKeyGuard.IsSafeSurrogatePkValue(pkStr, primaryKeyColumn)
                        ? pkStr
                        : MaskString(pkStr);
                    continue;
                }

                if (!isSurrogateCandidate)
                {
                    result[column] = "***";
                    continue;
                }

                result[column] = normalized switch
                {
                    sbyte or byte or short or ushort or int or uint or long or ulong =>
                        PiiKeyGuard.IsSafeSurrogatePkValue(
                            Convert.ToString(normalized, CultureInfo.InvariantCulture),
                            primaryKeyColumn)
                            ? normalized
                            : "***",
                    Guid guidValue =>
                        PiiKeyGuard.IsSafeSurrogatePkValue(guidValue.ToString("D"), primaryKeyColumn)
                            ? guidValue
                            : "***",
                    _ => "***"
                };
                continue;
            }

            result[column] = normalized is string strValue
                ? MaskString(strValue)
                : MaskNonString(normalized);
        }

        return result;
    }

    public static string MaskString(string value)
    {
        if (value.Length == 0)
        {
            return string.Empty;
        }

        if (string.IsNullOrWhiteSpace(value))
        {
            return "[WHITESPACE]";
        }

        if (IsSingleSyntacticEmail(value, out var localPart, out var domainPart))
        {
            return $"{localPart[0]}***@{domainPart}";
        }

        return value.Length <= 4
            ? "***"
            : $"{value[0]}***{value[^2..]}";
    }

    private static bool IsSingleSyntacticEmail(string value, out string localPart, out string domainPart)
    {
        localPart = string.Empty;
        domainPart = string.Empty;

        foreach (var ch in value)
        {
            if (char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        var atIndex = value.IndexOf('@');
        if (atIndex <= 0 || value.LastIndexOf('@') != atIndex)
        {
            return false;
        }

        localPart = value[..atIndex];
        domainPart = value[(atIndex + 1)..];

        if (!IsValidEmailLocalPart(localPart) || !IsValidEmailDomainPart(domainPart))
        {
            return false;
        }

        return true;
    }

    private static bool IsValidEmailLocalPart(string localPart)
    {
        if (localPart.Length is < 1 or > 64)
        {
            return false;
        }

        if (localPart[0] == '.' || localPart[^1] == '.' || localPart.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var ch in localPart)
        {
            if (!IsAllowedEmailLocalPartChar(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidEmailDomainPart(string domainPart)
    {
        if (domainPart.Length is < 3 or > 255)
        {
            return false;
        }

        var labels = domainPart.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63)
            {
                return false;
            }

            if (!IsAsciiAlphanumeric(label[0]) || !IsAsciiAlphanumeric(label[^1]))
            {
                return false;
            }

            foreach (var ch in label)
            {
                if (!IsAsciiAlphanumeric(ch) && ch != '-')
                {
                    return false;
                }
            }
        }

        var tld = labels[^1];
        if (tld.Length < 2)
        {
            return false;
        }

        foreach (var ch in tld)
        {
            if (!IsAsciiLetter(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAllowedEmailLocalPartChar(char ch) =>
        IsAsciiAlphanumeric(ch)
        || ch is '.' or '!' or '#' or '$' or '%' or '&' or '*' or '+' or '=' or '?' or '^' or '_' or '`' or '{' or '|' or '}' or '~' or '-';

    private static bool IsAsciiAlphanumeric(char ch) =>
        IsAsciiLetter(ch) || ch is >= '0' and <= '9';

    private static bool IsAsciiLetter(char ch) =>
        ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z');

    private static object MaskNonString(object value) => value switch
    {
        bool => value,
        _ => "***"
    };

    /// <summary>
    /// Matches primary key column names case-insensitively, including PostgreSQL's 63-UTF8-byte
    /// identifier truncation when the configured PK column name exceeds 63 UTF-8 bytes.
    /// </summary>
    internal static bool IsPrimaryKeyColumnMatch(string column, string primaryKeyColumn)
    {
        if (string.Equals(column, primaryKeyColumn, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (Encoding.UTF8.GetByteCount(primaryKeyColumn) <= 63 || Encoding.UTF8.GetByteCount(column) != 63)
        {
            return false;
        }

        var byteCount = 0;
        var charEnd = 0;
        while (charEnd < primaryKeyColumn.Length)
        {
            var runeLen = char.IsHighSurrogate(primaryKeyColumn[charEnd]) && charEnd + 1 < primaryKeyColumn.Length && char.IsLowSurrogate(primaryKeyColumn[charEnd + 1])
                ? 2
                : 1;
            var runeBytes = Encoding.UTF8.GetByteCount(primaryKeyColumn.AsSpan(charEnd, runeLen));
            if (byteCount + runeBytes > 63)
            {
                break;
            }

            byteCount += runeBytes;
            charEnd += runeLen;
        }

        return string.Equals(column, primaryKeyColumn[..charEnd], StringComparison.OrdinalIgnoreCase);
    }
}
