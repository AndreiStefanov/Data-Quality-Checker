using System.Buffers;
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
    private static readonly SearchValues<char> AllowedEmailLocalPartChars = SearchValues.Create(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.!#$%&*+=?^_`{|}~-");

    private static readonly SearchValues<char> AllowedEmailDomainLabelChars = SearchValues.Create(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-");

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

        if (value.Any(char.IsWhiteSpace))
        {
            return false;
        }

        var atIndex = value.IndexOf('@');
        if (atIndex <= 0 || value.LastIndexOf('@') != atIndex)
        {
            return false;
        }

        localPart = value[..atIndex];
        domainPart = value[(atIndex + 1)..];
        return IsValidEmailLocalPart(localPart) && IsValidEmailDomainPart(domainPart);
    }

    private static bool IsValidEmailLocalPart(string localPart)
        => localPart.Length is >= 1 and <= 64
            && localPart[0] != '.'
            && localPart[^1] != '.'
            && !localPart.Contains("..", StringComparison.Ordinal)
            && !localPart.AsSpan().ContainsAnyExcept(AllowedEmailLocalPartChars);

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
            if (label.Length is < 1 or > 63
                || !char.IsAsciiLetterOrDigit(label[0])
                || !char.IsAsciiLetterOrDigit(label[^1])
                || label.AsSpan().ContainsAnyExcept(AllowedEmailDomainLabelChars))
            {
                return false;
            }
        }

        var tld = labels[^1];
        return tld.Length >= 2 && tld.All(char.IsAsciiLetter);
    }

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
        foreach (var rune in primaryKeyColumn.EnumerateRunes())
        {
            var runeBytes = rune.Utf8SequenceLength;
            if (byteCount + runeBytes > 63)
            {
                break;
            }

            byteCount += runeBytes;
            charEnd += rune.Utf16SequenceLength;
        }

        return string.Equals(column, primaryKeyColumn[..charEnd], StringComparison.OrdinalIgnoreCase);
    }
}
