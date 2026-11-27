using System.Globalization;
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

            var isPrimaryKeyColumn = string.Equals(column, primaryKeyColumn, StringComparison.OrdinalIgnoreCase);
            if (isPrimaryKeyColumn)
            {
                var isSurrogateCandidate = !isPrimaryKeyPii && !PiiKeyGuard.IsPiiColumnName(column);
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

        var atIndex = value.IndexOf('@');
        if (atIndex >= 0 && atIndex < value.Length - 1)
        {
            var localPart = value[..atIndex];
            var domainPart = value[(atIndex + 1)..];
            return localPart.Length == 0
                ? $"***@{domainPart}"
                : $"{localPart[0]}***@{domainPart}";
        }

        return value.Length <= 4
            ? "***"
            : $"{value[0]}***{value[^2..]}";
    }

    private static object MaskNonString(object value) => value switch
    {
        bool => value,
        _ => "***"
    };
}
