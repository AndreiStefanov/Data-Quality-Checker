namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Validates SQL table, schema, column, and generated alias identifiers against injection vectors
/// while permitting real-world operational/ERP characters (spaces, '$', '.', '-', '/', '(', ')').
/// </summary>
public static class SqlIdentifierValidator
{
    public const int MaxIdentifierLength = 128;

    private static readonly string[] ForbiddenSequences = ["--", "/*", "*/", ".."];

    private static readonly char[] ForbiddenChars = ['\'', '"', '`', '[', ']', ';', '\\'];

    /// <summary>
    /// Validates a single SQL identifier segment (schema, table, or column name).
    /// Allows letters, digits, '_', spaces, '$', '.', '-', '/', '(', and ')';
    /// rejects leading '.', "..", control chars, quotes, ';', and comment markers.
    /// </summary>
    public static string ValidateIdentifier(string? identifier, string paramName)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            throw new ArgumentException("SQL identifier cannot be null or whitespace.", paramName);
        }

        if (!string.Equals(identifier, identifier.Trim(), StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "SQL identifier cannot contain leading or trailing whitespace.",
                paramName);
        }

        if (identifier[0] == '.')
        {
            throw new ArgumentException(
                "SQL identifier cannot start with '.'.",
                paramName);
        }

        if (identifier.Length > MaxIdentifierLength)
        {
            throw new ArgumentException(
                $"SQL identifier cannot exceed {MaxIdentifierLength} characters.",
                paramName);
        }

        foreach (var sequence in ForbiddenSequences)
        {
            if (identifier.Contains(sequence, StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"SQL identifier contains forbidden sequence '{sequence}'.",
                    paramName);
            }
        }

        foreach (var ch in identifier)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException("SQL identifier cannot contain control characters.", paramName);
            }

            if (Array.IndexOf(ForbiddenChars, ch) >= 0)
            {
                throw new ArgumentException($"SQL identifier contains forbidden character '{ch}'.", paramName);
            }

            if (!char.IsLetterOrDigit(ch) && ch is not ('_' or ' ' or '$' or '.' or '-' or '/' or '(' or ')'))
            {
                throw new ArgumentException(
                    $"SQL identifier contains unsupported character '{ch}'. Only letters, digits, '_', spaces, '$', '.', '-', '/', '(', and ')' are permitted.",
                    paramName);
            }
        }

        return identifier;
    }

    /// <summary>
    /// Validates an internal generated SQL alias (strictly ASCII identifier characters).
    /// </summary>
    public static string ValidateAlias(string? alias, string paramName)
    {
        if (string.IsNullOrWhiteSpace(alias))
        {
            throw new ArgumentException("SQL alias cannot be null or whitespace.", paramName);
        }

        if (!(char.IsAsciiLetter(alias[0]) || alias[0] == '_'))
        {
            throw new ArgumentException("SQL alias must start with an ASCII letter or '_'.", paramName);
        }

        for (var i = 1; i < alias.Length; i++)
        {
            var ch = alias[i];
            if (!char.IsAsciiLetterOrDigit(ch) && ch != '_')
            {
                throw new ArgumentException($"SQL alias contains invalid character '{ch}'.", paramName);
            }
        }

        return alias;
    }
}
