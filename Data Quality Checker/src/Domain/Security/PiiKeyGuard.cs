using System.Globalization;
using System.Text;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.SystemEntities;

namespace DataQualityChecker.Domain.Security;

/// <summary>
/// Enforces the Zero-PII-Retention locator invariant (HB-1 / ADR-003):
/// blocks plaintext primary-key persistence whenever a table uses a PII-classified or
/// non-surrogate primary key, and caps retained sample locators at N = 100 per issue.
/// </summary>
public static class PiiKeyGuard
{
    public const int MaxSampleLocators = 100;

    private static readonly HashSet<string> PiiTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "email", "emails", "mail", "ssn", "tin", "cif", "cui", "cnp", "nif",
        "vat", "iban", "bic", "swift", "phone", "mobile", "telephone", "tel",
        "passport", "license", "licence", "username", "sin", "nin", "pan",
        "dob", "birthdate",
        "pesel", "nino", "aadhaar", "aadhar", "cpf", "cnpj", "curp", "insee",
        "dni", "nie", "bsn", "ppsn", "oib", "egn", "jmbg", "itin", "ein",
        "utr", "tfn", "abn"
    };

    private static readonly HashSet<(string First, string Second)> PiiCompoundTokens =
    [
        ("e", "mail"),
        ("tax", "id"),
        ("tax", "code"),
        ("tax", "number"),
        ("tax", "no"),
        ("vat", "id"),
        ("vat", "number"),
        ("vat", "no"),
        ("vat", "registration"),
        ("national", "id"),
        ("national", "no"),
        ("national", "number"),
        ("national", "code"),
        ("social", "security"),
        ("social", "insurance"),
        ("user", "name"),
        ("account", "no"),
        ("account", "number"),
        ("card", "no"),
        ("card", "number"),
        ("credit", "card"),
        ("bank", "account"),
        ("driver", "license"),
        ("drivers", "license"),
        ("driver", "licence"),
        ("drivers", "licence"),
        ("fiscal", "code"),
        ("fiscal", "id"),
        ("fiscal", "no"),
        ("fiscal", "number"),
        ("personal", "id"),
        ("personal", "code"),
        ("personal", "no"),
        ("personal", "number"),
        ("person", "code"),
        ("person", "no"),
        ("person", "number"),
        ("citizen", "id"),
        ("citizen", "no"),
        ("citizen", "number"),
        ("taxpayer", "id"),
        ("identity", "no"),
        ("identity", "number"),
        ("identity", "card")
    ];

    /// <summary>
    /// Resolves the initial locator strategy from configuration flags and column-name PII heuristics.
    /// </summary>
    public static LocatorStrategy ResolveInitialStrategy(bool isPrimaryKeyPii, string? primaryKeyColumn)
        => isPrimaryKeyPii || IsPiiColumnName(primaryKeyColumn)
            ? LocatorStrategy.EphemeralPredicateOnly
            : LocatorStrategy.SurrogatePkSample;

    /// <summary>
    /// Tokenizes a column name across delimiters and camelCase/PascalCase boundaries
    /// to detect direct PII identifiers without false-positiving on words like "detail" or "position".
    /// </summary>
    public static bool IsPiiColumnName(string? columnName)
    {
        if (string.IsNullOrWhiteSpace(columnName))
        {
            return true;
        }

        var tokens = TokenizeIdentifier(columnName);
        if (tokens.Count == 0)
        {
            return true;
        }

        for (var i = 0; i < tokens.Count; i++)
        {
            if (PiiTokens.Contains(tokens[i]))
            {
                return true;
            }

            if (i + 1 < tokens.Count && PiiCompoundTokens.Contains((tokens[i], tokens[i + 1])))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns true iff the column name is non-PII and ends with an explicit surrogate ID token
    /// ("id", "rowid", or "identity").
    /// </summary>
    public static bool IsExplicitSurrogateIdColumn(string? columnName)
    {
        if (IsPiiColumnName(columnName))
        {
            return false;
        }

        var tokens = TokenizeIdentifier(columnName!);
        if (tokens.Count == 0)
        {
            return false;
        }

        var lastToken = tokens[^1];
        return lastToken is "id" or "rowid" or "identity";
    }

    /// <summary>
    /// Accepts only canonical surrogate integers (no leading zeros like "0722123456")
    /// or canonical GUID/UUID values ("D" or "N" format).
    /// </summary>
    public static bool IsSafeSurrogatePkValue(string? rawPrimaryKeyValue)
    {
        if (string.IsNullOrWhiteSpace(rawPrimaryKeyValue))
        {
            return false;
        }

        // Reject padded/whitespace strings outright so raw tokens cannot hide behind formatting.
        if (!string.Equals(rawPrimaryKeyValue, rawPrimaryKeyValue.Trim(), StringComparison.Ordinal))
        {
            return false;
        }

        if (IsCanonicalInt64(rawPrimaryKeyValue))
        {
            return true;
        }

        return Guid.TryParseExact(rawPrimaryKeyValue, "D", out _)
            || Guid.TryParseExact(rawPrimaryKeyValue, "N", out _);
    }

    /// <summary>
    /// Context-aware surrogate PK validation: rejects PII column names outright,
    /// restricts 9+ digit integers (SSNs, phones, PESEL, Aadhaar, CNP, PAN) to explicit
    /// surrogate ID columns ("id", "rowid", "identity"), and allows canonical UUIDs on non-PII columns.
    /// </summary>
    public static bool IsSafeSurrogatePkValue(string? rawPrimaryKeyValue, string? primaryKeyColumn)
    {
        if (IsPiiColumnName(primaryKeyColumn) || !IsSafeSurrogatePkValue(rawPrimaryKeyValue))
        {
            return false;
        }

        if (IsCanonicalInt64(rawPrimaryKeyValue!))
        {
            var digitCount = rawPrimaryKeyValue![0] == '-'
                ? rawPrimaryKeyValue.Length - 1
                : rawPrimaryKeyValue.Length;

            if (digitCount >= 9)
            {
                return IsExplicitSurrogateIdColumn(primaryKeyColumn);
            }

            return true;
        }

        return true;
    }

    /// <summary>
    /// Builds a bounded (max N = 100), deduplicated set of zero-PII <see cref="IssueLocator"/> records.
    /// If any observed PK value fails <see cref="IsSafeSurrogatePkValue(string?, string?)"/>, or if
    /// <paramref name="hasUninspectedNonSurrogatePk"/> is true, the entire batch downgrades
    /// to <see cref="LocatorStrategy.EphemeralPredicateOnly"/> and scrubs all plaintext PKs.
    /// </summary>
    public static GuardedLocatorBatch BuildBoundedLocators(
        HmacFingerprinter fingerprinter,
        DatabaseDialect dialect,
        string schemaName,
        string tableName,
        string primaryKeyColumn,
        bool isPrimaryKeyPii,
        IEnumerable<string> rawFailingPrimaryKeys,
        bool hasUninspectedNonSurrogatePk = false)
    {
        ArgumentNullException.ThrowIfNull(fingerprinter);
        ArgumentNullException.ThrowIfNull(rawFailingPrimaryKeys);

        var strategy = ResolveInitialStrategy(isPrimaryKeyPii, primaryKeyColumn);
        var locators = new List<IssueLocator>(Math.Min(MaxSampleLocators, 16));
        var seenFingerprints = new HashSet<string>(StringComparer.Ordinal);
        var wasDowngradedAtRuntime = false;

        foreach (var rawPk in rawFailingPrimaryKeys)
        {
            if (rawPk is null)
            {
                continue;
            }

            // Always inspect the incoming value shape before capping so late non-surrogate values
            // still trigger a full downgrade and scrub any previously buffered surrogate PKs.
            if (strategy == LocatorStrategy.SurrogatePkSample && !IsSafeSurrogatePkValue(rawPk, primaryKeyColumn))
            {
                strategy = LocatorStrategy.EphemeralPredicateOnly;
                wasDowngradedAtRuntime = true;
                foreach (var existing in locators)
                {
                    existing.SurrogatePkValue = null;
                }
            }

            if (locators.Count >= MaxSampleLocators)
            {
                continue;
            }

            var fingerprint = fingerprinter.ComputeRowFingerprint(
                dialect,
                schemaName,
                tableName,
                primaryKeyColumn,
                rawPk);

            if (!seenFingerprints.Add(fingerprint))
            {
                continue;
            }

            locators.Add(new IssueLocator
            {
                RowFingerprintHmac = fingerprint,
                SurrogatePkValue = strategy == LocatorStrategy.SurrogatePkSample ? rawPk : null
            });
        }

        if (strategy == LocatorStrategy.SurrogatePkSample && hasUninspectedNonSurrogatePk)
        {
            strategy = LocatorStrategy.EphemeralPredicateOnly;
            wasDowngradedAtRuntime = true;
            foreach (var existing in locators)
            {
                existing.SurrogatePkValue = null;
            }
        }

        return new GuardedLocatorBatch(strategy, locators, wasDowngradedAtRuntime);
    }

    private static bool IsCanonicalInt64(string value)
    {
        if (value == "0")
        {
            return true;
        }

        var span = value.AsSpan();
        var startIndex = span[0] == '-' ? 1 : 0;
        if (startIndex >= span.Length || span[startIndex] is < '1' or > '9')
        {
            return false;
        }

        for (var i = startIndex + 1; i < span.Length; i++)
        {
            if (span[i] is < '0' or > '9')
            {
                return false;
            }
        }

        return long.TryParse(span, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _);
    }

    private static List<string> TokenizeIdentifier(string identifier)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();

        void Flush()
        {
            if (current.Length > 0)
            {
                tokens.Add(current.ToString().ToLowerInvariant());
                current.Clear();
            }
        }

        for (var i = 0; i < identifier.Length; i++)
        {
            var ch = identifier[i];
            if (!char.IsAsciiLetterOrDigit(ch))
            {
                Flush();
                continue;
            }

            if (current.Length > 0)
            {
                var prev = identifier[i - 1];
                var nextIsLower = i + 1 < identifier.Length && char.IsAsciiLetterLower(identifier[i + 1]);
                var isCamelBoundary = char.IsAsciiLetterUpper(ch)
                    && (char.IsAsciiLetterLower(prev) || char.IsAsciiDigit(prev) || (char.IsAsciiLetterUpper(prev) && nextIsLower));
                var isDigitBoundary = char.IsAsciiDigit(ch) != char.IsAsciiDigit(prev);

                if (isCamelBoundary || isDigitBoundary)
                {
                    Flush();
                }
            }

            current.Append(ch);
        }

        Flush();
        return tokens;
    }
}

/// <summary>
/// Result returned by <see cref="PiiKeyGuard.BuildBoundedLocators"/>.
/// </summary>
public sealed record GuardedLocatorBatch(
    LocatorStrategy EffectiveStrategy,
    IReadOnlyList<IssueLocator> Locators,
    bool WasDowngradedAtRuntime);
