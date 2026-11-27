using System.Data.Common;
using System.Text;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;

namespace DataQualityChecker.Infrastructure.Dialects;

/// <summary>
/// Shared ANSI double-quote SQL builder logic for engines using double-quoted identifiers
/// and standard LIMIT/CTE syntax (PostgreSQL and SQLite).
/// </summary>
public abstract class AnsiSqlDialectBase : ISqlDialect
{
    public const int StandardCommandTimeoutSeconds = 30;

    public abstract DatabaseDialect Dialect { get; }

    public virtual int DefaultCommandTimeoutSeconds => StandardCommandTimeoutSeconds;

    public virtual string QuoteIdentifier(string identifier)
    {
        var validated = SqlIdentifierValidator.ValidateIdentifier(identifier, nameof(identifier));
        return $"\"{validated}\"";
    }

    public abstract void ValidateConnectionString(string connectionString);

    public abstract string FormatTableName(string? schemaName, string tableName);

    public abstract string BuildNotNullOrEmptyPredicate(string columnName);

    public string BuildScalarBatchSelectSql(
        string? schemaName,
        string tableName,
        IReadOnlyList<CompiledScalarCheck> checks)
    {
        ArgumentNullException.ThrowIfNull(checks);
        if (checks.Count == 0)
        {
            throw new ArgumentException("At least one compiled scalar check is required.", nameof(checks));
        }

        var formattedTable = FormatTableName(schemaName, tableName);
        var sb = new StringBuilder();
        sb.AppendLine("SELECT");
        sb.Append("    COUNT(*) AS \"TotalRows\"");

        foreach (var check in checks)
        {
            var safeAlias = SqlIdentifierValidator.ValidateAlias(check.ResultAlias, nameof(checks));
            if (string.IsNullOrWhiteSpace(check.FailurePredicateSql))
            {
                throw new ArgumentException("FailurePredicateSql cannot be empty.", nameof(checks));
            }

            sb.AppendLine(",");
            sb.Append($"    COALESCE(SUM(CASE WHEN {check.FailurePredicateSql} THEN 1 ELSE 0 END), 0) AS \"{safeAlias}\"");
        }

        sb.AppendLine();
        sb.Append($"FROM {formattedTable};");
        return sb.ToString();
    }

    public string BuildSampleFailingPrimaryKeysSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string failurePredicateSql,
        int limit)
    {
        ValidateSampleLimit(limit);
        if (string.IsNullOrWhiteSpace(failurePredicateSql))
        {
            throw new ArgumentException("Failure predicate SQL cannot be empty.", nameof(failurePredicateSql));
        }

        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);

        return $"""
            SELECT CAST(q.{quotedPk} AS TEXT) AS "PkValue"
            FROM (
                SELECT DISTINCT {quotedPk}
                FROM {formattedTable}
                WHERE {quotedPk} IS NOT NULL
                  AND {failurePredicateSql}
                ORDER BY {quotedPk} ASC
                LIMIT @Limit
            ) AS q
            ORDER BY q.{quotedPk} ASC;
            """;
    }

    public string BuildScalarNonSurrogatePkProbeSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string failurePredicateSql)
    {
        if (string.IsNullOrWhiteSpace(failurePredicateSql))
        {
            throw new ArgumentException("Failure predicate SQL cannot be empty.", nameof(failurePredicateSql));
        }

        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var nonSurrogatePredicate = BuildNonSurrogatePrimaryKeyPredicate(quotedPk, primaryKeyColumn);

        return $"""
            SELECT 1
            FROM {formattedTable}
            WHERE {failurePredicateSql}
              AND ({quotedPk} IS NULL OR {nonSurrogatePredicate})
            LIMIT 1;
            """;
    }

    public string BuildUniqueCountSql(string? schemaName, string tableName, string columnName)
    {
        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedCol = QuoteIdentifier(columnName);

        // WHERE col IS NOT NULL ensures NULL values are never flagged as duplicate keys.
        return $"""
            WITH duplicate_groups AS (
                SELECT {quotedCol} AS dup_key, COUNT(*) AS group_count
                FROM {formattedTable}
                WHERE {quotedCol} IS NOT NULL
                GROUP BY {quotedCol}
                HAVING COUNT(*) > 1
            )
            SELECT
                (SELECT COUNT(*) FROM {formattedTable}) AS "TotalRows",
                COALESCE(SUM(group_count), 0) AS "FailedCount"
            FROM duplicate_groups;
            """;
    }

    public string BuildUniqueSamplePrimaryKeysSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string columnName,
        int limit)
    {
        ValidateSampleLimit(limit);

        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var quotedCol = QuoteIdentifier(columnName);

        return $"""
            SELECT CAST(q.{quotedPk} AS TEXT) AS "PkValue"
            FROM (
                SELECT DISTINCT t.{quotedPk}
                FROM {formattedTable} AS t
                INNER JOIN (
                    SELECT {quotedCol} AS dup_key
                    FROM {formattedTable}
                    WHERE {quotedCol} IS NOT NULL
                    GROUP BY {quotedCol}
                    HAVING COUNT(*) > 1
                    ORDER BY {quotedCol} ASC
                    LIMIT @Limit
                ) AS d ON t.{quotedCol} = d.dup_key
                WHERE t.{quotedPk} IS NOT NULL
                ORDER BY t.{quotedPk} ASC
                LIMIT @Limit
            ) AS q
            ORDER BY q.{quotedPk} ASC;
            """;
    }

    public string BuildUniqueNonSurrogatePkProbeSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string columnName)
    {
        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var quotedCol = QuoteIdentifier(columnName);
        var nonSurrogatePredicate = BuildNonSurrogatePrimaryKeyPredicate($"t.{quotedPk}", primaryKeyColumn);

        // No LIMIT inside the duplicate-groups subquery so non-surrogate PKs in later duplicate groups are still detected.
        return $"""
            SELECT 1
            FROM {formattedTable} AS t
            INNER JOIN (
                SELECT {quotedCol} AS dup_key
                FROM {formattedTable}
                WHERE {quotedCol} IS NOT NULL
                GROUP BY {quotedCol}
                HAVING COUNT(*) > 1
            ) AS d ON t.{quotedCol} = d.dup_key
            WHERE (t.{quotedPk} IS NULL OR {nonSurrogatePredicate})
            LIMIT 1;
            """;
    }

    protected abstract string BuildNonSurrogatePrimaryKeyPredicate(
        string qualifiedQuotedPkExpr,
        string primaryKeyColumn);

    public string BuildPreviewByPrimaryKeysSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn)
    {
        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);

        return $"""
            SELECT *
            FROM {formattedTable}
            WHERE {quotedPk} IN @PrimaryKeys
            ORDER BY {quotedPk} ASC
            LIMIT @Limit;
            """;
    }

    public abstract Task<(string Sql, object Parameters)> PreparePreviewByPrimaryKeysAsync(
        DbConnection connection,
        DbTransaction? transaction,
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        IReadOnlyList<string> samplePks,
        int limit,
        int commandTimeoutSeconds,
        string? additionalFailurePredicateSql = null,
        string? uniqueColumnName = null,
        CancellationToken cancellationToken = default);

    protected static string BuildFilteredPreviewByPrimaryKeysSql(
        string formattedTable,
        string quotedPk,
        string pkFilterExpression,
        string? additionalFailurePredicateSql,
        string? quotedUniqueColumn)
    {
        var whereBuilder = new StringBuilder(pkFilterExpression);
        if (!string.IsNullOrWhiteSpace(additionalFailurePredicateSql))
        {
            whereBuilder.AppendLine();
            whereBuilder.Append($"  AND {additionalFailurePredicateSql}");
        }

        if (!string.IsNullOrWhiteSpace(quotedUniqueColumn))
        {
            whereBuilder.AppendLine();
            whereBuilder.Append($"  AND {quotedUniqueColumn} IN (SELECT {quotedUniqueColumn} FROM {formattedTable} WHERE {quotedUniqueColumn} IS NOT NULL GROUP BY {quotedUniqueColumn} HAVING COUNT(*) > 1)");
        }

        var orderBy = string.IsNullOrWhiteSpace(quotedUniqueColumn)
            ? $"{quotedPk} ASC"
            : $"{quotedUniqueColumn} ASC, {quotedPk} ASC";

        return $"""
            SELECT *
            FROM {formattedTable}
            WHERE {whereBuilder}
            ORDER BY {orderBy}
            LIMIT @Limit;
            """;
    }

    public string BuildPreviewByScalarPredicateSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string failurePredicateSql)
    {
        if (string.IsNullOrWhiteSpace(failurePredicateSql))
        {
            throw new ArgumentException("Failure predicate SQL cannot be empty.", nameof(failurePredicateSql));
        }

        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);

        return $"""
            SELECT *
            FROM {formattedTable}
            WHERE {failurePredicateSql}
            ORDER BY {quotedPk} ASC
            LIMIT @Limit;
            """;
    }

    public string BuildPreviewUniqueDuplicatesSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string columnName)
    {
        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var quotedCol = QuoteIdentifier(columnName);

        return $"""
            SELECT t.*
            FROM {formattedTable} AS t
            INNER JOIN (
                SELECT {quotedCol} AS dup_key
                FROM {formattedTable}
                WHERE {quotedCol} IS NOT NULL
                GROUP BY {quotedCol}
                HAVING COUNT(*) > 1
                ORDER BY {quotedCol} ASC
                LIMIT @Limit
            ) AS d ON t.{quotedCol} = d.dup_key
            ORDER BY t.{quotedCol} ASC, t.{quotedPk} ASC
            LIMIT @Limit;
            """;
    }

    public abstract Task<DbConnection> OpenReadOnlyConnectionAsync(
        string connectionString,
        CancellationToken cancellationToken = default);

    public abstract Task<DbTransaction?> BeginReadOnlyTransactionAsync(
        DbConnection connection,
        CancellationToken cancellationToken = default);

    protected static void ValidateSampleLimit(int limit)
    {
        if (limit < 1 || limit > PiiKeyGuard.MaxSampleLocators)
        {
            throw new ArgumentOutOfRangeException(
                nameof(limit),
                limit,
                $"Sample limit must be between 1 and {PiiKeyGuard.MaxSampleLocators}.");
        }
    }
}
