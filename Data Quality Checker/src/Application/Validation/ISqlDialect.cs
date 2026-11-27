using System.Data.Common;
using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Database-engine abstraction for safe identifier quoting, read-only sessions,
/// single-pass scalar SQL compilation, and relational/aggregate pushdown queries.
/// </summary>
public interface ISqlDialect
{
    DatabaseDialect Dialect { get; }

    int DefaultCommandTimeoutSeconds { get; }

    string QuoteIdentifier(string identifier);

    void ValidateConnectionString(string connectionString);

    string FormatTableName(string? schemaName, string tableName);

    string BuildNotNullOrEmptyPredicate(string columnName);

    string BuildScalarBatchSelectSql(
        string? schemaName,
        string tableName,
        IReadOnlyList<CompiledScalarCheck> checks);

    string BuildSampleFailingPrimaryKeysSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string failurePredicateSql,
        int limit);

    string BuildScalarNonSurrogatePkProbeSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string failurePredicateSql);

    string BuildUniqueCountSql(string? schemaName, string tableName, string columnName);

    string BuildUniqueSamplePrimaryKeysSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string columnName,
        int limit);

    string BuildUniqueNonSurrogatePkProbeSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string columnName);

    string BuildPreviewByPrimaryKeysSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn);

    Task<(string Sql, object Parameters)> PreparePreviewByPrimaryKeysAsync(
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

    string BuildPreviewByScalarPredicateSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string failurePredicateSql);

    string BuildPreviewUniqueDuplicatesSql(
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        string columnName);

    Task<DbConnection> OpenReadOnlyConnectionAsync(
        string connectionString,
        CancellationToken cancellationToken = default);

    Task<DbTransaction?> BeginReadOnlyTransactionAsync(
        DbConnection connection,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Compiled scalar predicate fragment paired with its result column alias.
/// </summary>
public sealed record CompiledScalarCheck(
    string RuleId,
    string ResultAlias,
    string FailurePredicateSql);
