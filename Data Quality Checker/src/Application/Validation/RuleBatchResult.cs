using System.Data.Common;
using System.Text.Json;
using Dapper;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Aggregate result produced by a scalar or relational rule execution batch.
/// </summary>
public sealed record RuleBatchResult(long TotalRows, IReadOnlyList<FoundIssue> Issues);

internal static class RuleExecutionHelper
{
    public static async Task<RuleBatchResult> ExecuteInScopedSnapshotAsync(
        ISqlDialectFactory dialectFactory,
        ValidationTarget target,
        Func<DbConnection, DbTransaction?, CancellationToken, Task<RuleBatchResult>> execute,
        CancellationToken cancellationToken)
    {
        var dialect = dialectFactory.GetDialect(target.Dialect);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(dialect.DefaultCommandTimeoutSeconds));
        var linkedCt = timeoutCts.Token;

        try
        {
            await using var connection = await dialect.OpenReadOnlyConnectionAsync(target.ConnectionString, linkedCt);
            await using var transaction = await dialect.BeginReadOnlyTransactionAsync(connection, linkedCt);

            return await execute(connection, transaction, linkedCt);
        }
        catch (OperationCanceledException oce) when (timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Target database scan exceeded the {dialect.DefaultCommandTimeoutSeconds}s timeout.",
                oce);
        }
    }

    public static async Task<bool> HasUninspectedNonSurrogatePkAsync(
        ValidationTarget target,
        IReadOnlyList<string> samplePks,
        long failedCount,
        ISqlDialect dialect,
        DbConnection connection,
        DbTransaction? transaction,
        Func<string> buildProbeSql,
        CancellationToken cancellationToken)
    {
        if (PiiKeyGuard.ResolveInitialStrategy(target.IsPrimaryKeyPii, target.PrimaryKeyColumn) != LocatorStrategy.SurrogatePkSample)
        {
            return false;
        }

        if (samplePks.Count == 0)
        {
            return true;
        }

        if (samplePks.Count >= failedCount
            || !samplePks.All(pk => PiiKeyGuard.IsSafeSurrogatePkValue(pk, target.PrimaryKeyColumn)))
        {
            return false;
        }

        var probeHit = await connection.QueryFirstOrDefaultAsync<int?>(
            new CommandDefinition(
                buildProbeSql(),
                transaction: transaction,
                commandTimeout: dialect.DefaultCommandTimeoutSeconds,
                cancellationToken: cancellationToken));

        return probeHit.HasValue;
    }
}

internal static class RuleIssueFactory
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web);

    public static FoundIssue CreateIssue(
        ValidationTarget target,
        ValidationRuleDefinition rule,
        HmacFingerprinter fingerprinter,
        long totalRows,
        long failedCount,
        IEnumerable<string> failingPrimaryKeys,
        string? failurePredicateSql = null,
        bool hasUninspectedNonSurrogatePk = false)
    {
        var effectiveSchema = HmacFingerprinter.ResolveEffectiveSchema(target.Dialect, target.SchemaName);

        var locatorBatch = PiiKeyGuard.BuildBoundedLocators(
            fingerprinter,
            target.Dialect,
            effectiveSchema,
            target.TableName,
            target.PrimaryKeyColumn,
            target.IsPrimaryKeyPii,
            failingPrimaryKeys,
            hasUninspectedNonSurrogatePk);

        var ruleMetadataJson = JsonSerializer.Serialize(
            new
            {
                ruleId = rule.RuleId,
                ruleType = rule.GetType().Name,
                columnName = rule.ColumnName,
                issueType = rule.IssueType.ToString(),
                diagnosticCode = rule.DiagnosticCode.ToString(),
                severity = rule.Severity.ToString(),
                executionMode = rule.ExecutionMode.ToString(),
                predicateSql = failurePredicateSql
            },
            SerializerOptions);

        var description = string.IsNullOrWhiteSpace(rule.Description)
            ? BuildDefaultDescription(rule, totalRows, failedCount)
            : rule.Description;

        var issue = new FoundIssue
        {
            ValidationRunId = target.ValidationRunId,
            RuleId = rule.RuleId,
            TableName = target.TableName,
            ColumnName = rule.ColumnName,
            IssueType = rule.IssueType,
            DiagnosticCode = rule.DiagnosticCode,
            Severity = rule.Severity,
            ExecutionMode = rule.ExecutionMode,
            TotalRows = totalRows,
            FailedCount = failedCount,
            LocatorStrategy = locatorBatch.EffectiveStrategy,
            RuleDefinitionJson = ruleMetadataJson,
            Description = description
        };

        foreach (var locator in locatorBatch.Locators)
        {
            locator.FoundIssueId = issue.Id;
            issue.Locators.Add(locator);
        }

        return issue;
    }

    private static string BuildDefaultDescription(ValidationRuleDefinition rule, long totalRows, long failedCount) =>
        rule switch
        {
            NotNullOrEmptyRule => $"{failedCount} of {totalRows} rows failed completeness check on '{rule.ColumnName}'.",
            UniqueColumnRule => $"{failedCount} of {totalRows} rows contain duplicate non-null values in '{rule.ColumnName}'.",
            _ => $"{failedCount} of {totalRows} rows failed rule '{rule.RuleId}' on '{rule.ColumnName}'."
        };
}
