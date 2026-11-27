using System.Text.Json;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Aggregate result produced by a scalar or relational rule execution batch.
/// </summary>
public sealed record RuleBatchResult(long TotalRows, IReadOnlyList<FoundIssue> Issues);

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
        var effectiveSchema = string.IsNullOrWhiteSpace(target.SchemaName)
            ? (target.Dialect == DatabaseDialect.Sqlite ? "main" : "public")
            : target.SchemaName;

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
