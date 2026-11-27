using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Target database table specification passed to rule executors.
/// </summary>
public sealed record ValidationTarget(
    Guid ValidationRunId,
    DatabaseDialect Dialect,
    string ConnectionString,
    string? SchemaName,
    string TableName,
    string PrimaryKeyColumn,
    bool IsPrimaryKeyPii);

/// <summary>
/// Base contract for declarative validation rules executed via SQL pushdown.
/// </summary>
public abstract record ValidationRuleDefinition(
    string RuleId,
    string ColumnName,
    Severity Severity,
    string? Description = null)
{
    public abstract IssueType IssueType { get; }
    public abstract DiagnosticCode DiagnosticCode { get; }
    public abstract RuleExecutionMode ExecutionMode { get; }
}

/// <summary>
/// Base marker for column-level checks eligible for single-pass SUM(CASE WHEN ...) compilation.
/// </summary>
public abstract record ScalarRuleDefinition(
    string RuleId,
    string ColumnName,
    Severity Severity,
    string? Description = null)
    : ValidationRuleDefinition(RuleId, ColumnName, Severity, Description)
{
    public sealed override RuleExecutionMode ExecutionMode => RuleExecutionMode.ScalarSinglePass;
}

/// <summary>
/// Completeness check detecting NULL, empty, or whitespace-only values.
/// </summary>
public sealed record NotNullOrEmptyRule(
    string RuleId,
    string ColumnName,
    Severity Severity = Severity.High,
    string? Description = null)
    : ScalarRuleDefinition(RuleId, ColumnName, Severity, Description)
{
    public override IssueType IssueType => IssueType.Completeness;
    public override DiagnosticCode DiagnosticCode => DiagnosticCode.NullOrEmpty;
}

/// <summary>
/// Base marker for set-based checks (GROUP BY HAVING, LEFT JOIN IS NULL) executed outside scalar batching.
/// </summary>
public abstract record RelationalRuleDefinition(
    string RuleId,
    string ColumnName,
    Severity Severity,
    string? Description = null)
    : ValidationRuleDefinition(RuleId, ColumnName, Severity, Description)
{
    public sealed override RuleExecutionMode ExecutionMode => RuleExecutionMode.RelationalAggregate;
}

/// <summary>
/// Uniqueness check detecting duplicate non-null column values via GROUP BY ... HAVING COUNT(*) > 1.
/// </summary>
public sealed record UniqueColumnRule(
    string RuleId,
    string ColumnName,
    Severity Severity = Severity.High,
    string? Description = null)
    : RelationalRuleDefinition(RuleId, ColumnName, Severity, Description)
{
    public override IssueType IssueType => IssueType.Uniqueness;
    public override DiagnosticCode DiagnosticCode => DiagnosticCode.DuplicateKey;
}
