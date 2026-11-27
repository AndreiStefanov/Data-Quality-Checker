using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Domain.SystemEntities;

/// <summary>
/// Rule-level data quality failure summary. Strictly omits raw failing cell values (zero ActualValue PII).
/// </summary>
public class FoundIssue
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ValidationRunId { get; set; }
    public required string RuleId { get; set; }
    public required string TableName { get; set; }
    public required string ColumnName { get; set; }
    public IssueType IssueType { get; set; }
    public DiagnosticCode DiagnosticCode { get; set; }
    public Severity Severity { get; set; }
    public RuleExecutionMode ExecutionMode { get; set; }
    public long TotalRows { get; set; }
    public long FailedCount { get; set; }
    public LocatorStrategy LocatorStrategy { get; set; }
    public required string RuleDefinitionJson { get; set; }
    public required string Description { get; set; }
    public ICollection<IssueLocator> Locators { get; set; } = new List<IssueLocator>();
}
