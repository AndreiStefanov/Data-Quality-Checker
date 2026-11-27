namespace DataQualityChecker.Domain.Enums;

/// <summary>
/// Distinguishes single-pass scalar checks from set-based relational/aggregate queries.
/// </summary>
public enum RuleExecutionMode
{
    ScalarSinglePass,
    RelationalAggregate
}
