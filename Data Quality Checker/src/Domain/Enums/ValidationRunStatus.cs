namespace DataQualityChecker.Domain.Enums;

/// <summary>
/// Execution status for a validation run.
/// </summary>
public enum ValidationRunStatus
{
    Pending,
    Running,
    Completed,
    Failed
}
