namespace DataQualityChecker.Domain.Enums;

/// <summary>
/// Core data quality dimensions evaluated across target tables.
/// </summary>
public enum IssueType
{
    Completeness,
    Duplication,
    Timeliness,
    Accuracy,
    Consistency,
    Validity,
    Uniqueness,
    Integrity
}
