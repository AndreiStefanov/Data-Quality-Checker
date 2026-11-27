namespace DataQualityChecker.Domain.Enums;

/// <summary>
/// Non-identifying machine-readable diagnostic classifications for rule failures.
/// </summary>
public enum DiagnosticCode
{
    NullOrEmpty,
    DuplicateKey,
    InvalidFormat,
    OutOfRange,
    OrphanForeignKey,
    StaleRecord,
    CustomPredicateFailed
}
