namespace DataQualityChecker.Domain.SystemEntities;

/// <summary>
/// Capped, zero-PII row locator associated with a <see cref="FoundIssue"/> (max N = 100 per issue).
/// SurrogatePkValue is null whenever the primary key is flagged or heuristically classified as PII.
/// </summary>
public class IssueLocator
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid FoundIssueId { get; set; }
    public required string RowFingerprintHmac { get; set; }
    public string? SurrogatePkValue { get; set; }
}
