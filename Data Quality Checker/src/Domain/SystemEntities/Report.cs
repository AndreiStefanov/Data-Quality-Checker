namespace DataQualityChecker.Domain.SystemEntities;

/// <summary>
/// Metadata record for a generated validation run summary report.
/// </summary>
public class Report
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ValidationRunId { get; set; }
    public DateTime GeneratedAt { get; set; } = DateTime.UtcNow;
    public required string Summary { get; set; }
}
