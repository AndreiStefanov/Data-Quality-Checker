using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Domain.SystemEntities;

/// <summary>
/// Tracks a single execution run of a validation configuration against a target table.
/// </summary>
public class ValidationRunIdentifier
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ConfigurationId { get; set; }
    public DatabaseDialect Dialect { get; set; }
    public required string SchemaName { get; set; }
    public required string TableName { get; set; }
    public DateTime StartedAt { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedAt { get; set; }
    public ValidationRunStatus Status { get; set; } = ValidationRunStatus.Running;
    public long TotalRecords { get; set; }
}
