using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Domain.SystemEntities;

/// <summary>
/// Schema-agnostic validation configuration targeting an operational SQL table.
/// Never stores raw database connection strings or credentials in plaintext.
/// </summary>
public class ValidationConfiguration
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public DatabaseDialect Dialect { get; set; }
    public required string SourceIdentifier { get; set; }
    public string SchemaName { get; set; } = "public";
    public required string TableName { get; set; }
    public required string PrimaryKeyColumn { get; set; }
    public bool IsPrimaryKeyPii { get; set; }
    public required string RulesJson { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
