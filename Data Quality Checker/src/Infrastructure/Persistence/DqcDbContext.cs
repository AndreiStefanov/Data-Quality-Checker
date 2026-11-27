using DataQualityChecker.Domain.SystemEntities;
using Microsoft.EntityFrameworkCore;

namespace DataQualityChecker.Infrastructure.Persistence;

/// <summary>
/// Application metadata persistence context backed by embedded SQLite (WAL mode).
/// Strictly stores configuration, run metadata, aggregate issues, and capped zero-PII locators.
/// </summary>
public class DqcDbContext : DbContext
{
    public DqcDbContext(DbContextOptions<DqcDbContext> options) : base(options)
    {
    }

    public DbSet<ValidationConfiguration> ValidationConfigurations { get; set; }
    public DbSet<ValidationRunIdentifier> ValidationRuns { get; set; }
    public DbSet<FoundIssue> FoundIssues { get; set; }
    public DbSet<IssueLocator> IssueLocators { get; set; }
    public DbSet<Report> Reports { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<ValidationConfiguration>(entity =>
        {
            entity.HasKey(vc => vc.Id);
            entity.Property(vc => vc.Name).IsRequired().HasMaxLength(200);
            entity.Property(vc => vc.Dialect).HasConversion<string>().HasMaxLength(32);
            entity.Property(vc => vc.SourceIdentifier).IsRequired().HasMaxLength(256);
            entity.Property(vc => vc.SchemaName).IsRequired().HasMaxLength(128);
            entity.Property(vc => vc.TableName).IsRequired().HasMaxLength(256);
            entity.Property(vc => vc.PrimaryKeyColumn).IsRequired().HasMaxLength(256);
            entity.Property(vc => vc.RulesJson).IsRequired();
        });

        modelBuilder.Entity<ValidationRunIdentifier>(entity =>
        {
            entity.HasKey(vr => vr.Id);
            entity.Property(vr => vr.Dialect).HasConversion<string>().HasMaxLength(32);
            entity.Property(vr => vr.SchemaName).IsRequired().HasMaxLength(128);
            entity.Property(vr => vr.TableName).IsRequired().HasMaxLength(256);
            entity.Property(vr => vr.Status).HasConversion<string>().HasMaxLength(32);
            entity.HasIndex(vr => vr.ConfigurationId);
            entity.HasIndex(vr => vr.StartedAt);
            entity.HasOne<ValidationConfiguration>()
                .WithMany()
                .HasForeignKey(vr => vr.ConfigurationId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<FoundIssue>(entity =>
        {
            entity.HasKey(fi => fi.Id);
            entity.Property(fi => fi.RuleId).IsRequired().HasMaxLength(128);
            entity.Property(fi => fi.TableName).IsRequired().HasMaxLength(256);
            entity.Property(fi => fi.ColumnName).IsRequired().HasMaxLength(256);
            entity.Property(fi => fi.IssueType).HasConversion<string>().HasMaxLength(64);
            entity.Property(fi => fi.DiagnosticCode).HasConversion<string>().HasMaxLength(64);
            entity.Property(fi => fi.Severity).HasConversion<string>().HasMaxLength(32);
            entity.Property(fi => fi.ExecutionMode).HasConversion<string>().HasMaxLength(64);
            entity.Property(fi => fi.LocatorStrategy).HasConversion<string>().HasMaxLength(64);
            entity.Property(fi => fi.RuleDefinitionJson).IsRequired();
            entity.Property(fi => fi.Description).IsRequired().HasMaxLength(1000);
            entity.HasIndex(fi => fi.ValidationRunId);
            entity.HasOne<ValidationRunIdentifier>()
                .WithMany()
                .HasForeignKey(fi => fi.ValidationRunId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.HasMany(fi => fi.Locators)
                .WithOne()
                .HasForeignKey(l => l.FoundIssueId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IssueLocator>(entity =>
        {
            entity.HasKey(l => l.Id);
            entity.Property(l => l.RowFingerprintHmac).IsRequired().HasMaxLength(64);
            entity.Property(l => l.SurrogatePkValue).IsRequired(false).HasMaxLength(128);
            entity.HasIndex(l => new { l.FoundIssueId, l.RowFingerprintHmac }).IsUnique();
        });

        modelBuilder.Entity<Report>(entity =>
        {
            entity.HasKey(r => r.Id);
            entity.Property(r => r.Summary).IsRequired();
            entity.HasIndex(r => r.ValidationRunId);
            entity.HasOne<ValidationRunIdentifier>()
                .WithMany()
                .HasForeignKey(r => r.ValidationRunId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
