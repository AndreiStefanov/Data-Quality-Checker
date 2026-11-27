using DataQualityChecker.Domain.SystemEntities;
using Microsoft.EntityFrameworkCore;

namespace DataQualityChecker.Infrastructure.Persistence;

/// <summary>
/// Application metadata persistence context (SQLite migration happens in Task 3).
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

        modelBuilder.Entity<ValidationRunIdentifier>()
            .HasOne<ValidationConfiguration>()
            .WithMany()
            .HasForeignKey(vr => vr.ConfigurationId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<FoundIssue>()
            .HasOne<ValidationRunIdentifier>()
            .WithMany()
            .HasForeignKey(fi => fi.ValidationRunId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<FoundIssue>()
            .HasMany(fi => fi.Locators)
            .WithOne()
            .HasForeignKey(l => l.FoundIssueId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<Report>()
            .HasOne<ValidationRunIdentifier>()
            .WithMany()
            .HasForeignKey(r => r.ValidationRunId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
