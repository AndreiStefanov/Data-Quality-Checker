using System.Globalization;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Infrastructure.Persistence;

public sealed class SqliteWalPersistenceTests
{
    [Fact]
    public async Task EmbeddedSqlite_AppliesInitialMigrationAndInitializesInWalMode()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "dqc-wal-tests", Guid.NewGuid().ToString("N"));
        var dbPath = Path.Combine(tempDir, "App_Data", "dqc.db");
        var connectionString = $"Data Source={dbPath}";

        try
        {
            SqliteDatabaseSetup.EnsureDirectoryExists(connectionString);

            var interceptor = new SqlitePragmaConnectionInterceptor();
            var options = new DbContextOptionsBuilder<DqcDbContext>()
                .UseSqlite(connectionString)
                .AddInterceptors(interceptor)
                .Options;

            var ct = TestContext.Current.CancellationToken;
            await using var db = new DqcDbContext(options);
            await db.Database.MigrateAsync(ct);

            var conn = db.Database.GetDbConnection();
            await conn.OpenAsync(ct);

            await using var walCmd = conn.CreateCommand();
            walCmd.CommandText = "PRAGMA journal_mode;";
            var journalMode = (await walCmd.ExecuteScalarAsync(ct))?.ToString();
            journalMode.ShouldBe("wal", StringCompareShould.IgnoreCase);

            await using var fkCmd = conn.CreateCommand();
            fkCmd.CommandText = "PRAGMA foreign_keys;";
            var fkEnabled = Convert.ToInt32(await fkCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            fkEnabled.ShouldBe(1);

            var config = new ValidationConfiguration
            {
                Name = "Customers Smoke Check",
                Dialect = DatabaseDialect.PostgreSql,
                SourceIdentifier = "DQC_PG_CONN",
                SchemaName = "public",
                TableName = "customers",
                PrimaryKeyColumn = "id",
                IsPrimaryKeyPii = false,
                RulesJson = "[{\"id\":\"r1\",\"type\":\"NotNullOrEmpty\",\"column\":\"email\"}]"
            };
            var run = new ValidationRunIdentifier
            {
                ConfigurationId = config.Id,
                Dialect = DatabaseDialect.PostgreSql,
                SchemaName = "public",
                TableName = "customers",
                Status = ValidationRunStatus.Completed,
                TotalRecords = 100
            };

            var fingerprinter = new HmacFingerprinter("dqc-unit-test-hmac-secret-key-32b");
            var batch = PiiKeyGuard.BuildBoundedLocators(
                fingerprinter,
                DatabaseDialect.PostgreSql,
                "public",
                "customers",
                "id",
                isPrimaryKeyPii: false,
                ["1", "2"]);

            var issue = new FoundIssue
            {
                ValidationRunId = run.Id,
                RuleId = "r1",
                TableName = "customers",
                ColumnName = "email",
                IssueType = IssueType.Completeness,
                DiagnosticCode = DiagnosticCode.NullOrEmpty,
                Severity = Severity.High,
                ExecutionMode = RuleExecutionMode.ScalarSinglePass,
                TotalRows = 100,
                FailedCount = 2,
                LocatorStrategy = batch.EffectiveStrategy,
                RuleDefinitionJson = "{\"rule\":\"NotNullOrEmpty\",\"column\":\"email\"}",
                Description = "2 records missing email",
                Locators = [.. batch.Locators]
            };

            db.ValidationConfigurations.Add(config);
            db.ValidationRuns.Add(run);
            db.FoundIssues.Add(issue);
            await db.SaveChangesAsync(ct);

            var savedLocators = await db.IssueLocators.CountAsync(ct);
            savedLocators.ShouldBe(2);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
