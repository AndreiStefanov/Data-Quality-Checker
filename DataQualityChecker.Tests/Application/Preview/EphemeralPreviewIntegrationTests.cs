using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Infrastructure.Dialects;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Preview;

public sealed class EphemeralPreviewIntegrationTests : IAsyncLifetime
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "dqc-preview-tests", Guid.NewGuid().ToString("N"));
    private readonly HmacFingerprinter _fingerprinter = new("dqc-unit-test-hmac-secret-key-32b");
    private string _stateDbPath = string.Empty;
    private string _stateConnStr = string.Empty;
    private string _targetDbPath = string.Empty;
    private string _targetConnStr = string.Empty;
    private readonly List<string> _readOnlyFiles = [];

    public async ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        _stateDbPath = Path.Combine(_tempDir, "state", "dqc_state.db");
        Directory.CreateDirectory(Path.GetDirectoryName(_stateDbPath)!);
        _stateConnStr = $"Data Source={_stateDbPath}";

        _targetDbPath = Path.Combine(_tempDir, "target.db");
        _targetConnStr = $"Data Source={_targetDbPath}";

        await using var conn = new SqliteConnection(_targetConnStr);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE uuid_lower_d (
                id TEXT PRIMARY KEY,
                email TEXT NULL
            );
            INSERT INTO uuid_lower_d (id, email) VALUES
                ('550e8400-e29b-41d4-a716-446655440000', NULL),
                ('550e8400-e29b-41d4-a716-446655440099', 'ok@acme.com');

            CREATE TABLE uuid_upper_d (
                id TEXT PRIMARY KEY,
                email TEXT NULL
            );
            INSERT INTO uuid_upper_d (id, email) VALUES
                ('550E8400-E29B-41D4-A716-446655440001', NULL);

            CREATE TABLE uuid_n (
                id TEXT PRIMARY KEY,
                email TEXT NULL
            );
            INSERT INTO uuid_n (id, email) VALUES
                ('550e8400e29b41d4a716446655440002', NULL);

            CREATE TABLE text_digit_pks (
                id TEXT PRIMARY KEY,
                email TEXT NULL
            );
            INSERT INTO text_digit_pks (id, email) VALUES
                ('1001', NULL),
                ('1002', 'valid@acme.com');

            CREATE TABLE typeless_pks (
                id PRIMARY KEY,
                email TEXT NULL
            );
            INSERT INTO typeless_pks (id, email) VALUES
                (42, NULL),
                ('1002', NULL);

            CREATE TABLE members (
                member_code TEXT PRIMARY KEY,
                email TEXT NULL
            );
            INSERT INTO members (member_code, email) VALUES
                ('0850101123456', NULL),
                ('42', NULL);
            """;
        await cmd.ExecuteNonQueryAsync();
    }

    public ValueTask DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        foreach (var file in _readOnlyFiles)
        {
            if (File.Exists(file))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }
        }

        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }

        return ValueTask.CompletedTask;
    }

    [Theory]
    [InlineData("uuid_lower_d", "550e8400-e29b-41d4-a716-446655440000")]
    [InlineData("uuid_upper_d", "550E8400-E29B-41D4-A716-446655440001")]
    [InlineData("uuid_n", "550e8400e29b41d4a716446655440002")]
    [InlineData("text_digit_pks", "1001")]
    public async Task SurrogatePkSamplePreview_ReturnsRowsForUuidAndTextDigitPrimaryKeys(
        string tableName,
        string expectedPk)
    {
        var ct = TestContext.Current.CancellationToken;
        var (orchestrator, previewService, db) = await CreateServicesAsync(ct);
        await using var _ = db;

        var summary = await orchestrator.RunScanAsync(
            new ScanExecutionRequest(
                $"Preview-{tableName}",
                DatabaseDialect.Sqlite,
                "ephemeral:header",
                _targetConnStr,
                "main",
                tableName,
                "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: ["email"],
                UniqueColumns: []),
            ct);

        summary.Issues.Count.ShouldBe(1);
        var issue = summary.Issues[0];
        issue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var preview = await previewService.PreviewAsync(
            new IssuePreviewRequest(summary.RunId, issue.IssueId, _targetConnStr, null, Unmask: false),
            ct);

        preview.StrategyUsed.ShouldBe(LocatorStrategy.SurrogatePkSample);
        preview.Rows.Count.ShouldBe(1);
        preview.Rows[0]["id"].ShouldBe(expectedPk);
    }

    [Fact]
    public async Task SurrogatePkSamplePreview_ReturnsBothIntAndTextRowsForTypelessSqlitePrimaryKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var (orchestrator, previewService, db) = await CreateServicesAsync(ct);
        await using var _ = db;

        var summary = await orchestrator.RunScanAsync(
            new ScanExecutionRequest(
                "Preview-typeless",
                DatabaseDialect.Sqlite,
                "ephemeral:header",
                _targetConnStr,
                "main",
                "typeless_pks",
                "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: ["email"],
                UniqueColumns: []),
            ct);

        summary.Issues.Count.ShouldBe(1);
        summary.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var preview = await previewService.PreviewAsync(
            new IssuePreviewRequest(summary.RunId, summary.Issues[0].IssueId, _targetConnStr, null, Unmask: false),
            ct);

        preview.Rows.Count.ShouldBe(2);
        var returnedIds = preview.Rows.Select(r => Convert.ToString(r["id"])).OrderBy(x => x).ToArray();
        returnedIds.ShouldBe(["1002", "42"]);
    }

    [Fact]
    public async Task RuntimeDowngradedEphemeralPredicatePreview_MasksAllPrimaryKeyValuesIncludingShortIntegers()
    {
        var ct = TestContext.Current.CancellationToken;
        var (orchestrator, previewService, db) = await CreateServicesAsync(ct);
        await using var _ = db;

        var summary = await orchestrator.RunScanAsync(
            new ScanExecutionRequest(
                "Members-Downgrade",
                DatabaseDialect.Sqlite,
                "ephemeral:header",
                _targetConnStr,
                "main",
                "members",
                "member_code",
                IsPrimaryKeyPii: false,
                NotNullColumns: ["email"],
                UniqueColumns: []),
            ct);

        summary.Issues.Count.ShouldBe(1);
        var issue = summary.Issues[0];
        issue.LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);

        var maskedPreview = await previewService.PreviewAsync(
            new IssuePreviewRequest(summary.RunId, issue.IssueId, _targetConnStr, null, Unmask: false),
            ct);

        maskedPreview.StrategyUsed.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        maskedPreview.Masked.ShouldBeTrue();
        maskedPreview.Rows.Count.ShouldBe(2);
        var maskedPks = maskedPreview.Rows.Select(r => r["member_code"]?.ToString()).ToArray();
        maskedPks.ShouldNotContain("0850101123456");
        maskedPks.ShouldNotContain("42");

        var unmaskedPreview = await previewService.PreviewAsync(
            new IssuePreviewRequest(summary.RunId, issue.IssueId, _targetConnStr, null, Unmask: true),
            ct);

        var unmaskedPks = unmaskedPreview.Rows.Select(r => r["member_code"]?.ToString()).OrderBy(x => x).ToArray();
        unmaskedPks.ShouldBe(["0850101123456", "42"]);
    }

    [Fact]
    public async Task SqliteTargetDialect_EnforcesReadOnlyOpenMode_AndRejectsInternalStateDatabases()
    {
        var ct = TestContext.Current.CancellationToken;

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:DefaultConnection"] = _stateConnStr,
                ["Dqc:InternalStateConnectionString"] = _stateConnStr
            })
            .Build();

        var dialect = new SqliteTargetDialect(config);

        // 1. Nonexistent database fails without creating an empty file on disk.
        var nonexistentPath = Path.Combine(_tempDir, "injected.db");
        await Should.ThrowAsync<SqliteException>(
            () => dialect.OpenReadOnlyConnectionAsync($"Data Source={nonexistentPath}", ct));
        File.Exists(nonexistentPath).ShouldBeFalse();

        // 2. Read-only target .db file opens and scans cleanly.
        var roDbPath = Path.Combine(_tempDir, "readonly_target.db");
        await using (var setupConn = new SqliteConnection($"Data Source={roDbPath}"))
        {
            await setupConn.OpenAsync(ct);
            await using var cmd = setupConn.CreateCommand();
            cmd.CommandText = "CREATE TABLE items (id INTEGER PRIMARY KEY, code TEXT NULL); INSERT INTO items VALUES (1, NULL);";
            await cmd.ExecuteNonQueryAsync(ct);
        }
        SqliteConnection.ClearAllPools();
        File.SetAttributes(roDbPath, FileAttributes.ReadOnly);
        _readOnlyFiles.Add(roDbPath);

        var dialectFactory = new SqlDialectFactory([new PostgresDialect(), dialect]);
        var scalarExecutor = new ScalarBatchExecutor(dialectFactory, new ScalarRuleCompiler());
        var roResult = await scalarExecutor.ExecuteAsync(
            new ValidationTarget(Guid.NewGuid(), DatabaseDialect.Sqlite, $"Data Source={roDbPath}", "main", "items", "id", false),
            [new NotNullOrEmptyRule("r1", "code")],
            _fingerprinter,
            ct);
        roResult.TotalRows.ShouldBe(1);
        roResult.Issues.Count.ShouldBe(1);

        // 3. Internal state DB paths (default App_Data/dqc.db, configured path, file: URI, and -wal sidecar) are rejected.
        string[] blockedConnections =
        [
            "Data Source=App_Data/dqc.db",
            $"Data Source={Path.GetFullPath(Path.Combine("App_Data", "dqc.db"))}",
            $"Data Source=file:{Path.GetFullPath(Path.Combine("App_Data", "dqc.db"))}",
            $"Data Source={new Uri(Path.GetFullPath(Path.Combine("App_Data", "dqc.db"))).AbsoluteUri}",
            _stateConnStr,
            $"Data Source=file:{_stateDbPath}?mode=ro",
            $"Data Source={_stateDbPath}-wal"
        ];

        foreach (var blocked in blockedConnections)
        {
            await Should.ThrowAsync<InvalidOperationException>(
                () => dialect.OpenReadOnlyConnectionAsync(blocked, ct));
        }
    }

    private async Task<(ScanOrchestrator Orchestrator, EphemeralReadThroughService PreviewService, DqcDbContext Db)> CreateServicesAsync(
        CancellationToken ct)
    {
        var options = new DbContextOptionsBuilder<DqcDbContext>()
            .UseSqlite(_stateConnStr)
            .AddInterceptors(new SqlitePragmaConnectionInterceptor())
            .Options;

        var db = new DqcDbContext(options);
        await db.Database.MigrateAsync(ct);

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:DefaultConnection"] = _stateConnStr
            })
            .Build();

        var dialectFactory = new SqlDialectFactory([new PostgresDialect(), new SqliteTargetDialect(config)]);
        var orchestrator = new ScanOrchestrator(
            db,
            new ScalarBatchExecutor(dialectFactory, new ScalarRuleCompiler()),
            new RelationalRuleExecutor(dialectFactory),
            _fingerprinter);

        var previewService = new EphemeralReadThroughService(
            db,
            dialectFactory,
            Options.Create(new SecurityOptions { DisableLivePreview = false }));

        return (orchestrator, previewService, db);
    }
}
