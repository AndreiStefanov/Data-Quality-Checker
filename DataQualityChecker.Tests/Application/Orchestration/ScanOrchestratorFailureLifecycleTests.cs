using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Orchestration;

public sealed class ScanOrchestratorFailureLifecycleTests : IAsyncLifetime
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "dqc-orchestrator-tests", Guid.NewGuid().ToString("N"));
    private string _stateConnStr = string.Empty;

    public async ValueTask InitializeAsync()
    {
        var dbPath = Path.Combine(_tempDir, "App_Data", "dqc_state.db");
        _stateConnStr = $"Data Source={dbPath}";
        SqliteDatabaseSetup.EnsureDirectoryExists(_stateConnStr);

        await using var db = CreateDbContext();
        await db.Database.MigrateAsync();
    }

    public ValueTask DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task RunScanAsync_WhenCancelledDuringFinalSaveChanges_ClearsTrackerDeletesChildrenAndMarksRunFailed()
    {
        using var cts = new CancellationTokenSource();
        var sawAddedChildEntities = false;

        var interceptor = new SecondSaveFailureInterceptor(eventData =>
        {
            var entries = eventData.Context!.ChangeTracker.Entries().ToList();
            sawAddedChildEntities =
                entries.Any(e => e.Entity is FoundIssue && e.State == EntityState.Added)
                && entries.Any(e => e.Entity is IssueLocator && e.State == EntityState.Added)
                && entries.Any(e => e.Entity is Report && e.State == EntityState.Added);

            cts.Cancel();
            throw new OperationCanceledException(cts.Token);
        });

        await using var db = CreateDbContext(interceptor);
        var orchestrator = new ScanOrchestrator(
            db,
            new StubScalarBatchExecutor((target, _, _, _) =>
                Task.FromResult(new RuleBatchResult(10, [CreateSampleIssue(target.ValidationRunId)]))),
            new StubRelationalRuleExecutor((_, _, _, _) => Task.FromResult(new RuleBatchResult(10, []))),
            CreateFingerprinter());

        await Should.ThrowAsync<OperationCanceledException>(
            () => orchestrator.RunScanAsync(CreateRequest(), cts.Token));

        sawAddedChildEntities.ShouldBeTrue();
        db.ChangeTracker.Entries().ShouldBeEmpty();

        await using var verifyDb = CreateDbContext();
        var run = await verifyDb.ValidationRuns.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
        run.Status.ShouldBe(ValidationRunStatus.Failed);
        run.CompletedAt.ShouldNotBeNull();
        run.TotalRecords.ShouldBe(0);

        (await verifyDb.FoundIssues.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.IssueLocators.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.Reports.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
    }

    [Fact]
    public async Task RunScanAsync_WhenFinalSaveChangesThrowsDbUpdateException_PropagatesOriginalExceptionAndMarksRunFailed()
    {
        var interceptor = new SecondSaveFailureInterceptor(_ =>
            throw new DbUpdateException("Simulated persistence failure during final save."));

        await using var db = CreateDbContext(interceptor);
        var orchestrator = new ScanOrchestrator(
            db,
            new StubScalarBatchExecutor((target, _, _, _) =>
                Task.FromResult(new RuleBatchResult(25, [CreateSampleIssue(target.ValidationRunId)]))),
            new StubRelationalRuleExecutor((_, _, _, _) => Task.FromResult(new RuleBatchResult(25, []))),
            CreateFingerprinter());

        var ex = await Should.ThrowAsync<DbUpdateException>(
            () => orchestrator.RunScanAsync(CreateRequest(), TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("Simulated persistence failure during final save.");
        db.ChangeTracker.Entries().ShouldBeEmpty();

        await using var verifyDb = CreateDbContext();
        var run = await verifyDb.ValidationRuns.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
        run.Status.ShouldBe(ValidationRunStatus.Failed);
        run.CompletedAt.ShouldNotBeNull();
        run.TotalRecords.ShouldBe(0);

        (await verifyDb.FoundIssues.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.IssueLocators.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.Reports.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
    }

    [Fact]
    public async Task RunScanAsync_WhenScalarExecutorThrowsMidScan_TransitionsRunFromRunningToFailed()
    {
        ValidationRunStatus? observedStatusBeforeFailure = null;

        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            new StubScalarBatchExecutor(async (target, _, _, ct) =>
            {
                await using var midRunDb = CreateDbContext();
                var persistedRun = await midRunDb.ValidationRuns
                    .AsNoTracking()
                    .SingleAsync(r => r.Id == target.ValidationRunId, ct);
                observedStatusBeforeFailure = persistedRun.Status;

                throw new InvalidOperationException("Target scalar query timed out.");
            }),
            new StubRelationalRuleExecutor((_, _, _, _) => Task.FromResult(new RuleBatchResult(0, []))),
            CreateFingerprinter());

        var ex = await Should.ThrowAsync<InvalidOperationException>(
            () => orchestrator.RunScanAsync(CreateRequest(), TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("Target scalar query timed out.");
        observedStatusBeforeFailure.ShouldBe(ValidationRunStatus.Running);

        await using var verifyDb = CreateDbContext();
        var run = await verifyDb.ValidationRuns.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
        run.Status.ShouldBe(ValidationRunStatus.Failed);
        run.CompletedAt.ShouldNotBeNull();
        run.TotalRecords.ShouldBe(0);

        (await verifyDb.FoundIssues.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.IssueLocators.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.Reports.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
    }

    [Fact]
    public async Task RunScanAsync_WhenRelationalExecutorThrowsMidScan_TransitionsRunFromRunningToFailed()
    {
        ValidationRunStatus? observedStatusBeforeFailure = null;

        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            new StubScalarBatchExecutor((target, _, _, _) =>
                Task.FromResult(new RuleBatchResult(10, [CreateSampleIssue(target.ValidationRunId)]))),
            new StubRelationalRuleExecutor(async (target, _, _, ct) =>
            {
                await using var midRunDb = CreateDbContext();
                var persistedRun = await midRunDb.ValidationRuns
                    .AsNoTracking()
                    .SingleAsync(r => r.Id == target.ValidationRunId, ct);
                observedStatusBeforeFailure = persistedRun.Status;

                throw new InvalidOperationException("Target relational query failed.");
            }),
            CreateFingerprinter());

        var ex = await Should.ThrowAsync<InvalidOperationException>(
            () => orchestrator.RunScanAsync(CreateRequest(uniqueColumns: ["email"]), TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("Target relational query failed.");
        observedStatusBeforeFailure.ShouldBe(ValidationRunStatus.Running);

        await using var verifyDb = CreateDbContext();
        var run = await verifyDb.ValidationRuns.AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
        run.Status.ShouldBe(ValidationRunStatus.Failed);
        run.CompletedAt.ShouldNotBeNull();
        run.TotalRecords.ShouldBe(0);

        (await verifyDb.FoundIssues.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.IssueLocators.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
        (await verifyDb.Reports.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(0);
    }

    private DqcDbContext CreateDbContext(params IInterceptor[] additionalInterceptors)
    {
        var interceptors = new IInterceptor[additionalInterceptors.Length + 1];
        interceptors[0] = new SqlitePragmaConnectionInterceptor();
        Array.Copy(additionalInterceptors, 0, interceptors, 1, additionalInterceptors.Length);

        var options = new DbContextOptionsBuilder<DqcDbContext>()
            .UseSqlite(_stateConnStr)
            .AddInterceptors(interceptors)
            .Options;

        return new DqcDbContext(options);
    }

    private static HmacFingerprinter CreateFingerprinter() =>
        new("dqc-orchestrator-lifecycle-test-hmac-secret-32b");

    private static ScanExecutionRequest CreateRequest(IReadOnlyList<string>? uniqueColumns = null) =>
        new(
            Name: "Lifecycle Failure Test",
            Dialect: DatabaseDialect.Sqlite,
            SourceIdentifier: "ephemeral",
            ConnectionString: "Data Source=:memory:",
            SchemaName: "main",
            TableName: "customers",
            PrimaryKeyColumn: "id",
            IsPrimaryKeyPii: false,
            NotNullColumns: ["email"],
            UniqueColumns: uniqueColumns ?? []);

    private static FoundIssue CreateSampleIssue(Guid validationRunId)
    {
        var issue = new FoundIssue
        {
            ValidationRunId = validationRunId,
            RuleId = "not_null:email",
            TableName = "customers",
            ColumnName = "email",
            IssueType = IssueType.Completeness,
            DiagnosticCode = DiagnosticCode.NullOrEmpty,
            Severity = Severity.High,
            ExecutionMode = RuleExecutionMode.ScalarSinglePass,
            TotalRows = 10,
            FailedCount = 1,
            LocatorStrategy = LocatorStrategy.SurrogatePkSample,
            RuleDefinitionJson = "{\"ruleId\":\"not_null:email\"}",
            Description = "1 of 10 rows failed completeness check on 'email'."
        };

        issue.Locators.Add(new IssueLocator
        {
            FoundIssueId = issue.Id,
            RowFingerprintHmac = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            SurrogatePkValue = "42"
        });

        return issue;
    }

    private sealed class SecondSaveFailureInterceptor(Action<DbContextEventData> onSecondSave) : SaveChangesInterceptor
    {
        private int _saveCallCount;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _saveCallCount) == 2)
            {
                onSecondSave(eventData);
            }

            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }

    private sealed class StubScalarBatchExecutor(
        Func<ValidationTarget, IReadOnlyList<ScalarRuleDefinition>, HmacFingerprinter, CancellationToken, Task<RuleBatchResult>> handler)
        : IScalarBatchExecutor
    {
        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<ScalarRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            CancellationToken cancellationToken = default) =>
            handler(target, rules, fingerprinter, cancellationToken);
    }

    private sealed class StubRelationalRuleExecutor(
        Func<ValidationTarget, IReadOnlyList<RelationalRuleDefinition>, HmacFingerprinter, CancellationToken, Task<RuleBatchResult>> handler)
        : IRelationalRuleExecutor
    {
        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<RelationalRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            CancellationToken cancellationToken = default) =>
            handler(target, rules, fingerprinter, cancellationToken);
    }
}
