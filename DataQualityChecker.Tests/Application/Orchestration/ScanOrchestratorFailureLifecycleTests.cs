using System.Data.Common;
using System.Reflection;
using System.Runtime.ExceptionServices;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;
using DataQualityChecker.Infrastructure.Dialects;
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
            CreateDialectFactory(),
            new StubScalarBatchExecutor((target, _, _, _, _, _) =>
                Task.FromResult(new RuleBatchResult(10, [CreateSampleIssue(target.ValidationRunId)]))),
            new StubRelationalRuleExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(10, []))),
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
            CreateDialectFactory(),
            new StubScalarBatchExecutor((target, _, _, _, _, _) =>
                Task.FromResult(new RuleBatchResult(25, [CreateSampleIssue(target.ValidationRunId)]))),
            new StubRelationalRuleExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(25, []))),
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
            CreateDialectFactory(),
            new StubScalarBatchExecutor(async (target, _, _, _, _, ct) =>
            {
                await using var midRunDb = CreateDbContext();
                var persistedRun = await midRunDb.ValidationRuns
                    .AsNoTracking()
                    .SingleAsync(r => r.Id == target.ValidationRunId, ct);
                observedStatusBeforeFailure = persistedRun.Status;

                throw new InvalidOperationException("Target scalar query timed out.");
            }),
            new StubRelationalRuleExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(0, []))),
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
            CreateDialectFactory(),
            new StubScalarBatchExecutor((target, _, _, _, _, _) =>
                Task.FromResult(new RuleBatchResult(10, [CreateSampleIssue(target.ValidationRunId)]))),
            new StubRelationalRuleExecutor(async (target, _, _, _, _, ct) =>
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

    [Fact]
    public async Task RunScanAsync_WhenDialectUnsupportedOrConnectionMalformed_ThrowsBeforePersistingMetadata()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            CreateDialectFactory(),
            new StubScalarBatchExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(0, []))),
            new StubRelationalRuleExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(0, []))),
            CreateFingerprinter());

        await Should.ThrowAsync<NotSupportedException>(
            () => orchestrator.RunScanAsync(CreateRequest(dialect: DatabaseDialect.SqlServer), ct));

        await Should.ThrowAsync<NotSupportedException>(
            () => orchestrator.RunScanAsync(CreateRequest(dialect: DatabaseDialect.MySql), ct));

        await Should.ThrowAsync<ArgumentException>(
            () => orchestrator.RunScanAsync(
                CreateRequest(dialect: DatabaseDialect.Sqlite, connectionString: "InvalidKeyword=abc"),
                ct));

        await Should.ThrowAsync<ArgumentException>(
            () => orchestrator.RunScanAsync(
                CreateRequest(dialect: DatabaseDialect.PostgreSql, connectionString: "NotAValidPgKey=123"),
                ct));

        await Should.ThrowAsync<ArgumentException>(
            () => orchestrator.RunScanAsync(
                CreateRequest(
                    dialect: DatabaseDialect.PostgreSql,
                    connectionString: "Host=localhost;Database=app;Username=dqc",
                    notNullColumns: [new string('a', 64)]),
                ct));

        (await db.ValidationConfigurations.AsNoTracking().CountAsync(ct)).ShouldBe(0);
        (await db.ValidationRuns.AsNoTracking().CountAsync(ct)).ShouldBe(0);
    }

    [Fact]
    public async Task RunScanAsync_WhenRepeatedWithIdenticalConfiguration_ReusesExistingValidationConfiguration()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            CreateDialectFactory(),
            new StubScalarBatchExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(5, []))),
            new StubRelationalRuleExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(5, []))),
            CreateFingerprinter());

        var request = CreateRequest(uniqueColumns: ["tax_id"]);
        var first = await orchestrator.RunScanAsync(request, ct);
        var second = await orchestrator.RunScanAsync(request, ct);

        first.ConfigurationId.ShouldBe(second.ConfigurationId);
        first.RunId.ShouldNotBe(second.RunId);

        (await db.ValidationConfigurations.AsNoTracking().CountAsync(ct)).ShouldBe(1);
        (await db.ValidationRuns.AsNoTracking().CountAsync(ct)).ShouldBe(2);
    }

    [Fact]
    public async Task RunScanAsync_UsesSingleSharedConnectionAndTransactionAcrossBothExecutors()
    {
        var ct = TestContext.Current.CancellationToken;
        var spyDialect = DialectSpyProxy.Create(new SqliteTargetDialect(), out var spy);
        DbConnection? scalarConnection = null;
        DbTransaction? scalarTransaction = null;
        DbConnection? relationalConnection = null;
        DbTransaction? relationalTransaction = null;

        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            new SqlDialectFactory([spyDialect]),
            new StubScalarBatchExecutor((_, _, _, conn, tx, _) =>
            {
                scalarConnection = conn;
                scalarTransaction = tx;
                return Task.FromResult(new RuleBatchResult(12, []));
            }),
            new StubRelationalRuleExecutor((_, _, _, conn, tx, _) =>
            {
                relationalConnection = conn;
                relationalTransaction = tx;
                return Task.FromResult(new RuleBatchResult(12, []));
            }),
            CreateFingerprinter());

        var summary = await orchestrator.RunScanAsync(
            CreateRequest(
                connectionString: "Data Source=file:shared_mem_orchestrator_test?mode=memory&cache=shared",
                uniqueColumns: ["tax_id"]),
            ct);

        summary.Status.ShouldBe(ValidationRunStatus.Completed);
        spy.OpenConnectionCalls.ShouldBe(1);
        spy.BeginTransactionCalls.ShouldBe(1);
        scalarConnection.ShouldNotBeNull();
        scalarTransaction.ShouldNotBeNull();
        ReferenceEquals(scalarConnection, relationalConnection).ShouldBeTrue();
        ReferenceEquals(scalarTransaction, relationalTransaction).ShouldBeTrue();
    }

    [Fact]
    public async Task RunScanAsync_TrimsIdentifiersAndDeduplicatesColumnsCaseSensitively()
    {
        var ct = TestContext.Current.CancellationToken;
        ValidationTarget? capturedTarget = null;
        IReadOnlyList<ScalarRuleDefinition>? capturedScalarRules = null;
        IReadOnlyList<RelationalRuleDefinition>? capturedRelationalRules = null;

        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            CreateDialectFactory(),
            new StubScalarBatchExecutor((target, rules, _, _, _, _) =>
            {
                capturedTarget = target;
                capturedScalarRules = rules;
                return Task.FromResult(new RuleBatchResult(3, []));
            }),
            new StubRelationalRuleExecutor((_, rules, _, _, _, _) =>
            {
                capturedRelationalRules = rules;
                return Task.FromResult(new RuleBatchResult(3, []));
            }),
            CreateFingerprinter());

        var summary = await orchestrator.RunScanAsync(
            new ScanExecutionRequest(
                Name: "  Trimmed Scan  ",
                Dialect: DatabaseDialect.Sqlite,
                SourceIdentifier: "ephemeral",
                ConnectionString: "Data Source=:memory:",
                SchemaName: " main ",
                TableName: " customers ",
                PrimaryKeyColumn: " id ",
                IsPrimaryKeyPii: false,
                NotNullColumns: [" email ", "Email", "email", "   "],
                UniqueColumns: [" code ", "Code", "code"]),
            ct);

        summary.TableName.ShouldBe("customers");
        summary.SchemaName.ShouldBe("main");
        capturedTarget.ShouldNotBeNull();
        capturedTarget.TableName.ShouldBe("customers");
        capturedTarget.PrimaryKeyColumn.ShouldBe("id");
        capturedTarget.SchemaName.ShouldBe("main");

        capturedScalarRules.ShouldNotBeNull();
        capturedScalarRules.Select(r => r.ColumnName).ShouldBe(["email", "Email"]);

        capturedRelationalRules.ShouldNotBeNull();
        capturedRelationalRules.Select(r => r.ColumnName).ShouldBe(["code", "Code"]);
    }

    [Fact]
    public async Task RunScanAsync_EnforcesConfigurationNameAndRuleIdLengthLimits()
    {
        var ct = TestContext.Current.CancellationToken;
        IReadOnlyList<ScalarRuleDefinition>? capturedScalarRules = null;
        IReadOnlyList<RelationalRuleDefinition>? capturedRelationalRules = null;

        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            CreateDialectFactory(),
            new StubScalarBatchExecutor((target, rules, _, _, _, _) =>
            {
                capturedScalarRules = rules;
                var issue = CreateSampleIssue(target.ValidationRunId, rules[0].RuleId, rules[0].ColumnName);
                return Task.FromResult(new RuleBatchResult(4, [issue]));
            }),
            new StubRelationalRuleExecutor((target, rules, _, _, _, _) =>
            {
                capturedRelationalRules = rules;
                var issue = CreateSampleIssue(
                    target.ValidationRunId,
                    rules[0].RuleId,
                    rules[0].ColumnName,
                    RuleExecutionMode.RelationalAggregate);
                return Task.FromResult(new RuleBatchResult(4, [issue]));
            }),
            CreateFingerprinter());

        await Should.ThrowAsync<ArgumentException>(
            () => orchestrator.RunScanAsync(
                CreateRequest(name: new string('n', 201)),
                ct));

        (await db.ValidationConfigurations.AsNoTracking().CountAsync(ct)).ShouldBe(0);
        (await db.ValidationRuns.AsNoTracking().CountAsync(ct)).ShouldBe(0);

        var longSchema = new string('s', 100);
        var longTable = new string('t', 120);
        var longScalarColumn = new string('c', 128);
        var longUniqueColumn = new string('u', 128);

        var summary = await orchestrator.RunScanAsync(
            new ScanExecutionRequest(
                Name: null,
                Dialect: DatabaseDialect.Sqlite,
                SourceIdentifier: "ephemeral",
                ConnectionString: "Data Source=:memory:",
                SchemaName: longSchema,
                TableName: longTable,
                PrimaryKeyColumn: "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: [longScalarColumn],
                UniqueColumns: [longUniqueColumn]),
            ct);

        var savedConfig = await db.ValidationConfigurations.AsNoTracking().SingleAsync(ct);
        savedConfig.Name.Length.ShouldBe(200);
        savedConfig.Name.ShouldBe($"{longSchema}.{longTable}"[..200]);

        capturedScalarRules.ShouldNotBeNull();
        capturedScalarRules[0].RuleId.Length.ShouldBeLessThanOrEqualTo(128);

        capturedRelationalRules.ShouldNotBeNull();
        capturedRelationalRules[0].RuleId.Length.ShouldBeLessThanOrEqualTo(128);

        summary.Issues.Count.ShouldBe(2);
        summary.Issues.ShouldAllBe(i => i.RuleId.Length <= 128);
    }

    [Fact]
    public async Task RunScanAsync_WhenScanExceedsDialectTimeout_ThrowsTimeoutExceptionAndMarksRunFailed()
    {
        var ct = TestContext.Current.CancellationToken;
        var shortTimeoutDialect = DialectSpyProxy.Create(new SqliteTargetDialect(), out _, overrideTimeoutSeconds: 1);

        await using var db = CreateDbContext();
        var orchestrator = new ScanOrchestrator(
            db,
            new SqlDialectFactory([shortTimeoutDialect]),
            new StubScalarBatchExecutor(async (_, _, _, _, _, scanCt) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(5), scanCt);
                return new RuleBatchResult(1, []);
            }),
            new StubRelationalRuleExecutor((_, _, _, _, _, _) => Task.FromResult(new RuleBatchResult(1, []))),
            CreateFingerprinter());

        var ex = await Should.ThrowAsync<TimeoutException>(
            () => orchestrator.RunScanAsync(CreateRequest(), ct));

        ex.Message.ShouldContain("1s timeout");

        await using var verifyDb = CreateDbContext();
        var run = await verifyDb.ValidationRuns.AsNoTracking().SingleAsync(ct);
        run.Status.ShouldBe(ValidationRunStatus.Failed);
        run.CompletedAt.ShouldNotBeNull();
        run.TotalRecords.ShouldBe(0);

        (await verifyDb.FoundIssues.CountAsync(ct)).ShouldBe(0);
        (await verifyDb.IssueLocators.CountAsync(ct)).ShouldBe(0);
        (await verifyDb.Reports.CountAsync(ct)).ShouldBe(0);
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

    private static ISqlDialectFactory CreateDialectFactory() =>
        new SqlDialectFactory([new SqliteTargetDialect(), new PostgresDialect()]);

    private static HmacFingerprinter CreateFingerprinter() =>
        new("dqc-orchestrator-lifecycle-test-hmac-secret-32b");

    private static ScanExecutionRequest CreateRequest(
        string? name = "Lifecycle Failure Test",
        DatabaseDialect dialect = DatabaseDialect.Sqlite,
        string connectionString = "Data Source=:memory:",
        IReadOnlyList<string>? notNullColumns = null,
        IReadOnlyList<string>? uniqueColumns = null) =>
        new(
            Name: name,
            Dialect: dialect,
            SourceIdentifier: "ephemeral",
            ConnectionString: connectionString,
            SchemaName: dialect == DatabaseDialect.Sqlite ? "main" : "public",
            TableName: "customers",
            PrimaryKeyColumn: "id",
            IsPrimaryKeyPii: false,
            NotNullColumns: notNullColumns ?? ["email"],
            UniqueColumns: uniqueColumns ?? []);

    private static FoundIssue CreateSampleIssue(
        Guid validationRunId,
        string ruleId = "not_null:email",
        string columnName = "email",
        RuleExecutionMode executionMode = RuleExecutionMode.ScalarSinglePass)
    {
        var issue = new FoundIssue
        {
            ValidationRunId = validationRunId,
            RuleId = ruleId,
            TableName = "customers",
            ColumnName = columnName,
            IssueType = IssueType.Completeness,
            DiagnosticCode = DiagnosticCode.NullOrEmpty,
            Severity = Severity.High,
            ExecutionMode = executionMode,
            TotalRows = 10,
            FailedCount = 1,
            LocatorStrategy = LocatorStrategy.SurrogatePkSample,
            RuleDefinitionJson = "{\"ruleId\":\"not_null:email\"}",
            Description = "1 of 10 rows failed completeness check."
        };

        issue.Locators.Add(new IssueLocator
        {
            FoundIssueId = issue.Id,
            RowFingerprintHmac = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            SurrogatePkValue = "42"
        });

        return issue;
    }

    public class DialectSpyProxy : DispatchProxy
    {
        private ISqlDialect _inner = null!;
        private int? _overrideTimeoutSeconds;
        private int _openConnectionCalls;
        private int _beginTransactionCalls;

        public int OpenConnectionCalls => Volatile.Read(ref _openConnectionCalls);
        public int BeginTransactionCalls => Volatile.Read(ref _beginTransactionCalls);

        public static ISqlDialect Create(
            ISqlDialect inner,
            out DialectSpyProxy controller,
            int? overrideTimeoutSeconds = null)
        {
            var proxy = Create<ISqlDialect, DialectSpyProxy>();
            controller = (DialectSpyProxy)(object)proxy;
            controller._inner = inner;
            controller._overrideTimeoutSeconds = overrideTimeoutSeconds;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            ArgumentNullException.ThrowIfNull(targetMethod);

            if (_overrideTimeoutSeconds.HasValue
                && targetMethod.Name == $"get_{nameof(ISqlDialect.DefaultCommandTimeoutSeconds)}")
            {
                return _overrideTimeoutSeconds.Value;
            }

            if (targetMethod.Name == nameof(ISqlDialect.OpenReadOnlyConnectionAsync))
            {
                Interlocked.Increment(ref _openConnectionCalls);
            }
            else if (targetMethod.Name == nameof(ISqlDialect.BeginReadOnlyTransactionAsync))
            {
                Interlocked.Increment(ref _beginTransactionCalls);
            }

            try
            {
                return targetMethod.Invoke(_inner, args);
            }
            catch (TargetInvocationException tie) when (tie.InnerException is not null)
            {
                ExceptionDispatchInfo.Capture(tie.InnerException).Throw();
                throw;
            }
        }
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
        Func<ValidationTarget, IReadOnlyList<ScalarRuleDefinition>, HmacFingerprinter, DbConnection?, DbTransaction?, CancellationToken, Task<RuleBatchResult>> handler)
        : IScalarBatchExecutor
    {
        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<ScalarRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            CancellationToken cancellationToken = default) =>
            handler(target, rules, fingerprinter, null, null, cancellationToken);

        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<ScalarRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            DbConnection connection,
            DbTransaction? transaction,
            CancellationToken cancellationToken = default) =>
            handler(target, rules, fingerprinter, connection, transaction, cancellationToken);
    }

    private sealed class StubRelationalRuleExecutor(
        Func<ValidationTarget, IReadOnlyList<RelationalRuleDefinition>, HmacFingerprinter, DbConnection?, DbTransaction?, CancellationToken, Task<RuleBatchResult>> handler)
        : IRelationalRuleExecutor
    {
        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<RelationalRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            CancellationToken cancellationToken = default) =>
            handler(target, rules, fingerprinter, null, null, cancellationToken);

        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<RelationalRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            DbConnection connection,
            DbTransaction? transaction,
            CancellationToken cancellationToken = default) =>
            handler(target, rules, fingerprinter, connection, transaction, cancellationToken);
    }
}
