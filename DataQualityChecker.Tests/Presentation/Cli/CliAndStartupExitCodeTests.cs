using System.Data.Common;
using System.Globalization;
using System.Reflection;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Infrastructure.Dialects;
using DataQualityChecker.Infrastructure.Persistence;
using DataQualityChecker.Presentation.Cli;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Presentation.Cli;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class CliAndStartupExitCodeCollection
{
    public const string Name = "CliAndStartupExitCodeTests";
}

[Collection(CliAndStartupExitCodeCollection.Name)]
public sealed class CliAndStartupExitCodeTests
{
    [Fact]
    public async Task ExecuteAsync_ScrubsSecretsAndConnectionKeywordErrors_FromStderr()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync(ct);
        await using var db = CreateInMemoryDbContext(conn);
        await db.Database.EnsureCreatedAsync(ct);

        var fingerprinter = new HmacFingerprinter("dqc-cli-test-hmac-secret-key-32b");
        var dialectFactory = new SqlDialectFactory([new SqliteTargetDialect()]);

        // 1. ParseArgs error containing Password=...
        var argErrOut = new StringWriter(CultureInfo.InvariantCulture);
        var argErrWriter = new StringWriter(CultureInfo.InvariantCulture);
        var argOrchestrator = new ScanOrchestrator(
            db,
            dialectFactory,
            new ThrowingScalarBatchExecutor(new InvalidOperationException("should not reach")),
            new FailingRelationalRuleExecutor(),
            fingerprinter);

        var argExit = await CliScanCommand.ExecuteAsync(
            ["--unknown-flag=Password=CliArgSecret99!"],
            argOrchestrator,
            argErrOut,
            argErrWriter,
            ct);

        argExit.ShouldBe(2);
        var argStderr = argErrWriter.ToString();
        argStderr.ShouldNotContain("CliArgSecret99!");
        argStderr.ShouldContain("Password=[REDACTED]");

        // 2. RunScanAsync exception containing Password=... and Postgres Key (email)=(...)
        var secretRunOut = new StringWriter(CultureInfo.InvariantCulture);
        var secretRunErr = new StringWriter(CultureInfo.InvariantCulture);
        var secretRunOrchestrator = new ScanOrchestrator(
            db,
            dialectFactory,
            new ThrowingScalarBatchExecutor(
                new InvalidOperationException(
                    "Connection failed for Password=RunSecret99!; DETAIL: Key (email)=(alice@acme.com) already exists.")),
            new FailingRelationalRuleExecutor(),
            fingerprinter);

        var secretRunExit = await CliScanCommand.ExecuteAsync(
            [
                "--dialect", "sqlite",
                "--connection", "Data Source=:memory:",
                "--table", "customers",
                "--pk", "id",
                "--not-null", "email"
            ],
            secretRunOrchestrator,
            secretRunOut,
            secretRunErr,
            ct);

        secretRunExit.ShouldBe(2);
        var secretRunStderr = secretRunErr.ToString();
        secretRunStderr.ShouldNotContain("RunSecret99!");
        secretRunStderr.ShouldNotContain("alice@acme.com");
        secretRunStderr.ShouldContain("[REDACTED]");

        // 3. RunScanAsync ArgumentException reflecting unknown connection-string keyword
        var keywordOut = new StringWriter(CultureInfo.InvariantCulture);
        var keywordErr = new StringWriter(CultureInfo.InvariantCulture);
        var keywordOrchestrator = new ScanOrchestrator(
            db,
            dialectFactory,
            new ThrowingScalarBatchExecutor(new ArgumentException("Keyword not supported: 'secret123'.")),
            new FailingRelationalRuleExecutor(),
            fingerprinter);

        var keywordExit = await CliScanCommand.ExecuteAsync(
            [
                "--dialect", "sqlite",
                "--connection", "Data Source=:memory:",
                "--table", "customers",
                "--pk", "id",
                "--not-null", "email"
            ],
            keywordOrchestrator,
            keywordOut,
            keywordErr,
            ct);

        keywordExit.ShouldBe(2);
        var keywordStderr = keywordErr.ToString();
        keywordStderr.Contains("secret123", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
        keywordStderr.ShouldContain("The target database connection string is malformed or contains an unsupported option.");
    }

    [Fact]
    public async Task ProgramMain_ReturnsExitCode2_WhenProductionAndHmacSecretUnset_WithoutCreatingStateDb()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "dqc-cli-exit-tests", Guid.NewGuid().ToString("N"));
        var stateDbPath = Path.Combine(tempDir, "App_Data", "custom_state.db");
        var defaultStateDb = Path.Combine(Directory.GetCurrentDirectory(), "App_Data", "dqc.db");
        var defaultExistedBefore = File.Exists(defaultStateDb);
        var defaultLastWriteBefore = defaultExistedBefore ? File.GetLastWriteTimeUtc(defaultStateDb) : (DateTime?)null;

        var originalAspNetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        var originalDotNetEnv = Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");
        var originalHmac = Environment.GetEnvironmentVariable("DQC_HMAC_SECRET");
        var originalSectionHmac = Environment.GetEnvironmentVariable("SECURITY__HMACSECRET");
        var originalColonHmac = Environment.GetEnvironmentVariable("Security:HmacSecret");
        var originalError = Console.Error;
        var errBuffer = new StringWriter(CultureInfo.InvariantCulture);

        try
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", "Production");
            Environment.SetEnvironmentVariable("DQC_HMAC_SECRET", null);
            Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", null);
            Environment.SetEnvironmentVariable("Security:HmacSecret", null);
            Console.SetError(errBuffer);

            var exitCode = await InvokeProgramMainAsync(
                [
                    "scan",
                    "--dialect", "sqlite",
                    "--connection", "Data Source=:memory:",
                    "--table", "customers",
                    "--pk", "id",
                    "--not-null", "email",
                    "--state-db", stateDbPath
                ]);

            exitCode.ShouldBe(2);
            errBuffer.ToString().ShouldContain("DQC_HMAC_SECRET");
            File.Exists(stateDbPath).ShouldBeFalse();
            Directory.Exists(Path.GetDirectoryName(stateDbPath)!).ShouldBeFalse();

            if (!defaultExistedBefore)
            {
                File.Exists(defaultStateDb).ShouldBeFalse();
            }
            else
            {
                File.GetLastWriteTimeUtc(defaultStateDb).ShouldBe(defaultLastWriteBefore!.Value);
            }
        }
        finally
        {
            Console.SetError(originalError);
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", originalAspNetEnv);
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", originalDotNetEnv);
            Environment.SetEnvironmentVariable("DQC_HMAC_SECRET", originalHmac);
            Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", originalSectionHmac);
            Environment.SetEnvironmentVariable("Security:HmacSecret", originalColonHmac);
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    public static IEnumerable<object[]> InvalidCliArgsCases()
    {
        yield return new object[] { new[] { "scan", "--unknown-flag" } };
        yield return new object[] { new[] { "scan" } };
    }

    [Theory]
    [MemberData(nameof(InvalidCliArgsCases))]
    public async Task ProgramMain_ReturnsExitCode2_OnInvalidCliArgs_WithoutCreatingStateDb(string[] args)
    {
        var defaultStateDb = Path.Combine(Directory.GetCurrentDirectory(), "App_Data", "dqc.db");
        var defaultExistedBefore = File.Exists(defaultStateDb);
        var defaultLastWriteBefore = defaultExistedBefore ? File.GetLastWriteTimeUtc(defaultStateDb) : (DateTime?)null;

        var originalError = Console.Error;
        var errBuffer = new StringWriter(CultureInfo.InvariantCulture);

        try
        {
            Console.SetError(errBuffer);

            var exitCode = await InvokeProgramMainAsync(args);

            exitCode.ShouldBe(2);
            errBuffer.ToString().ShouldContain("Usage: scan");

            if (!defaultExistedBefore)
            {
                File.Exists(defaultStateDb).ShouldBeFalse();
            }
            else
            {
                File.GetLastWriteTimeUtc(defaultStateDb).ShouldBe(defaultLastWriteBefore!.Value);
            }
        }
        finally
        {
            Console.SetError(originalError);
        }
    }

    [Fact]
    public async Task ProgramMain_ReturnsExitCode2_AndScrubsStderr_OnMalformedStateDb()
    {
        var defaultStateDb = Path.Combine(Directory.GetCurrentDirectory(), "App_Data", "dqc.db");
        var defaultExistedBefore = File.Exists(defaultStateDb);
        var defaultLastWriteBefore = defaultExistedBefore ? File.GetLastWriteTimeUtc(defaultStateDb) : (DateTime?)null;

        var originalError = Console.Error;
        var errBuffer = new StringWriter(CultureInfo.InvariantCulture);

        try
        {
            Console.SetError(errBuffer);

            var exitCode = await InvokeProgramMainAsync(
                [
                    "scan",
                    "--dialect", "sqlite",
                    "--connection", "Data Source=:memory:",
                    "--table", "customers",
                    "--pk", "id",
                    "--not-null", "email",
                    "--state-db", "UnsupportedKeyword=SecretVal=="
                ]);

            exitCode.ShouldBe(2);
            var stderr = errBuffer.ToString();
            stderr.Contains("secretval", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
            stderr.Contains("unsupportedkeyword", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
            stderr.ShouldContain("The target database connection string is malformed or contains an unsupported option.");

            if (!defaultExistedBefore)
            {
                File.Exists(defaultStateDb).ShouldBeFalse();
            }
            else
            {
                File.GetLastWriteTimeUtc(defaultStateDb).ShouldBe(defaultLastWriteBefore!.Value);
            }
        }
        finally
        {
            Console.SetError(originalError);
        }
    }

    [Fact]
    public void TryValidateArgs_HandlesNameValueMatchingStateDbFlag_AndNormalizesStateDb()
    {
        var ok = CliScanCommand.TryValidateArgs(
            [
                "--dialect", "sqlite",
                "--connection", "Data Source=:memory:",
                "--table", "customers",
                "--pk", "id",
                "--not-null", "email",
                "--name", "--state-db"
            ],
            out var stateDbConnStr,
            out var errorMessage);

        ok.ShouldBeTrue();
        stateDbConnStr.ShouldBeNull();
        errorMessage.ShouldBeNull();

        var pathNormalized = CliScanCommand.NormalizeStateDbConnectionString("  App_Data/custom.db  ");
        pathNormalized.ShouldBe("Data Source=App_Data/custom.db");

        var connNormalized = CliScanCommand.NormalizeStateDbConnectionString("Data Source=App_Data/custom.db;Mode=ReadWriteCreate");
        connNormalized.ShouldContain("Data Source=App_Data/custom.db");
    }

    [Fact]
    public async Task ProgramMain_ReturnsExitCode2_WhenBothConnectionAndConnectionEnvProvided()
    {
        var defaultStateDb = Path.Combine(Directory.GetCurrentDirectory(), "App_Data", "dqc.db");
        var defaultExistedBefore = File.Exists(defaultStateDb);
        var defaultLastWriteBefore = defaultExistedBefore ? File.GetLastWriteTimeUtc(defaultStateDb) : (DateTime?)null;

        var originalError = Console.Error;
        var errBuffer = new StringWriter(CultureInfo.InvariantCulture);

        try
        {
            Console.SetError(errBuffer);

            var exitCode = await InvokeProgramMainAsync(
                [
                    "scan",
                    "--dialect", "sqlite",
                    "--connection", "Data Source=:memory:",
                    "--connection-env", "DQC_TARGET_SQLITE",
                    "--table", "customers",
                    "--pk", "id",
                    "--not-null", "email"
                ]);

            exitCode.ShouldBe(2);
            errBuffer.ToString().ShouldContain("not both");

            if (!defaultExistedBefore)
            {
                File.Exists(defaultStateDb).ShouldBeFalse();
            }
            else
            {
                File.GetLastWriteTimeUtc(defaultStateDb).ShouldBe(defaultLastWriteBefore!.Value);
            }
        }
        finally
        {
            Console.SetError(originalError);
        }
    }

    [Fact]
    public async Task ProgramMain_ExecutesEndToEndScan_WhenStateDbIsPlainFilePath()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), "dqc-cli-e2e-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        var targetDbPath = Path.Combine(tempDir, "target.db");
        var stateDbPath = Path.Combine(tempDir, "state", "cli_plain_path.db");

        await using (var targetConn = new SqliteConnection($"Data Source={targetDbPath}"))
        {
            await targetConn.OpenAsync(ct);
            await using var cmd = targetConn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE customers (
                    id INTEGER PRIMARY KEY,
                    email TEXT NULL
                );
                INSERT INTO customers (id, email) VALUES
                    (1, 'alice@acme.com'),
                    (2, NULL);
                """;
            await cmd.ExecuteNonQueryAsync(ct);
        }

        var originalAspNetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        var originalDotNetEnv = Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");
        var originalHmac = Environment.GetEnvironmentVariable("DQC_HMAC_SECRET");
        var originalSectionHmac = Environment.GetEnvironmentVariable("SECURITY__HMACSECRET");
        var originalColonHmac = Environment.GetEnvironmentVariable("Security:HmacSecret");
        var originalOut = Console.Out;
        var originalError = Console.Error;
        var outBuffer = new StringWriter(CultureInfo.InvariantCulture);
        var errBuffer = new StringWriter(CultureInfo.InvariantCulture);

        try
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Development");
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", "Development");
            Environment.SetEnvironmentVariable("DQC_HMAC_SECRET", "dqc-cli-test-hmac-secret-key-32b");
            Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", null);
            Environment.SetEnvironmentVariable("Security:HmacSecret", null);
            Console.SetOut(outBuffer);
            Console.SetError(errBuffer);

            var exitCode = await InvokeProgramMainAsync(
                [
                    "scan",
                    "--dialect", "sqlite",
                    "--connection", $"Data Source={targetDbPath}",
                    "--table", "customers",
                    "--pk", "id",
                    "--not-null", "email",
                    "--state-db", stateDbPath
                ]);

            exitCode.ShouldBe(1);
            errBuffer.ToString().ShouldBeEmpty();
            outBuffer.ToString().ShouldContain("ISSUES_FOUND (1)");
            File.Exists(stateDbPath).ShouldBeTrue();

            await using var stateConn = new SqliteConnection($"Data Source={stateDbPath};Mode=ReadOnly");
            await stateConn.OpenAsync(ct);
            await using var countCmd = stateConn.CreateCommand();
            countCmd.CommandText = "SELECT COUNT(*) FROM ValidationRuns;";
            var runCount = Convert.ToInt64(await countCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            runCount.ShouldBe(1L);
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalError);
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", originalAspNetEnv);
            Environment.SetEnvironmentVariable("DOTNET_ENVIRONMENT", originalDotNetEnv);
            Environment.SetEnvironmentVariable("DQC_HMAC_SECRET", originalHmac);
            Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", originalSectionHmac);
            Environment.SetEnvironmentVariable("Security:HmacSecret", originalColonHmac);
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static async Task<int> InvokeProgramMainAsync(string[] args)
    {
        var mainMethod = typeof(Program).GetMethod("<Main>$", BindingFlags.Static | BindingFlags.NonPublic);
        mainMethod.ShouldNotBeNull();

        var task = mainMethod.Invoke(null, [args]).ShouldBeAssignableTo<Task<int>>();
        return await task!;
    }

    private static DqcDbContext CreateInMemoryDbContext(SqliteConnection connection)
    {
        var options = new DbContextOptionsBuilder<DqcDbContext>()
            .UseSqlite(connection)
            .Options;
        return new DqcDbContext(options);
    }

    private sealed class ThrowingScalarBatchExecutor(Exception exceptionToThrow) : IScalarBatchExecutor
    {
        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<ScalarRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            CancellationToken cancellationToken = default)
            => Task.FromException<RuleBatchResult>(exceptionToThrow);

        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<ScalarRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            DbConnection connection,
            DbTransaction? transaction,
            CancellationToken cancellationToken = default)
            => Task.FromException<RuleBatchResult>(exceptionToThrow);
    }

    private sealed class FailingRelationalRuleExecutor : IRelationalRuleExecutor
    {
        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<RelationalRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            CancellationToken cancellationToken = default)
            => Task.FromException<RuleBatchResult>(new InvalidOperationException("Not expected to execute."));

        public Task<RuleBatchResult> ExecuteAsync(
            ValidationTarget target,
            IReadOnlyList<RelationalRuleDefinition> rules,
            HmacFingerprinter fingerprinter,
            DbConnection connection,
            DbTransaction? transaction,
            CancellationToken cancellationToken = default)
            => Task.FromException<RuleBatchResult>(new InvalidOperationException("Not expected to execute."));
    }
}
