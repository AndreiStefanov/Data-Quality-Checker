using System.Diagnostics;
using System.Globalization;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Infrastructure.Dialects;
using Microsoft.Data.Sqlite;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Validation;

public sealed class SqliteTargetExecutionIntegrationTests : IAsyncLifetime
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "dqc-target-tests", Guid.NewGuid().ToString("N"));
    private readonly HmacFingerprinter _fingerprinter = new("dqc-unit-test-hmac-secret-key-32b");
    private readonly SqliteTargetDialect _sqliteDialect = new();
    private readonly ScalarBatchExecutor _scalarExecutor;
    private readonly RelationalRuleExecutor _relationalExecutor;
    private string _connectionString = string.Empty;

    public SqliteTargetExecutionIntegrationTests()
    {
        var dialectFactory = new SqlDialectFactory([new PostgresDialect(), _sqliteDialect]);
        _scalarExecutor = new ScalarBatchExecutor(dialectFactory, new ScalarRuleCompiler());
        _relationalExecutor = new RelationalRuleExecutor(dialectFactory);
    }

    public async ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        var dbPath = Path.Combine(_tempDir, "target.db");
        _connectionString = $"Data Source={dbPath}";

        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE empty_orders (
                id INTEGER PRIMARY KEY,
                email TEXT NULL,
                order_code TEXT NULL
            );

            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                email TEXT NULL,
                tier INTEGER NOT NULL
            );
            INSERT INTO customers (id, email, tier) VALUES
                (1, 'alice@acme.com', 1),
                (2, NULL, 1),
                (3, '', 2),
                (4, '   ' || char(9) || char(10) || '  ', 2),
                (5, 'bob@acme.com', 3);

            CREATE TABLE vendors (
                id INTEGER PRIMARY KEY,
                tax_id TEXT NULL
            );
            INSERT INTO vendors (id, tax_id) VALUES
                (1, NULL),
                (2, NULL),
                (3, NULL),
                (4, 'UNIQUE-1'),
                (5, 'UNIQUE-2'),
                (6, 'RO123'),
                (7, 'RO123'),
                (8, 'RO999'),
                (9, 'RO999'),
                (10, 'RO999');

            CREATE TABLE "CRONUS USA$Customer" (
                "Customer Email" TEXT PRIMARY KEY,
                "Cust$Tax Id" TEXT NULL,
                "Bulk$Note" TEXT NULL
            );
            """;
        await cmd.ExecuteNonQueryAsync();

        // Seed 120 rows with spaces & '$' in identifiers and a natural-key PII PK exceeding N=100 cap.
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync();
        await using var insert = conn.CreateCommand();
        insert.Transaction = tx;
        insert.CommandText = """INSERT INTO "CRONUS USA$Customer" ("Customer Email", "Cust$Tax Id", "Bulk$Note") VALUES (@email, @tax, @note);""";
        var emailParam = insert.Parameters.Add("@email", SqliteType.Text);
        var taxParam = insert.Parameters.Add("@tax", SqliteType.Text);
        var noteParam = insert.Parameters.Add("@note", SqliteType.Text);

        for (var i = 1; i <= 120; i++)
        {
            emailParam.Value = $"user{i}@cronus.test";
            taxParam.Value = i <= 15 ? DBNull.Value : "DUP-TAX-01";
            noteParam.Value = i <= 110 ? DBNull.Value : "ok";
            await insert.ExecuteNonQueryAsync();
        }

        await tx.CommitAsync();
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
    public async Task EmptyTable_IsSafeAcrossScalarAndRelationalExecutors()
    {
        var ct = TestContext.Current.CancellationToken;
        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "empty_orders",
            "id",
            IsPrimaryKeyPii: false);

        var scalarResult = await _scalarExecutor.ExecuteAsync(
            target,
            [new NotNullOrEmptyRule("r1", "email")],
            _fingerprinter,
            ct);

        var relationalResult = await _relationalExecutor.ExecuteAsync(
            target,
            [new UniqueColumnRule("r2", "order_code")],
            _fingerprinter,
            ct);

        scalarResult.TotalRows.ShouldBe(0);
        scalarResult.Issues.ShouldBeEmpty();
        relationalResult.TotalRows.ShouldBe(0);
        relationalResult.Issues.ShouldBeEmpty();
    }

    [Fact]
    public async Task ScalarBatchExecutor_DetectsNullAndWhitespaceInSinglePassAndSkipsPassingRules()
    {
        var ct = TestContext.Current.CancellationToken;
        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "customers",
            "id",
            IsPrimaryKeyPii: false);

        var result = await _scalarExecutor.ExecuteAsync(
            target,
            [
                new NotNullOrEmptyRule("r_email", "email", Severity.Critical),
                new NotNullOrEmptyRule("r_tier", "tier", Severity.Low)
            ],
            _fingerprinter,
            ct);

        result.TotalRows.ShouldBe(5);
        result.Issues.Count.ShouldBe(1);

        var issue = result.Issues[0];
        issue.RuleId.ShouldBe("r_email");
        issue.IssueType.ShouldBe(IssueType.Completeness);
        issue.DiagnosticCode.ShouldBe(DiagnosticCode.NullOrEmpty);
        issue.ExecutionMode.ShouldBe(RuleExecutionMode.ScalarSinglePass);
        issue.FailedCount.ShouldBe(3);
        issue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        issue.Locators.Select(l => l.SurrogatePkValue).ShouldBe(["2", "3", "4"]);
    }

    [Fact]
    public async Task RelationalRuleExecutor_UniqueColumnRule_IgnoresNullsAndDetectsDuplicates()
    {
        var ct = TestContext.Current.CancellationToken;
        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "vendors",
            "id",
            IsPrimaryKeyPii: false);

        var result = await _relationalExecutor.ExecuteAsync(
            target,
            [new UniqueColumnRule("r_tax_unique", "tax_id", Severity.High)],
            _fingerprinter,
            ct);

        result.TotalRows.ShouldBe(10);
        result.Issues.Count.ShouldBe(1);

        var issue = result.Issues[0];
        issue.RuleId.ShouldBe("r_tax_unique");
        issue.IssueType.ShouldBe(IssueType.Uniqueness);
        issue.DiagnosticCode.ShouldBe(DiagnosticCode.DuplicateKey);
        issue.ExecutionMode.ShouldBe(RuleExecutionMode.RelationalAggregate);
        issue.FailedCount.ShouldBe(5);
        issue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        issue.Locators.Select(l => l.SurrogatePkValue).ShouldBe(["6", "7", "8", "9", "10"]);
    }

    [Fact]
    public async Task SpecialIdentifiersWithSpacesAndDollar_WorkWithPiiGuardAnd100SampleCap()
    {
        var ct = TestContext.Current.CancellationToken;
        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "CRONUS USA$Customer",
            "Customer Email",
            IsPrimaryKeyPii: false); // Leave false intentionally to verify PiiKeyGuard blocks "Customer Email" automatically.

        var scalarResult = await _scalarExecutor.ExecuteAsync(
            target,
            [
                new NotNullOrEmptyRule("r_tax_notnull", "Cust$Tax Id"),
                new NotNullOrEmptyRule("r_bulk_notnull", "Bulk$Note")
            ],
            _fingerprinter,
            ct);

        var relationalResult = await _relationalExecutor.ExecuteAsync(
            target,
            [new UniqueColumnRule("r_tax_unique", "Cust$Tax Id")],
            _fingerprinter,
            ct);

        scalarResult.TotalRows.ShouldBe(120);
        scalarResult.Issues.Count.ShouldBe(2);
        scalarResult.Issues[0].FailedCount.ShouldBe(15);
        scalarResult.Issues[0].Locators.Count.ShouldBe(15);
        scalarResult.Issues[1].FailedCount.ShouldBe(110);
        scalarResult.Issues[1].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        scalarResult.Issues[1].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        scalarResult.Issues[1].Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);

        relationalResult.TotalRows.ShouldBe(120);
        relationalResult.Issues.Count.ShouldBe(1);
        relationalResult.Issues[0].FailedCount.ShouldBe(105);
        relationalResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        relationalResult.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        relationalResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null);
    }

    [Fact]
    public async Task SqliteTargetDialect_EnforcesReadOnlySession()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var conn = await _sqliteDialect.OpenReadOnlyConnectionAsync(_connectionString, ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM customers;";

        var ex = await Should.ThrowAsync<SqliteException>(() => cmd.ExecuteNonQueryAsync(ct));
        ex.SqliteErrorCode.ShouldBe(8); // SQLITE_READONLY
    }

    [Fact]
    public async Task LegacyAccounts_WithEmailKeysPastLimit100_DowngradesAndScrubsAcrossBothExecutors()
    {
        var ct = TestContext.Current.CancellationToken;

        await using (var conn = new SqliteConnection(_connectionString))
        {
            await conn.OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE legacy_accounts_email_tail (
                    account_key TEXT PRIMARY KEY,
                    email TEXT NULL,
                    code TEXT NULL
                );
                """;
            await cmd.ExecuteNonQueryAsync(ct);

            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var insert = conn.CreateCommand();
            insert.Transaction = tx;
            insert.CommandText = """INSERT INTO legacy_accounts_email_tail (account_key, email, code) VALUES (@pk, NULL, @code);""";
            var pkParam = insert.Parameters.Add("@pk", SqliteType.Text);
            var codeParam = insert.Parameters.Add("@code", SqliteType.Text);

            // First 100 rows (lexicographically) are small integers "1".."100".
            for (var i = 1; i <= 100; i++)
            {
                pkParam.Value = i.ToString(CultureInfo.InvariantCulture);
                codeParam.Value = "DUP-SURROGATE";
                await insert.ExecuteNonQueryAsync(ct);
            }

            // Remaining 150 rows sit past the LIMIT 100 sample cap with email natural keys.
            for (var i = 1; i <= 150; i++)
            {
                pkParam.Value = $"alice{i:000}@acme.com";
                codeParam.Value = "DUP-EMAIL";
                await insert.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
        }

        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "legacy_accounts_email_tail",
            "account_key",
            IsPrimaryKeyPii: false);

        var scalarResult = await _scalarExecutor.ExecuteAsync(
            target,
            [new NotNullOrEmptyRule("r_email_null", "email")],
            _fingerprinter,
            ct);

        scalarResult.TotalRows.ShouldBe(250);
        scalarResult.Issues.Count.ShouldBe(1);
        scalarResult.Issues[0].FailedCount.ShouldBe(250);
        scalarResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        scalarResult.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        scalarResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);

        var relationalResult = await _relationalExecutor.ExecuteAsync(
            target,
            [new UniqueColumnRule("r_code_unique", "code")],
            _fingerprinter,
            ct);

        relationalResult.TotalRows.ShouldBe(250);
        relationalResult.Issues.Count.ShouldBe(1);
        relationalResult.Issues[0].FailedCount.ShouldBe(250);
        relationalResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        relationalResult.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        relationalResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);
    }

    [Fact]
    public async Task LegacyAccounts_With9To16DigitNaturalKeysPastLimit100_DowngradesAndScrubsAcrossBothExecutors()
    {
        var ct = TestContext.Current.CancellationToken;
        string[] naturalKeyPiiValues =
        [
            "123456789",        // 9-digit SSN
            "234567890123",     // 12-digit Aadhaar
            "1850101123456",    // 13-digit CNP
            "4532015112830366"  // 16-digit PAN
        ];

        await using (var conn = new SqliteConnection(_connectionString))
        {
            await conn.OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE legacy_accounts_numeric_pii (
                    account_key INTEGER PRIMARY KEY,
                    email TEXT NULL,
                    code TEXT NULL
                );
                CREATE TABLE orders_snowflake (
                    order_id INTEGER PRIMARY KEY,
                    email TEXT NULL
                );
                """;
            await cmd.ExecuteNonQueryAsync(ct);

            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
            await using var insert = conn.CreateCommand();
            insert.Transaction = tx;
            insert.CommandText = """INSERT INTO legacy_accounts_numeric_pii (account_key, email, code) VALUES (@pk, NULL, @code);""";
            var pkParam = insert.Parameters.Add("@pk", SqliteType.Integer);
            var codeParam = insert.Parameters.Add("@code", SqliteType.Text);

            for (var i = 1; i <= 100; i++)
            {
                pkParam.Value = i;
                codeParam.Value = "DUP-1";
                await insert.ExecuteNonQueryAsync(ct);
            }

            foreach (var piiKey in naturalKeyPiiValues)
            {
                pkParam.Value = long.Parse(piiKey, CultureInfo.InvariantCulture);
                codeParam.Value = "DUP-2";
                await insert.ExecuteNonQueryAsync(ct);
            }

            await using var insertSnowflake = conn.CreateCommand();
            insertSnowflake.Transaction = tx;
            insertSnowflake.CommandText = """INSERT INTO orders_snowflake (order_id, email) VALUES (@pk, NULL);""";
            var sfPkParam = insertSnowflake.Parameters.Add("@pk", SqliteType.Integer);
            for (var i = 1; i <= 105; i++)
            {
                sfPkParam.Value = 1234567890123456000L + i;
                await insertSnowflake.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
        }

        var legacyTarget = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "legacy_accounts_numeric_pii",
            "account_key",
            IsPrimaryKeyPii: false);

        var scalarResult = await _scalarExecutor.ExecuteAsync(
            legacyTarget,
            [new NotNullOrEmptyRule("r_email_null", "email")],
            _fingerprinter,
            ct);

        scalarResult.TotalRows.ShouldBe(104);
        scalarResult.Issues.Count.ShouldBe(1);
        scalarResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        scalarResult.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        scalarResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);

        var relationalResult = await _relationalExecutor.ExecuteAsync(
            legacyTarget,
            [new UniqueColumnRule("r_code_unique", "code")],
            _fingerprinter,
            ct);

        relationalResult.TotalRows.ShouldBe(104);
        relationalResult.Issues.Count.ShouldBe(1);
        relationalResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        relationalResult.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        relationalResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null && l.RowFingerprintHmac.Length == 64);

        // Explicit surrogate ID column ("order_id") keeps 19-digit Snowflake IDs intact.
        var snowflakeTarget = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "orders_snowflake",
            "order_id",
            IsPrimaryKeyPii: false);

        var snowflakeResult = await _scalarExecutor.ExecuteAsync(
            snowflakeTarget,
            [new NotNullOrEmptyRule("r_sf_email_null", "email")],
            _fingerprinter,
            ct);

        snowflakeResult.TotalRows.ShouldBe(105);
        snowflakeResult.Issues.Count.ShouldBe(1);
        snowflakeResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        snowflakeResult.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        snowflakeResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue != null);
    }

    [Fact]
    public async Task NullPrimaryKeyRows_DowngradeToEphemeralPredicateOnly_AcrossBothExecutors()
    {
        var ct = TestContext.Current.CancellationToken;

        await using (var conn = new SqliteConnection(_connectionString))
        {
            await conn.OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE null_pk_only (
                    id INTEGER NULL,
                    email TEXT NULL,
                    code TEXT NULL
                );
                INSERT INTO null_pk_only (id, email, code) VALUES
                    (NULL, NULL, 'DUP'),
                    (NULL, NULL, 'DUP');

                CREATE TABLE mixed_null_pk (
                    id INTEGER NULL,
                    email TEXT NULL,
                    code TEXT NULL
                );
                INSERT INTO mixed_null_pk (id, email, code) VALUES
                    (1, NULL, 'DUP'),
                    (NULL, NULL, 'DUP');
                """;
            await cmd.ExecuteNonQueryAsync(ct);
        }

        foreach (var tableName in new[] { "null_pk_only", "mixed_null_pk" })
        {
            var target = new ValidationTarget(
                Guid.NewGuid(),
                DatabaseDialect.Sqlite,
                _connectionString,
                "main",
                tableName,
                "id",
                IsPrimaryKeyPii: false);

            var scalarResult = await _scalarExecutor.ExecuteAsync(
                target,
                [new NotNullOrEmptyRule("r_email", "email")],
                _fingerprinter,
                ct);

            scalarResult.Issues.Count.ShouldBe(1);
            scalarResult.Issues[0].FailedCount.ShouldBe(2);
            scalarResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
            scalarResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null);

            var relationalResult = await _relationalExecutor.ExecuteAsync(
                target,
                [new UniqueColumnRule("r_code", "code")],
                _fingerprinter,
                ct);

            relationalResult.Issues.Count.ShouldBe(1);
            relationalResult.Issues[0].FailedCount.ShouldBe(2);
            relationalResult.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
            relationalResult.Issues[0].Locators.ShouldAllBe(l => l.SurrogatePkValue == null);
        }
    }

    [Fact]
    public async Task DuplicatePrimaryKeys_UseDistinctSampling_AndOver100DuplicateGroupsRemainDeterministic()
    {
        var ct = TestContext.Current.CancellationToken;

        await using (var conn = new SqliteConnection(_connectionString))
        {
            await conn.OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE dup_pk_rows (
                    id INTEGER NULL,
                    email TEXT NULL,
                    code TEXT NULL
                );
                CREATE TABLE deterministic_dups_a (
                    id INTEGER PRIMARY KEY,
                    code TEXT NOT NULL
                );
                CREATE TABLE deterministic_dups_b (
                    id INTEGER PRIMARY KEY,
                    code TEXT NOT NULL
                );
                """;
            await cmd.ExecuteNonQueryAsync(ct);

            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);

            await using var insertDupPk = conn.CreateCommand();
            insertDupPk.Transaction = tx;
            insertDupPk.CommandText = "INSERT INTO dup_pk_rows (id, email, code) VALUES (@id, NULL, 'DUP');";
            var dupIdParam = insertDupPk.Parameters.Add("@id", SqliteType.Integer);
            for (var i = 0; i < 120; i++)
            {
                dupIdParam.Value = 1;
                await insertDupPk.ExecuteNonQueryAsync(ct);
            }
            dupIdParam.Value = 2;
            await insertDupPk.ExecuteNonQueryAsync(ct);

            // Seed 120 duplicate groups in opposite order across tables A and B.
            await using var insertA = conn.CreateCommand();
            insertA.Transaction = tx;
            insertA.CommandText = "INSERT INTO deterministic_dups_a (id, code) VALUES (@id, @code);";
            var aId = insertA.Parameters.Add("@id", SqliteType.Integer);
            var aCode = insertA.Parameters.Add("@code", SqliteType.Text);

            await using var insertB = conn.CreateCommand();
            insertB.Transaction = tx;
            insertB.CommandText = "INSERT INTO deterministic_dups_b (id, code) VALUES (@id, @code);";
            var bId = insertB.Parameters.Add("@id", SqliteType.Integer);
            var bCode = insertB.Parameters.Add("@code", SqliteType.Text);

            for (var g = 1; g <= 120; g++)
            {
                var codeVal = $"GRP-{g:000}";
                aId.Value = g * 2 - 1;
                aCode.Value = codeVal;
                await insertA.ExecuteNonQueryAsync(ct);
                aId.Value = g * 2;
                await insertA.ExecuteNonQueryAsync(ct);
            }

            for (var g = 120; g >= 1; g--)
            {
                var codeVal = $"GRP-{g:000}";
                bId.Value = g * 2;
                bCode.Value = codeVal;
                await insertB.ExecuteNonQueryAsync(ct);
                bId.Value = g * 2 - 1;
                await insertB.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
        }

        var dupPkTarget = new ValidationTarget(
            Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "main", "dup_pk_rows", "id", false);

        var scalarDupPk = await _scalarExecutor.ExecuteAsync(
            dupPkTarget, [new NotNullOrEmptyRule("r_email", "email")], _fingerprinter, ct);
        scalarDupPk.Issues[0].Locators.Select(l => l.SurrogatePkValue).ShouldBe(["1", "2"]);

        var relationalDupPk = await _relationalExecutor.ExecuteAsync(
            dupPkTarget, [new UniqueColumnRule("r_code", "code")], _fingerprinter, ct);
        relationalDupPk.Issues[0].Locators.Select(l => l.SurrogatePkValue).ShouldBe(["1", "2"]);

        var detTargetA = new ValidationTarget(
            Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "main", "deterministic_dups_a", "id", false);
        var detTargetB = new ValidationTarget(
            Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "main", "deterministic_dups_b", "id", false);

        var resA = await _relationalExecutor.ExecuteAsync(
            detTargetA, [new UniqueColumnRule("r_code", "code")], _fingerprinter, ct);
        var resB = await _relationalExecutor.ExecuteAsync(
            detTargetB, [new UniqueColumnRule("r_code", "code")], _fingerprinter, ct);

        resA.Issues[0].Locators.Count.ShouldBe(PiiKeyGuard.MaxSampleLocators);
        resB.Issues[0].Locators.Select(l => l.SurrogatePkValue)
            .ShouldBe(resA.Issues[0].Locators.Select(l => l.SurrogatePkValue));
    }

    [Fact]
    public async Task BusinessCentralColumnNames_ExecuteEndToEndOnSqlite()
    {
        var ct = TestContext.Current.CancellationToken;

        await using (var conn = new SqliteConnection(_connectionString))
        {
            await conn.OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE "BC Customer" (
                    "No." TEXT PRIMARY KEY,
                    "E-Mail" TEXT NULL,
                    "VAT Registration No." TEXT NULL,
                    "G/L Account No." TEXT NULL,
                    "Amount (LCY)" REAL NULL
                );
                INSERT INTO "BC Customer" ("No.", "E-Mail", "VAT Registration No.", "G/L Account No.", "Amount (LCY)") VALUES
                    ('1000', NULL, 'VAT-1', '10100', 12.5),
                    ('2000', 'ok@bc.test', 'VAT-1', '10200', NULL);
                """;
            await cmd.ExecuteNonQueryAsync(ct);
        }

        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.Sqlite,
            _connectionString,
            "main",
            "BC Customer",
            "No.",
            IsPrimaryKeyPii: false);

        var scalarResult = await _scalarExecutor.ExecuteAsync(
            target,
            [
                new NotNullOrEmptyRule("r_email", "E-Mail"),
                new NotNullOrEmptyRule("r_amt", "Amount (LCY)"),
                new NotNullOrEmptyRule("r_gl", "G/L Account No.")
            ],
            _fingerprinter,
            ct);

        scalarResult.TotalRows.ShouldBe(2);
        scalarResult.Issues.Count.ShouldBe(2);

        var relationalResult = await _relationalExecutor.ExecuteAsync(
            target,
            [new UniqueColumnRule("r_vat", "VAT Registration No.")],
            _fingerprinter,
            ct);

        relationalResult.Issues.Count.ShouldBe(1);
        relationalResult.Issues[0].FailedCount.ShouldBe(2);
    }

    [Fact]
    public async Task SqliteTargetDialect_CancelsCpuBoundRecursiveSelectQuery_WithinOneSecond()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var conn = await _sqliteDialect.OpenReadOnlyConnectionAsync(_connectionString, ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH RECURSIVE cnt(x) AS (
                SELECT 1
                UNION ALL
                SELECT x + 1 FROM cnt WHERE x < 1000000000
            )
            SELECT COUNT(*) FROM cnt;
            """;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromMilliseconds(150));

        var sw = Stopwatch.StartNew();
        await Should.ThrowAsync<OperationCanceledException>(() => cmd.ExecuteScalarAsync(cts.Token));
        sw.Stop();
        sw.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task SqliteTargetDialect_QualifiesMainSchemaToPreventTempTableShadowing_AndProducesIdenticalHmacAcrossIdentifierCasing()
    {
        var ct = TestContext.Current.CancellationToken;

        _sqliteDialect.FormatTableName(null, "customers").ShouldBe("\"main\".\"customers\"");
        _sqliteDialect.FormatTableName("MAIN", "customers").ShouldBe("\"main\".\"customers\"");

        var scalarLower = await _scalarExecutor.ExecuteAsync(
            new ValidationTarget(Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "main", "customers", "id", IsPrimaryKeyPii: true),
            [new NotNullOrEmptyRule("r_email", "email")],
            _fingerprinter,
            ct);

        var scalarUpper = await _scalarExecutor.ExecuteAsync(
            new ValidationTarget(Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "MAIN", "CUSTOMERS", "ID", IsPrimaryKeyPii: true),
            [new NotNullOrEmptyRule("r_email", "EMAIL")],
            _fingerprinter,
            ct);

        scalarUpper.Issues[0].Locators.Select(l => l.RowFingerprintHmac)
            .ShouldBe(scalarLower.Issues[0].Locators.Select(l => l.RowFingerprintHmac));

        var relLower = await _relationalExecutor.ExecuteAsync(
            new ValidationTarget(Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "main", "vendors", "id", IsPrimaryKeyPii: true),
            [new UniqueColumnRule("r_tax", "tax_id")],
            _fingerprinter,
            ct);

        var relUpper = await _relationalExecutor.ExecuteAsync(
            new ValidationTarget(Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "MAIN", "VENDORS", "ID", IsPrimaryKeyPii: true),
            [new UniqueColumnRule("r_tax", "TAX_ID")],
            _fingerprinter,
            ct);

        relUpper.Issues[0].Locators.Select(l => l.RowFingerprintHmac)
            .ShouldBe(relLower.Issues[0].Locators.Select(l => l.RowFingerprintHmac));

        HmacFingerprinter.ResolveEffectiveSchema(DatabaseDialect.SqlServer, null).ShouldBe("dbo");

        var scalarBlankSchema = await _scalarExecutor.ExecuteAsync(
            new ValidationTarget(Guid.NewGuid(), DatabaseDialect.Sqlite, _connectionString, "", "customers", "id", IsPrimaryKeyPii: true),
            [new NotNullOrEmptyRule("r_email", "email")],
            _fingerprinter,
            ct);

        scalarBlankSchema.Issues[0].Locators.Select(l => l.RowFingerprintHmac)
            .ShouldBe(scalarLower.Issues[0].Locators.Select(l => l.RowFingerprintHmac));
    }
}
