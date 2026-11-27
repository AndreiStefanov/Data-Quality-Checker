using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Infrastructure.Dialects;
using DataQualityChecker.Presentation.Api;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Shouldly;
using Testcontainers.PostgreSql;
using Xunit;

namespace DataQualityChecker.Tests.Application.Validation;

[Collection(DataQualityChecker.Tests.Presentation.Cli.ProcessGlobalTestGroup.Name)]
public sealed class PostgresLiveIntegrationTests(PostgresContainerFixture fixture)
    : IClassFixture<PostgresContainerFixture>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "dqc-pg-live-tests",
        Guid.NewGuid().ToString("N"));

    private string _stateDbPath = string.Empty;
    private string _stateConnStr = string.Empty;
    private readonly List<string> _createdSchemas = [];
    private readonly List<string> _createdPublicTables = [];

    public ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        _stateDbPath = Path.Combine(_tempDir, "App_Data", $"dqc_pg_{Guid.NewGuid():N}.db");
        _stateConnStr = $"Data Source={_stateDbPath}";
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var table in _createdPublicTables)
        {
            await ExecuteAdminSqlAsync($"DROP TABLE IF EXISTS \"public\".\"{table}\" CASCADE;");
        }

        foreach (var schema in _createdSchemas)
        {
            await ExecuteAdminSqlAsync($"DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;");
        }

        NpgsqlConnection.ClearAllPools();
        SqliteConnection.ClearAllPools();

        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task PkRoundTrips_BigIntUuidVarcharAndOver100Rows_ExecuteCleanlyWithout42883Errors()
    {
        var ct = TestContext.Current.CancellationToken;
        var schema = await CreateTestSchemaAsync(ct);

        await ExecuteAdminSqlAsync(
            $"""
            CREATE TABLE "{schema}"."orders_bigint" (
                "id" BIGINT PRIMARY KEY,
                "customer_name" TEXT NOT NULL,
                "email" TEXT NULL,
                "tax_code" TEXT NULL
            );
            INSERT INTO "{schema}"."orders_bigint" ("id", "customer_name", "email", "tax_code") VALUES
                (9000000001, 'Alice BigInt', NULL, 'TX-DUP-01'),
                (9000000002, 'Bob BigInt', '   ', 'TX-DUP-01'),
                (9000000003, 'Carol BigInt', 'carol@pgcorp.test', NULL),
                (9000000004, 'Dave BigInt', 'dave@pgcorp.test', NULL);

            CREATE TABLE "{schema}"."events_uuid" (
                "id" UUID PRIMARY KEY,
                "label" TEXT NULL,
                "dedup_key" TEXT NULL
            );
            INSERT INTO "{schema}"."events_uuid" ("id", "label", "dedup_key") VALUES
                ('11111111-1111-1111-1111-111111111111', NULL, 'DK-1'),
                ('22222222-2222-2222-2222-222222222222', '   ', 'DK-1'),
                ('33333333-3333-3333-3333-333333333333', 'ok', 'DK-2');

            CREATE TABLE "{schema}"."varchar_digit_pk" (
                "id" VARCHAR(36) PRIMARY KEY,
                "full_name" TEXT NOT NULL,
                "email" TEXT NULL
            );
            INSERT INTO "{schema}"."varchar_digit_pk" ("id", "full_name", "email") VALUES
                ('1001', 'Digit One', NULL),
                ('1002', 'Digit Two', ''),
                ('1003', 'Digit Three', 'digit3@pgcorp.test');

            CREATE TABLE "{schema}"."varchar_uuid_pk" (
                "id" VARCHAR(36) PRIMARY KEY,
                "full_name" TEXT NOT NULL,
                "email" TEXT NULL
            );
            INSERT INTO "{schema}"."varchar_uuid_pk" ("id", "full_name", "email") VALUES
                ('550e8400-e29b-41d4-a716-446655440000', 'Uuid Str One', NULL),
                ('660e8400-e29b-41d4-a716-446655440001', 'Uuid Str Two', '   '),
                ('770e8400-e29b-41d4-a716-446655440002', 'Uuid Str Three', 'uuid3@pgcorp.test');

            CREATE TABLE "{schema}"."bulk_105_rows" (
                "id" BIGINT PRIMARY KEY,
                "email" TEXT NULL,
                "dup_bucket" TEXT NULL
            );
            INSERT INTO "{schema}"."bulk_105_rows" ("id", "email", "dup_bucket")
            SELECT
                9000001000 + g,
                NULL,
                'BUCKET-' || ((g - 1) / 3)::TEXT
            FROM generate_series(1, 105) AS g;

            CREATE TABLE "{schema}"."bulk_105_late_nonsurrogate" (
                "id" TEXT PRIMARY KEY,
                "email" TEXT NULL,
                "dup_bucket" TEXT NULL
            );
            INSERT INTO "{schema}"."bulk_105_late_nonsurrogate" ("id", "email", "dup_bucket")
            SELECT
                (1000 + g)::TEXT,
                NULL,
                'DUP-' || ((g - 1) / 3)::TEXT
            FROM generate_series(1, 104) AS g;
            INSERT INTO "{schema}"."bulk_105_late_nonsurrogate" ("id", "email", "dup_bucket") VALUES
                ('z-non-surrogate-105', NULL, 'DUP-0');

            CREATE TABLE "{schema}"."subscribers_text_pii" (
                "email" TEXT PRIMARY KEY,
                "status" TEXT NULL
            );
            INSERT INTO "{schema}"."subscribers_text_pii" ("email", "status") VALUES
                ('jane.doe@pgcorp.test', NULL),
                ('john.smith@pgcorp.test', 'active'),
                ('ops.blank@pgcorp.test', '   ');
            """,
            ct);
        await GrantReaderAccessToSchemaAsync(schema, ct);

        await using var factory = CreateFactory();
        using var client = factory.CreateClient();

        // 1. BIGINT (> Int32.MaxValue) PK round-trip: NotNullColumns + UniqueColumns -> SurrogatePkSample -> masked & unmasked preview
        var bigIntScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG BigInt PK",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "orders_bigint",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["email"],
                UniqueColumns: ["tax_code"]),
            ct);

        bigIntScan.TotalRecords.ShouldBe(4);
        bigIntScan.Issues.Count.ShouldBe(2);
        var bigIntEmailIssue = bigIntScan.Issues.Single(i => i.ColumnName == "email");
        bigIntEmailIssue.FailedCount.ShouldBe(2);
        bigIntEmailIssue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var bigIntTaxIssue = bigIntScan.Issues.Single(i => i.ColumnName == "tax_code");
        bigIntTaxIssue.FailedCount.ShouldBe(2);
        bigIntTaxIssue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var bigIntMasked = await PostPreviewAsync(client, bigIntScan.RunId, bigIntTaxIssue.IssueId, unmask: false, ct);
        bigIntMasked.StrategyUsed.ShouldBe(LocatorStrategy.SurrogatePkSample);
        bigIntMasked.Masked.ShouldBeTrue();
        bigIntMasked.Rows.Count.ShouldBe(2);
        bigIntMasked.Rows.Select(r => r["id"]?.ToString()).ShouldBe(["9000000001", "9000000002"]);
        bigIntMasked.Rows[0]["customer_name"]?.ToString().ShouldBe("A***nt");
        bigIntMasked.Rows[0]["tax_code"]?.ToString().ShouldBe("T***01");

        var bigIntUnmasked = await PostPreviewAsync(client, bigIntScan.RunId, bigIntTaxIssue.IssueId, unmask: true, ct);
        bigIntUnmasked.Masked.ShouldBeFalse();
        bigIntUnmasked.Rows[0]["customer_name"]?.ToString().ShouldBe("Alice BigInt");
        bigIntUnmasked.Rows[0]["tax_code"]?.ToString().ShouldBe("TX-DUP-01");

        // 2. UUID PK round-trip
        var uuidScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG UUID PK",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "events_uuid",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["label"],
                UniqueColumns: ["dedup_key"]),
            ct);

        uuidScan.TotalRecords.ShouldBe(3);
        uuidScan.Issues.Count.ShouldBe(2);
        var uuidLabelIssue = uuidScan.Issues.Single(i => i.ColumnName == "label");
        uuidLabelIssue.FailedCount.ShouldBe(2);
        uuidLabelIssue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var uuidMasked = await PostPreviewAsync(client, uuidScan.RunId, uuidLabelIssue.IssueId, unmask: false, ct);
        uuidMasked.StrategyUsed.ShouldBe(LocatorStrategy.SurrogatePkSample);
        uuidMasked.Masked.ShouldBeTrue();
        uuidMasked.Rows.Count.ShouldBe(2);
        uuidMasked.Rows.Select(r => r["id"]?.ToString()).ShouldBe(
        [
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222"
        ]);
        uuidMasked.Rows[0]["dedup_key"]?.ToString().ShouldBe("***");
        uuidMasked.Rows[1]["label"]?.ToString().ShouldBe("[WHITESPACE]");

        var uuidUnmasked = await PostPreviewAsync(client, uuidScan.RunId, uuidLabelIssue.IssueId, unmask: true, ct);
        uuidUnmasked.Masked.ShouldBeFalse();
        uuidUnmasked.Rows[0]["dedup_key"]?.ToString().ShouldBe("DK-1");

        // 3a. VARCHAR(36) PK with digit strings ("1001", "1002") -> pg_attribute resolves varchar -> string[] (no 42883)
        var varcharDigitScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG Varchar Digit PK",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "varchar_digit_pk",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["email"]),
            ct);

        varcharDigitScan.Issues.Count.ShouldBe(1);
        varcharDigitScan.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        var varcharDigitPreview = await PostPreviewAsync(
            client,
            varcharDigitScan.RunId,
            varcharDigitScan.Issues[0].IssueId,
            unmask: false,
            ct);
        varcharDigitPreview.Rows.Count.ShouldBe(2);
        varcharDigitPreview.Rows.Select(r => r["id"]?.ToString()).ShouldBe(["1001", "1002"]);
        varcharDigitPreview.Rows[0]["full_name"]?.ToString().ShouldBe("D***ne");

        // 3b. VARCHAR(36) PK with UUID strings -> pg_attribute resolves varchar -> string[] (no 42883)
        var varcharUuidScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG Varchar UUID PK",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "varchar_uuid_pk",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["email"]),
            ct);

        varcharUuidScan.Issues.Count.ShouldBe(1);
        varcharUuidScan.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        var varcharUuidPreview = await PostPreviewAsync(
            client,
            varcharUuidScan.RunId,
            varcharUuidScan.Issues[0].IssueId,
            unmask: true,
            ct);
        varcharUuidPreview.Rows.Count.ShouldBe(2);
        varcharUuidPreview.Rows.Select(r => r["id"]?.ToString()).ShouldBe(
        [
            "550e8400-e29b-41d4-a716-446655440000",
            "660e8400-e29b-41d4-a716-446655440001"
        ]);
        varcharUuidPreview.Rows[0]["full_name"]?.ToString().ShouldBe("Uuid Str One");

        // 4. > 100 failing rows (105 rows) so both scalar and unique POSIX !~ probes execute against real PostgreSQL 17
        var bulkScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG 105 Bulk Probe",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "bulk_105_rows",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["email"],
                UniqueColumns: ["dup_bucket"]),
            ct);

        bulkScan.TotalRecords.ShouldBe(105);
        bulkScan.Issues.Count.ShouldBe(2);
        foreach (var issue in bulkScan.Issues)
        {
            issue.FailedCount.ShouldBe(105);
            issue.SampleLocatorCount.ShouldBe(PiiKeyGuard.MaxSampleLocators);
            issue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);
        }

        // 4b. > 100 failing rows where row #105 is non-surrogate -> POSIX !~ probe detects it and downgrades to EphemeralPredicateOnly
        var lateProbeScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG 105 Late Non-Surrogate Probe",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "bulk_105_late_nonsurrogate",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["email"],
                UniqueColumns: ["dup_bucket"]),
            ct);

        lateProbeScan.TotalRecords.ShouldBe(105);
        lateProbeScan.Issues.Count.ShouldBe(2);
        foreach (var issue in lateProbeScan.Issues)
        {
            issue.FailedCount.ShouldBe(105);
            issue.SampleLocatorCount.ShouldBe(PiiKeyGuard.MaxSampleLocators);
            issue.LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        }

        // 5. TEXT PII PK -> EphemeralPredicateOnly + PK masked by default, unmasked on demand
        var piiScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG Text PII PK",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "subscribers_text_pii",
                PrimaryKeyColumn: "email",
                IsPrimaryKeyPii: true,
                NotNullColumns: ["status"]),
            ct);

        piiScan.Issues.Count.ShouldBe(1);
        piiScan.Issues[0].FailedCount.ShouldBe(2);
        piiScan.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        piiScan.Issues[0].SampleLocatorCount.ShouldBe(2);

        var piiMasked = await PostPreviewAsync(client, piiScan.RunId, piiScan.Issues[0].IssueId, unmask: false, ct);
        piiMasked.StrategyUsed.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        piiMasked.Masked.ShouldBeTrue();
        piiMasked.Rows.Select(r => r["email"]?.ToString()).ShouldBe(
        [
            "j***@pgcorp.test",
            "o***@pgcorp.test"
        ]);

        var piiUnmasked = await PostPreviewAsync(client, piiScan.RunId, piiScan.Issues[0].IssueId, unmask: true, ct);
        piiUnmasked.Masked.ShouldBeFalse();
        piiUnmasked.Rows.Select(r => r["email"]?.ToString()).ShouldBe(
        [
            "jane.doe@pgcorp.test",
            "ops.blank@pgcorp.test"
        ]);
    }

    [Fact]
    public async Task ReadOnlyAndSnapshotEnforcement_RejectsWritesWith25006_AndPreservesRepeatableReadSnapshot()
    {
        var ct = TestContext.Current.CancellationToken;
        var schema = await CreateTestSchemaAsync(ct);

        await ExecuteAdminSqlAsync(
            $"""
            CREATE TABLE "{schema}"."snapshot_orders" (
                "id" BIGINT PRIMARY KEY,
                "email" TEXT NULL,
                "code" TEXT NULL
            );
            INSERT INTO "{schema}"."snapshot_orders" ("id", "email", "code") VALUES
                (1, NULL, 'C-1'),
                (2, 'ok@pgcorp.test', 'C-2');
            """,
            ct);
        await GrantReaderAccessToSchemaAsync(schema, ct);

        var dialect = new PostgresDialect();
        var dialectFactory = new SqlDialectFactory([dialect]);
        var scalarExecutor = new ScalarBatchExecutor(dialectFactory, new ScalarRuleCompiler());
        var relationalExecutor = new RelationalRuleExecutor(dialectFactory);
        var fingerprinter = new HmacFingerprinter("dqc-pg-snapshot-test-hmac-secret-32b");

        await using var roConn = await dialect.OpenReadOnlyConnectionAsync(fixture.AdminConnectionString, ct);
        await using var roTx = await dialect.BeginReadOnlyTransactionAsync(roConn, ct);

        // 1. Attempt INSERT & UPDATE inside read-only transaction -> PostgresException 25006 (read_only_sql_transaction)
        await using (var insertCmd = roConn.CreateCommand())
        {
            insertCmd.Transaction = roTx;
            insertCmd.CommandText = $"""INSERT INTO "{schema}"."snapshot_orders" ("id", "email", "code") VALUES (99, 'x@y.z', 'C-99');""";
            var insertEx = await Should.ThrowAsync<PostgresException>(() => insertCmd.ExecuteNonQueryAsync(ct));
            insertEx.SqlState.ShouldBe("25006");
        }

        // PostgreSQL marks the current transaction aborted after an error inside it; start a clean read-only tx for UPDATE + snapshot proof.
        if (roTx is not null)
        {
            await roTx.DisposeAsync();
        }

        await using var snapshotTx = await dialect.BeginReadOnlyTransactionAsync(roConn, ct);
        snapshotTx.ShouldNotBeNull();

        await using (var updateCmd = roConn.CreateCommand())
        {
            updateCmd.Transaction = snapshotTx;
            updateCmd.CommandText = $"""UPDATE "{schema}"."snapshot_orders" SET "email" = 'mutated' WHERE "id" = 1;""";
            var updateEx = await Should.ThrowAsync<PostgresException>(() => updateCmd.ExecuteNonQueryAsync(ct));
            updateEx.SqlState.ShouldBe("25006");
        }

        await snapshotTx.DisposeAsync();
        await using var isolatedTx = await dialect.BeginReadOnlyTransactionAsync(roConn, ct);
        isolatedTx.ShouldNotBeNull();

        var target = new ValidationTarget(
            Guid.NewGuid(),
            DatabaseDialect.PostgreSql,
            fixture.AdminConnectionString,
            schema,
            "snapshot_orders",
            "id",
            IsPrimaryKeyPii: false);

        // 2. Establish REPEATABLE READ snapshot with initial query (ScalarBatchExecutor)
        var initialScalar = await scalarExecutor.ExecuteAsync(
            target,
            [new NotNullOrEmptyRule("r_email", "email", Severity.High)],
            fingerprinter,
            roConn,
            isolatedTx,
            ct);
        initialScalar.TotalRows.ShouldBe(2);

        // 3. Commit an INSERT on a separate concurrent connection
        await using (var writerConn = new NpgsqlConnection(fixture.AdminConnectionString))
        {
            await writerConn.OpenAsync(ct);
            await using var writerCmd = writerConn.CreateCommand();
            writerCmd.CommandText = $"""INSERT INTO "{schema}"."snapshot_orders" ("id", "email", "code") VALUES (3, NULL, 'C-1');""";
            await writerCmd.ExecuteNonQueryAsync(ct);
        }

        // 4. Subsequent query (RelationalRuleExecutor + COUNT(*)) inside the original REPEATABLE READ transaction still sees 2 rows
        var isolatedRelational = await relationalExecutor.ExecuteAsync(
            target,
            [new UniqueColumnRule("r_code", "code", Severity.High)],
            fingerprinter,
            roConn,
            isolatedTx,
            ct);
        isolatedRelational.TotalRows.ShouldBe(2);
        isolatedRelational.Issues.Count.ShouldBe(0);

        await using (var countCmd = roConn.CreateCommand())
        {
            countCmd.Transaction = isolatedTx;
            countCmd.CommandText = $"""SELECT COUNT(*) FROM "{schema}"."snapshot_orders";""";
            var snapshotCount = Convert.ToInt64(await countCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            snapshotCount.ShouldBe(2L);
        }

        // 5. Fresh connection sees the newly committed 3rd row
        await using (var freshConn = new NpgsqlConnection(fixture.AdminConnectionString))
        {
            await freshConn.OpenAsync(ct);
            await using var freshCmd = freshConn.CreateCommand();
            freshCmd.CommandText = $"""SELECT COUNT(*) FROM "{schema}"."snapshot_orders";""";
            var freshCount = Convert.ToInt64(await freshCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            freshCount.ShouldBe(3L);
        }
    }

    [Fact]
    public async Task Identifiers63Bytes_AndBusinessCentralNames_And64ByteRejection_WorkEndToEnd()
    {
        var ct = TestContext.Current.CancellationToken;
        var col63 = "col_" + new string('x', 59);
        Encoding.UTF8.GetByteCount(col63).ShouldBe(63);

        var col64 = "col_" + new string('x', 60);
        Encoding.UTF8.GetByteCount(col64).ShouldBe(64);

        var schema = await CreateTestSchemaAsync(ct);
        const string bcTable = "CRONUS USA$Customer";
        _createdPublicTables.Add(bcTable);

        await ExecuteAdminSqlAsync(
            $"""
            CREATE TABLE "{schema}"."exact_63_bytes" (
                "id" BIGINT PRIMARY KEY,
                "{col63}" TEXT NULL
            );
            INSERT INTO "{schema}"."exact_63_bytes" ("id", "{col63}") VALUES
                (10, NULL),
                (11, 'valid');

            DROP TABLE IF EXISTS "public"."{bcTable}";
            CREATE TABLE "public"."{bcTable}" (
                "No." TEXT PRIMARY KEY,
                "E-Mail" TEXT NULL,
                "VAT Registration No." TEXT NULL
            );
            INSERT INTO "public"."{bcTable}" ("No.", "E-Mail", "VAT Registration No.") VALUES
                ('CUST-10001', NULL, 'VAT-DUP-99'),
                ('CUST-10002', 'finance@cronus.test', 'VAT-DUP-99'),
                ('CUST-10003', '   ', 'VAT-UNIQ-01');
            """,
            ct);
        await GrantReaderAccessToSchemaAsync(schema, ct);
        await ExecuteAdminSqlAsync(
            $"""GRANT SELECT ON TABLE "public"."{bcTable}" TO "{PostgresContainerFixture.ReaderUsername}";""",
            ct);

        await using var factory = CreateFactory();
        using var client = factory.CreateClient();

        // 1. Exact 63-byte column name scan + preview
        var scan63 = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "PG 63-Byte Col",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "exact_63_bytes",
                PrimaryKeyColumn: "id",
                NotNullColumns: [col63]),
            ct);

        scan63.Issues.Count.ShouldBe(1);
        scan63.Issues[0].ColumnName.ShouldBe(col63);
        scan63.Issues[0].FailedCount.ShouldBe(1);
        scan63.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var preview63 = await PostPreviewAsync(client, scan63.RunId, scan63.Issues[0].IssueId, unmask: false, ct);
        preview63.Rows.Count.ShouldBe(1);
        preview63.Rows[0]["id"]?.ToString().ShouldBe("10");
        preview63.Rows[0].ContainsKey(col63).ShouldBeTrue();

        // 2. Business Central "CRONUS USA$Customer" end-to-end (null schema defaults to public)
        var bcScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "BC Cronus Customer",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: null,
                TableName: bcTable,
                PrimaryKeyColumn: "No.",
                NotNullColumns: ["E-Mail"],
                UniqueColumns: ["VAT Registration No."]),
            ct);

        bcScan.SchemaName.ShouldBe("public");
        bcScan.TableName.ShouldBe(bcTable);
        bcScan.TotalRecords.ShouldBe(3);
        bcScan.Issues.Count.ShouldBe(2);

        var bcEmailIssue = bcScan.Issues.Single(i => i.ColumnName == "E-Mail");
        bcEmailIssue.FailedCount.ShouldBe(2);
        bcEmailIssue.LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);

        var bcVatIssue = bcScan.Issues.Single(i => i.ColumnName == "VAT Registration No.");
        bcVatIssue.FailedCount.ShouldBe(2);
        bcVatIssue.LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);

        var bcMasked = await PostPreviewAsync(client, bcScan.RunId, bcVatIssue.IssueId, unmask: false, ct);
        bcMasked.StrategyUsed.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        bcMasked.Masked.ShouldBeTrue();
        bcMasked.Rows.Count.ShouldBe(2);
        bcMasked.Rows.Select(r => r["No."]?.ToString()).ShouldBe(["C***01", "C***02"]);
        bcMasked.Rows[0]["VAT Registration No."]?.ToString().ShouldBe("V***99");

        var bcUnmasked = await PostPreviewAsync(client, bcScan.RunId, bcVatIssue.IssueId, unmask: true, ct);
        bcUnmasked.Masked.ShouldBeFalse();
        bcUnmasked.Rows.Select(r => r["No."]?.ToString()).ShouldBe(["CUST-10001", "CUST-10002"]);
        bcUnmasked.Rows[0]["VAT Registration No."]?.ToString().ShouldBe("VAT-DUP-99");

        // 3. 64-byte identifier returns 400 Bad Request cleanly before hitting Postgres
        using var req64 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(
                new RunScanHttpRequest(
                    "PG 64-Byte Col Rejected",
                    DatabaseDialect.PostgreSql,
                    ConnectionEnvVar: null,
                    SchemaName: schema,
                    TableName: "exact_63_bytes",
                    PrimaryKeyColumn: "id",
                    NotNullColumns: [col64]),
                options: JsonOptions)
        };
        req64.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, fixture.ReaderConnectionString);

        var res64 = await client.SendAsync(req64, ct);
        res64.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        res64.Headers.CacheControl?.NoStore.ShouldBeTrue();
        var body64 = await res64.Content.ReadAsStringAsync(ct);
        body64.ShouldContain("63-byte");
        body64.ShouldNotContain(PostgresContainerFixture.ReaderPassword);
    }

    [Fact]
    public async Task ErrorMapping_42P01And42703_Return422ProblemDetails_MarkRunFailed_AndScrubSecrets()
    {
        var ct = TestContext.Current.CancellationToken;
        var schema = await CreateTestSchemaAsync(ct);

        await ExecuteAdminSqlAsync(
            $"""
            CREATE TABLE "{schema}"."existing_table" (
                "id" BIGINT PRIMARY KEY,
                "email" TEXT NULL
            );
            """,
            ct);
        await GrantReaderAccessToSchemaAsync(schema, ct);

        await using var factory = CreateFactory();
        using var client = factory.CreateClient();

        // 1. 42P01 (undefined_table)
        using var missingTableReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(
                new RunScanHttpRequest(
                    "Missing PG Table",
                    DatabaseDialect.PostgreSql,
                    ConnectionEnvVar: null,
                    SchemaName: schema,
                    TableName: "does_not_exist_pg",
                    PrimaryKeyColumn: "id",
                    NotNullColumns: ["email"]),
                options: JsonOptions)
        };
        missingTableReq.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, fixture.ReaderConnectionString);

        var missingTableRes = await client.SendAsync(missingTableReq, ct);
        missingTableRes.StatusCode.ShouldBe(HttpStatusCode.UnprocessableEntity);
        missingTableRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
        var missingTableBody = await missingTableRes.Content.ReadAsStringAsync(ct);
        missingTableBody.ShouldNotContain(PostgresContainerFixture.ReaderPassword);
        using (var doc = JsonDocument.Parse(missingTableBody))
        {
            doc.RootElement.GetProperty("status").GetInt32().ShouldBe(422);
            doc.RootElement.GetProperty("title").GetString().ShouldBe("Target database error");
            var detail = doc.RootElement.GetProperty("detail").GetString();
            detail.ShouldNotBeNull();
            detail.ShouldContain("42P01");
        }

        // 2. 42703 (undefined_column)
        using var missingColReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(
                new RunScanHttpRequest(
                    "Missing PG Column",
                    DatabaseDialect.PostgreSql,
                    ConnectionEnvVar: null,
                    SchemaName: schema,
                    TableName: "existing_table",
                    PrimaryKeyColumn: "id",
                    NotNullColumns: ["nonexistent_col"]),
                options: JsonOptions)
        };
        missingColReq.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, fixture.ReaderConnectionString);

        var missingColRes = await client.SendAsync(missingColReq, ct);
        missingColRes.StatusCode.ShouldBe(HttpStatusCode.UnprocessableEntity);
        missingColRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
        var missingColBody = await missingColRes.Content.ReadAsStringAsync(ct);
        missingColBody.ShouldNotContain(PostgresContainerFixture.ReaderPassword);
        using (var doc = JsonDocument.Parse(missingColBody))
        {
            doc.RootElement.GetProperty("status").GetInt32().ShouldBe(422);
            doc.RootElement.GetProperty("title").GetString().ShouldBe("Target database error");
            var detail = doc.RootElement.GetProperty("detail").GetString();
            detail.ShouldNotBeNull();
            detail.ShouldContain("42703");
        }

        // Verify both runs are persisted as Failed in dqc.db and no password leaked
        await using var stateConn = new SqliteConnection($"Data Source={_stateDbPath};Mode=ReadOnly");
        await stateConn.OpenAsync(ct);
        await using var failedCmd = stateConn.CreateCommand();
        failedCmd.CommandText = "SELECT COUNT(*) FROM ValidationRuns WHERE Status = 'Failed';";
        Convert.ToInt64(await failedCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture).ShouldBe(2L);

        var dumpText = await DumpAllStateDbTextAsync(_stateDbPath, ct);
        dumpText.ShouldNotContain(PostgresContainerFixture.ReaderPassword);
    }

    [Fact]
    public async Task ZeroPiiProof_AllTablesInStateDb_ContainZeroPiiAndZeroPostgresSecrets()
    {
        var ct = TestContext.Current.CancellationToken;
        var schema = await CreateTestSchemaAsync(ct);
        const string bcTable = "CRONUS USA$Customer";
        _createdPublicTables.Add(bcTable);

        await ExecuteAdminSqlAsync(
            $"""
            CREATE TABLE "{schema}"."pii_subscribers" (
                "email" TEXT PRIMARY KEY,
                "full_name" TEXT NULL,
                "national_code" TEXT NULL
            );
            INSERT INTO "{schema}"."pii_subscribers" ("email", "full_name", "national_code") VALUES
                ('jane.doe@pgcorp.test', NULL, 'NAT-DUP-777'),
                ('john.smith@pgcorp.test', 'John SecretName', 'NAT-DUP-777'),
                ('ops.blank@pgcorp.test', '   ', 'NAT-UNIQ-888');

            DROP TABLE IF EXISTS "public"."{bcTable}";
            CREATE TABLE "public"."{bcTable}" (
                "No." TEXT PRIMARY KEY,
                "E-Mail" TEXT NULL,
                "VAT Registration No." TEXT NULL
            );
            INSERT INTO "public"."{bcTable}" ("No.", "E-Mail", "VAT Registration No.") VALUES
                ('CUST-10001', NULL, 'RO99887766'),
                ('CUST-10002', 'billing@cronus-secret.test', 'RO99887766');
            """,
            ct);
        await GrantReaderAccessToSchemaAsync(schema, ct);
        await ExecuteAdminSqlAsync(
            $"""GRANT SELECT ON TABLE "public"."{bcTable}" TO "{PostgresContainerFixture.ReaderUsername}";""",
            ct);

        await using var factory = CreateFactory();
        using var client = factory.CreateClient();

        var piiScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "ZeroPii Subscribers",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: schema,
                TableName: "pii_subscribers",
                PrimaryKeyColumn: "email",
                IsPrimaryKeyPii: true,
                NotNullColumns: ["full_name"],
                UniqueColumns: ["national_code"]),
            ct);

        var bcScan = await PostScanAsync(
            client,
            new RunScanHttpRequest(
                "ZeroPii Cronus",
                DatabaseDialect.PostgreSql,
                ConnectionEnvVar: null,
                SchemaName: null,
                TableName: bcTable,
                PrimaryKeyColumn: "No.",
                NotNullColumns: ["E-Mail"],
                UniqueColumns: ["VAT Registration No."]),
            ct);

        // Execute live previews as well to prove ephemeral read-through writes nothing to dqc.db
        _ = await PostPreviewAsync(client, piiScan.RunId, piiScan.Issues[0].IssueId, unmask: true, ct);
        _ = await PostPreviewAsync(client, bcScan.RunId, bcScan.Issues[0].IssueId, unmask: true, ct);

        var dumpText = await DumpAllStateDbTextAsync(_stateDbPath, ct);

        // Zero plaintext cell values or PII PKs
        dumpText.ShouldNotContain("jane.doe@pgcorp.test");
        dumpText.ShouldNotContain("john.smith@pgcorp.test");
        dumpText.ShouldNotContain("ops.blank@pgcorp.test");
        dumpText.ShouldNotContain("John SecretName");
        dumpText.ShouldNotContain("NAT-DUP-777");
        dumpText.ShouldNotContain("NAT-UNIQ-888");
        dumpText.ShouldNotContain("CUST-10001");
        dumpText.ShouldNotContain("CUST-10002");
        dumpText.ShouldNotContain("billing@cronus-secret.test");
        dumpText.ShouldNotContain("RO99887766");

        // Zero Postgres passwords or connection strings
        dumpText.ShouldNotContain(PostgresContainerFixture.ReaderPassword);
        dumpText.ShouldNotContain(PostgresContainerFixture.ReaderUsername);
        dumpText.ShouldNotContain(fixture.ReaderConnectionString);
        dumpText.ShouldNotContain("Password=");

        await using var stateConn = new SqliteConnection($"Data Source={_stateDbPath};Mode=ReadOnly");
        await stateConn.OpenAsync(ct);
        await using var checkCmd = stateConn.CreateCommand();
        checkCmd.CommandText = """
            SELECT COUNT(*)
            FROM IssueLocators l
            INNER JOIN FoundIssues f ON l.FoundIssueId = f.Id
            WHERE f.LocatorStrategy = 'EphemeralPredicateOnly' AND l.SurrogatePkValue IS NOT NULL;
            """;
        var leakedPiiPkCount = Convert.ToInt64(await checkCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
        leakedPiiPkCount.ShouldBe(0L);
    }

    private async Task<string> CreateTestSchemaAsync(CancellationToken ct = default)
    {
        var schema = $"dqc_test_{Guid.NewGuid():N}"[..24];
        _createdSchemas.Add(schema);
        await ExecuteAdminSqlAsync($"""CREATE SCHEMA "{schema}";""", ct);
        return schema;
    }

    private Task GrantReaderAccessToSchemaAsync(string schema, CancellationToken ct = default)
    {
        return ExecuteAdminSqlAsync(
            $"""
            GRANT USAGE ON SCHEMA "{schema}" TO "{PostgresContainerFixture.ReaderUsername}";
            GRANT SELECT ON ALL TABLES IN SCHEMA "{schema}" TO "{PostgresContainerFixture.ReaderUsername}";
            """,
            ct);
    }

    private async Task ExecuteAdminSqlAsync(string sql, CancellationToken ct = default)
    {
        await using var conn = new NpgsqlConnection(fixture.AdminConnectionString);
        await conn.OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private async Task<ScanRunSummary> PostScanAsync(
        HttpClient client,
        RunScanHttpRequest request,
        CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(request, options: JsonOptions)
        };
        msg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, fixture.ReaderConnectionString);

        var res = await client.SendAsync(msg, ct);
        if (res.StatusCode != HttpStatusCode.OK)
        {
            var errBody = await res.Content.ReadAsStringAsync(ct);
            res.StatusCode.ShouldBe(HttpStatusCode.OK, errBody);
        }

        res.Headers.CacheControl?.NoStore.ShouldBeTrue();

        var summary = await res.Content.ReadFromJsonAsync<ScanRunSummary>(JsonOptions, ct);
        summary.ShouldNotBeNull();
        return summary;
    }

    private async Task<IssuePreviewResult> PostPreviewAsync(
        HttpClient client,
        Guid runId,
        Guid issueId,
        bool unmask,
        CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/v1/runs/{runId}/issues/{issueId}/preview")
        {
            Content = JsonContent.Create(new PreviewIssueHttpRequest(Unmask: unmask), options: JsonOptions)
        };
        msg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, fixture.ReaderConnectionString);

        var res = await client.SendAsync(msg, ct);
        if (res.StatusCode != HttpStatusCode.OK)
        {
            var errBody = await res.Content.ReadAsStringAsync(ct);
            res.StatusCode.ShouldBe(HttpStatusCode.OK, errBody);
        }

        res.Headers.CacheControl?.NoStore.ShouldBeTrue();

        var payload = await res.Content.ReadFromJsonAsync<IssuePreviewResult>(JsonOptions, ct);
        payload.ShouldNotBeNull();
        return payload;
    }

    private WebApplicationFactory<Program> CreateFactory()
    {
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = _stateConnStr,
                    ["Security:DisableLivePreview"] = "false",
                    ["Security:HmacSecret"] = "dqc-pg-live-test-hmac-secret-32b"
                });
            });
        });
    }

    private static async Task<string> DumpAllStateDbTextAsync(string stateDbPath, CancellationToken ct)
    {
        await using var conn = new SqliteConnection($"Data Source={stateDbPath};Mode=ReadOnly");
        await conn.OpenAsync(ct);

        var tables = new[] { "ValidationConfigurations", "ValidationRuns", "FoundIssues", "IssueLocators", "Reports" };
        var dump = new StringWriter(CultureInfo.InvariantCulture);

        foreach (var table in tables)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"SELECT * FROM \"{table}\";";
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                for (var i = 0; i < reader.FieldCount; i++)
                {
                    if (!await reader.IsDBNullAsync(i, ct))
                    {
                        dump.Write(reader.GetValue(i)?.ToString());
                        dump.Write('|');
                    }
                }
                dump.WriteLine();
            }
        }

        return dump.ToString();
    }
}

public sealed class PostgresContainerFixture : IAsyncLifetime
{
    public const string ReaderUsername = "dqc_ro_user";
    public const string ReaderPassword = "DqcLiveSecretPass2026!";

    private readonly PostgreSqlContainer _container = new PostgreSqlBuilder("postgres:17-alpine").Build();

    public string AdminConnectionString => _container.GetConnectionString();

    public string ReaderConnectionString { get; private set; } = string.Empty;

    public async ValueTask InitializeAsync()
    {
        await _container.StartAsync();

        var builder = new NpgsqlConnectionStringBuilder(AdminConnectionString)
        {
            Username = ReaderUsername,
            Password = ReaderPassword
        };
        ReaderConnectionString = builder.ConnectionString;

        await using var conn = new NpgsqlConnection(AdminConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ReaderUsername}') THEN
                    CREATE ROLE "{ReaderUsername}" WITH LOGIN PASSWORD '{ReaderPassword}';
                END IF;
            END
            $$;
            GRANT USAGE ON SCHEMA public TO "{ReaderUsername}";
            """;
        await cmd.ExecuteNonQueryAsync();
    }

    public async ValueTask DisposeAsync()
    {
        NpgsqlConnection.ClearAllPools();
        await _container.DisposeAsync();
    }
}
