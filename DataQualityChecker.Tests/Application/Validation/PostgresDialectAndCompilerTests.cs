using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Infrastructure.Dialects;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Validation;

public sealed class PostgresDialectAndCompilerTests
{
    private readonly PostgresDialect _dialect = new();
    private readonly ScalarRuleCompiler _compiler = new();

    [Theory]
    [InlineData("customers", "\"customers\"")]
    [InlineData("CRONUS USA$Customer", "\"CRONUS USA$Customer\"")]
    [InlineData("Ledger Entry", "\"Ledger Entry\"")]
    [InlineData("Unit$Price_2026", "\"Unit$Price_2026\"")]
    [InlineData("No.", "\"No.\"")]
    [InlineData("E-Mail", "\"E-Mail\"")]
    [InlineData("VAT Registration No.", "\"VAT Registration No.\"")]
    [InlineData("G/L Account No.", "\"G/L Account No.\"")]
    [InlineData("Amount (LCY)", "\"Amount (LCY)\"")]
    public void QuoteIdentifier_AllowsSpacesAndDollarAndQuotesSafely(string identifier, string expected)
    {
        _dialect.QuoteIdentifier(identifier).ShouldBe(expected);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(" leading_space")]
    [InlineData("trailing_space ")]
    [InlineData(".leading")]
    [InlineData("a..b")]
    [InlineData("users; DROP TABLE users;")]
    [InlineData("users--comment")]
    [InlineData("users/*comment*/")]
    [InlineData("users\"name")]
    [InlineData("users'name")]
    [InlineData("users`name")]
    [InlineData("[users]")]
    [InlineData("users\nSELECT 1")]
    [InlineData("users\0")]
    public void QuoteIdentifier_RejectsInjectionAndControlSequences(string? unsafeIdentifier)
    {
        Should.Throw<ArgumentException>(() => _dialect.QuoteIdentifier(unsafeIdentifier!));
    }

    [Fact]
    public void QuoteIdentifier_RejectsIdentifiersExceeding63Utf8Bytes()
    {
        var exactly63 = new string('a', PostgresDialect.MaxIdentifierByteLength);
        _dialect.QuoteIdentifier(exactly63).ShouldBe($"\"{exactly63}\"");

        var sixtyFourAscii = new string('a', PostgresDialect.MaxIdentifierByteLength + 1);
        Should.Throw<ArgumentException>(() => _dialect.QuoteIdentifier(sixtyFourAscii));

        // 32 2-byte UTF-8 characters = 64 bytes (< 128 chars, > 63 bytes)
        var sixtyFourUtf8Bytes = new string('ă', 32);
        Should.Throw<ArgumentException>(() => _dialect.QuoteIdentifier(sixtyFourUtf8Bytes));
    }

    [Fact]
    public void PostgresDialect_EnforcesReadOnlyAndTimeoutDefaults()
    {
        _dialect.Dialect.ShouldBe(DatabaseDialect.PostgreSql);
        _dialect.DefaultCommandTimeoutSeconds.ShouldBe(30);
        PostgresDialect.ReadOnlyTransactionSql.ShouldBe("SET TRANSACTION READ ONLY;");
        _dialect.FormatTableName(null, "CRONUS USA$Customer").ShouldBe("\"public\".\"CRONUS USA$Customer\"");
        _dialect.FormatTableName("erp", "Ledger Entry").ShouldBe("\"erp\".\"Ledger Entry\"");
    }

    [Fact]
    public void ScalarRuleCompiler_CompilesMultipleRulesIntoSinglePassPostgresSql()
    {
        ScalarRuleDefinition[] rules =
        [
            new NotNullOrEmptyRule("r_email", "email", Severity.Critical),
            new NotNullOrEmptyRule("r_name", "Cust$Name", Severity.High)
        ];

        var batch = _compiler.Compile(_dialect, "sales", "CRONUS USA$Customer", rules);

        var expectedSql = """
            SELECT
                COUNT(*) AS "TotalRows",
                COALESCE(SUM(CASE WHEN ("email" IS NULL OR BTRIM(CAST("email" AS TEXT), E' \t\n\r') = '') THEN 1 ELSE 0 END), 0) AS "Rule_0_Fail",
                COALESCE(SUM(CASE WHEN ("Cust$Name" IS NULL OR BTRIM(CAST("Cust$Name" AS TEXT), E' \t\n\r') = '') THEN 1 ELSE 0 END), 0) AS "Rule_1_Fail"
            FROM "sales"."CRONUS USA$Customer";
            """;

        NormalizeLineEndings(batch.AggregateSql).ShouldBe(NormalizeLineEndings(expectedSql));
        batch.Entries.Count.ShouldBe(2);
        batch.Entries[0].Check.ResultAlias.ShouldBe("Rule_0_Fail");
        batch.Entries[1].Check.ResultAlias.ShouldBe("Rule_1_Fail");
    }

    [Fact]
    public void PostgresDialect_GeneratesExactUniqueCountAndSampleQueries()
    {
        var countSql = _dialect.BuildUniqueCountSql("public", "Ledger Entry", "Doc$No");
        var expectedCountSql = """
            WITH duplicate_groups AS (
                SELECT "Doc$No" AS dup_key, COUNT(*) AS group_count
                FROM "public"."Ledger Entry"
                WHERE "Doc$No" IS NOT NULL
                GROUP BY "Doc$No"
                HAVING COUNT(*) > 1
            )
            SELECT
                (SELECT COUNT(*) FROM "public"."Ledger Entry") AS "TotalRows",
                COALESCE(SUM(group_count), 0) AS "FailedCount"
            FROM duplicate_groups;
            """;

        NormalizeLineEndings(countSql).ShouldBe(NormalizeLineEndings(expectedCountSql));

        var sampleSql = _dialect.BuildUniqueSamplePrimaryKeysSql("public", "Ledger Entry", "Entry ID", "Doc$No", 100);
        var expectedSampleSql = """
            SELECT CAST(q."Entry ID" AS TEXT) AS "PkValue"
            FROM (
                SELECT DISTINCT t."Entry ID"
                FROM "public"."Ledger Entry" AS t
                INNER JOIN (
                    SELECT "Doc$No" AS dup_key
                    FROM "public"."Ledger Entry"
                    WHERE "Doc$No" IS NOT NULL
                    GROUP BY "Doc$No"
                    HAVING COUNT(*) > 1
                    ORDER BY "Doc$No" ASC
                    LIMIT @Limit
                ) AS d ON t."Doc$No" = d.dup_key
                WHERE t."Entry ID" IS NOT NULL
                ORDER BY t."Entry ID" ASC
                LIMIT @Limit
            ) AS q
            ORDER BY q."Entry ID" ASC;
            """;

        NormalizeLineEndings(sampleSql).ShouldBe(NormalizeLineEndings(expectedSampleSql));
    }

    [Fact]
    public void PostgresDialect_GeneratesScalarAndUniqueNonSurrogatePkProbeSql()
    {
        var predicate = _dialect.BuildNotNullOrEmptyPredicate("email");

        var explicitScalarProbe = _dialect.BuildScalarNonSurrogatePkProbeSql("public", "Ledger Entry", "Entry ID", predicate);
        explicitScalarProbe.ShouldContain("SELECT 1");
        explicitScalarProbe.ShouldContain("FROM \"public\".\"Ledger Entry\"");
        explicitScalarProbe.ShouldContain($"WHERE {predicate}");
        explicitScalarProbe.ShouldContain("AND (\"Entry ID\" IS NULL OR (CAST(\"Entry ID\" AS TEXT) !~");
        explicitScalarProbe.ShouldContain("922337203685477580[0-7]|-922337203685477580[0-8]");
        explicitScalarProbe.ShouldContain("LIMIT 1;");

        var ambiguousScalarProbe = _dialect.BuildScalarNonSurrogatePkProbeSql("public", "legacy_accounts", "account_key", predicate);
        ambiguousScalarProbe.ShouldContain("CAST(\"account_key\" AS TEXT) !~ '^(0|-?[1-9][0-9]{0,7}|");
        ambiguousScalarProbe.ShouldContain("LIMIT 1;");

        var explicitUniqueProbe = _dialect.BuildUniqueNonSurrogatePkProbeSql("public", "Ledger Entry", "Entry ID", "Doc$No");
        explicitUniqueProbe.ShouldContain("SELECT 1");
        explicitUniqueProbe.ShouldContain("FROM \"public\".\"Ledger Entry\" AS t");
        explicitUniqueProbe.ShouldContain("HAVING COUNT(*) > 1");
        explicitUniqueProbe.ShouldContain("WHERE (t.\"Entry ID\" IS NULL OR (CAST(t.\"Entry ID\" AS TEXT) !~");
        explicitUniqueProbe.ShouldContain("922337203685477580[0-7]|-922337203685477580[0-8]");
        // Subquery must NOT contain a LIMIT so non-surrogate PKs in later duplicate groups are detected.
        explicitUniqueProbe.Split("AS d ON", StringSplitOptions.None)[0].ShouldNotContain("LIMIT");

        var ambiguousUniqueProbe = _dialect.BuildUniqueNonSurrogatePkProbeSql("public", "legacy_accounts", "account_key", "code");
        ambiguousUniqueProbe.ShouldContain("CAST(t.\"account_key\" AS TEXT) !~ '^(0|-?[1-9][0-9]{0,7}|");
        ambiguousUniqueProbe.Split("AS d ON", StringSplitOptions.None)[0].ShouldNotContain("LIMIT");
    }

    [Fact]
    public void PostgresDialect_BuildTypedPostgresPreviewByPrimaryKeys_UsesCatalogTypeWithoutUnsafeGuessing()
    {
        var numericStringResult = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"text_pk_table\"",
            "\"id\"",
            "varchar",
            ["1001", "1002"],
            50);
        numericStringResult.Sql.ShouldContain("WHERE \"id\" = ANY(@PrimaryKeys)");
        numericStringResult.Sql.ShouldNotContain("CAST(");
        GetPrimaryKeysParameter(numericStringResult.Parameters).ShouldBeOfType<string[]>().ShouldBe(["1001", "1002"]);

        var uuidStringResult = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"text_uuid_table\"",
            "\"id\"",
            "text",
            ["550e8400-e29b-41d4-a716-446655440000"],
            50);
        uuidStringResult.Sql.ShouldContain("WHERE \"id\" = ANY(@PrimaryKeys)");
        uuidStringResult.Sql.ShouldNotContain("CAST(");
        GetPrimaryKeysParameter(uuidStringResult.Parameters).ShouldBeOfType<string[]>();

        var int8Result = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"orders\"",
            "\"id\"",
            "int8",
            ["10", "20"],
            50);
        int8Result.Sql.ShouldContain("WHERE \"id\" = ANY(@PrimaryKeys)");
        GetPrimaryKeysParameter(int8Result.Parameters).ShouldBeOfType<long[]>().ShouldBe([10L, 20L]);

        var int4Result = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"orders\"",
            "\"id\"",
            "int4",
            ["7"],
            50);
        GetPrimaryKeysParameter(int4Result.Parameters).ShouldBeOfType<long[]>().ShouldBe([7L]);

        var uuidResult = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"events\"",
            "\"id\"",
            "uuid",
            ["550e8400-e29b-41d4-a716-446655440000"],
            50);
        uuidResult.Sql.ShouldContain("WHERE \"id\" = ANY(@PrimaryKeys)");
        GetPrimaryKeysParameter(uuidResult.Parameters)
            .ShouldBeOfType<Guid[]>()
            .ShouldBe([Guid.Parse("550e8400-e29b-41d4-a716-446655440000")]);

        var numericResult = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"invoices\"",
            "\"id\"",
            "numeric",
            ["12345678901234567890.5"],
            50);
        numericResult.Sql.ShouldContain("WHERE \"id\" = ANY(@PrimaryKeys)");
        GetPrimaryKeysParameter(numericResult.Parameters)
            .ShouldBeOfType<decimal[]>()
            .ShouldBe([12345678901234567890.5m]);

        var unknownResult = PostgresDialect.BuildTypedPostgresPreviewByPrimaryKeys(
            "\"public\".\"custom_pk\"",
            "\"id\"",
            pgTypeName: null,
            ["42"],
            50);
        unknownResult.Sql.ShouldContain("WHERE CAST(\"id\" AS TEXT) = ANY(@PrimaryKeys)");
        GetPrimaryKeysParameter(unknownResult.Parameters).ShouldBeOfType<string[]>().ShouldBe(["42"]);
    }

    private static object GetPrimaryKeysParameter(object parameters)
        => parameters.GetType().GetProperty("PrimaryKeys")!.GetValue(parameters)!;

    [Fact]
    public void PostgresDialect_BuildReadOnlyConnectionBuilder_CapsTcpAndCommandTimeouts()
    {
        var defaultConn = PostgresDialect.BuildReadOnlyConnectionBuilder(
            "Host=localhost;Database=app;Username=dqc",
            PostgresDialect.StandardCommandTimeoutSeconds);
        defaultConn.Timeout.ShouldBeLessThanOrEqualTo(30);
        defaultConn.CommandTimeout.ShouldBe(30);

        var zeroInfinite = PostgresDialect.BuildReadOnlyConnectionBuilder(
            "Host=localhost;Database=app;Username=dqc;Timeout=0;Command Timeout=0",
            PostgresDialect.StandardCommandTimeoutSeconds);
        zeroInfinite.Timeout.ShouldBe(30);
        zeroInfinite.CommandTimeout.ShouldBe(30);

        var oversized = PostgresDialect.BuildReadOnlyConnectionBuilder(
            "Host=localhost;Database=app;Username=dqc;Timeout=120;Command Timeout=300",
            PostgresDialect.StandardCommandTimeoutSeconds);
        oversized.Timeout.ShouldBe(30);
        oversized.CommandTimeout.ShouldBe(30);

        var lower = PostgresDialect.BuildReadOnlyConnectionBuilder(
            "Host=localhost;Database=app;Username=dqc;Timeout=5;Command Timeout=10",
            PostgresDialect.StandardCommandTimeoutSeconds);
        lower.Timeout.ShouldBe(5);
        lower.CommandTimeout.ShouldBe(10);
    }

    [Fact]
    public async Task PostgresDialect_BeginReadOnlyTransactionAsync_UsesRepeatableReadIsolation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fakeConnection = new RecordingDbConnection();
        await using var tx = await _dialect.BeginReadOnlyTransactionAsync(fakeConnection, ct);

        fakeConnection.BegunIsolationLevel.ShouldBe(IsolationLevel.RepeatableRead);
        fakeConnection.ExecutedCommands.ShouldContain(PostgresDialect.ReadOnlyTransactionSql);
    }

    [Fact]
    public void PostgresDialect_ValidateConnectionString_ValidatesSyntax()
    {
        _dialect.ValidateConnectionString("Host=localhost;Database=app;Username=dqc");
        Should.Throw<ArgumentException>(() => _dialect.ValidateConnectionString("   "));
        Should.Throw<ArgumentException>(() => _dialect.ValidateConnectionString("UnsupportedKeyword=abc"));
    }

    [Fact]
    public void ValueMasker_Matches63ByteTruncatedPostgresPrimaryKeyColumn()
    {
        var longPkColumn = new string('a', 60) + "_key_extra";
        var truncated63 = longPkColumn[..63];

        var masked = ValueMasker.MaskRow(
            new Dictionary<string, object>
            {
                [truncated63] = 42L,
                ["email"] = "alice@acme.com"
            },
            longPkColumn,
            isPrimaryKeyPii: false,
            unmask: false);

        masked[truncated63].ShouldBe(42L);
        masked["email"].ShouldBe("a***@acme.com");
    }

    private sealed class RecordingDbConnection : DbConnection
    {
        public IsolationLevel? BegunIsolationLevel { get; private set; }
        public List<string> ExecutedCommands { get; } = [];

        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "fake";
        public override string DataSource => "fake";
        public override string ServerVersion => "16.0";
        public override ConnectionState State => ConnectionState.Open;

        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }

        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
        {
            BegunIsolationLevel = isolationLevel;
            return new RecordingDbTransaction(this, isolationLevel);
        }

        protected override DbCommand CreateDbCommand() => new RecordingDbCommand(this);
    }

    private sealed class RecordingDbTransaction(RecordingDbConnection conn, IsolationLevel level) : DbTransaction
    {
        protected override DbConnection DbConnection => conn;
        public override IsolationLevel IsolationLevel => level;
        public override void Commit() { }
        public override void Rollback() { }
    }

    private sealed class RecordingDbCommand(RecordingDbConnection conn) : DbCommand
    {
        [AllowNull]
        public override string CommandText { get; set; } = string.Empty;
        public override int CommandTimeout { get; set; }
        public override CommandType CommandType { get; set; }
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection? DbConnection { get; set; } = conn;
        protected override DbParameterCollection DbParameterCollection => throw new NotSupportedException();
        protected override DbTransaction? DbTransaction { get; set; }

        public override void Cancel() { }
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => throw new NotSupportedException();
        public override int ExecuteNonQuery()
        {
            conn.ExecutedCommands.Add(CommandText);
            return 0;
        }
        public override object? ExecuteScalar() => null;
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => throw new NotSupportedException();
    }

    private static string NormalizeLineEndings(string sql)
        => sql.Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
}
