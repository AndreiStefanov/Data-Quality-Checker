using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Infrastructure.Persistence;
using DataQualityChecker.Presentation.Api;
using DataQualityChecker.Presentation.Cli;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.EndToEnd;

public sealed class EndToEndVerticalSliceTests : IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "dqc-e2e-tests", Guid.NewGuid().ToString("N"));
    private string _targetDbPath = string.Empty;
    private string _targetConnStr = string.Empty;
    private string _stateDbPath = string.Empty;
    private string _stateConnStr = string.Empty;

    public async ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        _targetDbPath = Path.Combine(_tempDir, "target_e2e.db");
        _targetConnStr = $"Data Source={_targetDbPath}";
        _stateDbPath = Path.Combine(_tempDir, "App_Data", "dqc_e2e.db");
        _stateConnStr = $"Data Source={_stateDbPath}";

        await using var conn = new SqliteConnection(_targetConnStr);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT NULL,
                tax_id TEXT NULL
            );
            INSERT INTO customers (id, full_name, email, tax_id) VALUES
                (1, 'Alice Example', 'alice@acme.com', 'RO100001'),
                (2, 'Bob MissingEmail', NULL, 'RO123456'),
                (3, 'Carol BlankEmail', '   ', 'RO123456'),
                (4, 'Dave NullTax', 'dave@acme.com', NULL),
                (5, 'Eve NullTax', 'eve@acme.com', NULL);

            CREATE TABLE subscribers (
                email TEXT PRIMARY KEY,
                status TEXT NULL
            );
            INSERT INTO subscribers (email, status) VALUES
                ('jane.doe@secretcorp.test', NULL),
                ('john.smith@secretcorp.test', 'active'),
                ('ops.blank@secretcorp.test', '');

            CREATE TABLE clean_products (
                id INTEGER PRIMARY KEY,
                sku TEXT NOT NULL
            );
            INSERT INTO clean_products (id, sku) VALUES
                (1, 'SKU-001'),
                (2, 'SKU-002');
            """;
        await cmd.ExecuteNonQueryAsync();
    }

    public ValueTask DisposeAsync()
    {
        Environment.SetEnvironmentVariable("DQC_TARGET_SUBSCRIBERS", null);
        Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", null);
        Environment.SetEnvironmentVariable("DQC_TARGET_BAD_CONN", null);
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task ApiEndToEnd_CustomersAndSubscribers_PersistsZeroPiiAndSupportsDualPathPreview()
    {
        var ct = TestContext.Current.CancellationToken;
        Environment.SetEnvironmentVariable("DQC_TARGET_SUBSCRIBERS", _targetConnStr);

        await using var factory = CreateFactory(disableLivePreview: false);
        using var client = factory.CreateClient();

        // 1. Scan 'customers' via ephemeral header (surrogate integer PK, null/blank email, duplicate tax_id)
        using var scanCustomersMsg = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(new RunScanHttpRequest(
                "Customers E2E",
                DatabaseDialect.Sqlite,
                ConnectionEnvVar: null,
                SchemaName: "main",
                TableName: "customers",
                PrimaryKeyColumn: "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: ["email"],
                UniqueColumns: ["tax_id"]))
        };
        scanCustomersMsg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, _targetConnStr);

        var customersScanRes = await client.SendAsync(scanCustomersMsg, ct);
        customersScanRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        var customersSummary = await customersScanRes.Content.ReadFromJsonAsync<ScanRunSummary>(JsonOptions, ct);
        customersSummary.ShouldNotBeNull();
        customersSummary.TotalRecords.ShouldBe(5);
        customersSummary.IsClean.ShouldBeFalse();
        customersSummary.Issues.Count.ShouldBe(2);

        var emailIssue = customersSummary.Issues.Single(i => i.ColumnName == "email");
        emailIssue.FailedCount.ShouldBe(2);
        emailIssue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        var taxIssue = customersSummary.Issues.Single(i => i.ColumnName == "tax_id");
        taxIssue.FailedCount.ShouldBe(2); // NULL tax_ids on rows 4 & 5 are ignored!
        taxIssue.LocatorStrategy.ShouldBe(LocatorStrategy.SurrogatePkSample);

        // 2. Preview 'customers' tax_id duplicates via WHERE pk IN (@pks) (masked by default)
        using var previewCustomersMsg = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/v1/runs/{customersSummary.RunId}/issues/{taxIssue.IssueId}/preview")
        {
            Content = JsonContent.Create(new PreviewIssueHttpRequest(Unmask: false))
        };
        previewCustomersMsg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, _targetConnStr);

        var previewRes = await client.SendAsync(previewCustomersMsg, ct);
        previewRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        previewRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
        var previewPayload = await previewRes.Content.ReadFromJsonAsync<IssuePreviewResult>(JsonOptions, ct);
        previewPayload.ShouldNotBeNull();
        previewPayload.StrategyUsed.ShouldBe(LocatorStrategy.SurrogatePkSample);
        previewPayload.Masked.ShouldBeTrue();
        previewPayload.Rows.Count.ShouldBe(2);
        previewPayload.Rows[0]["id"]!.ToString().ShouldBe("2"); // Surrogate PK visible
        previewPayload.Rows[0]["full_name"]!.ToString().ShouldBe("B***il"); // Masked!
        previewPayload.Rows[0]["tax_id"]!.ToString().ShouldBe("R***56"); // Masked!

        // 3. Unmasked preview returns live data in-memory with no-store header
        using var unmaskMsg = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/v1/runs/{customersSummary.RunId}/issues/{taxIssue.IssueId}/preview")
        {
            Content = JsonContent.Create(new PreviewIssueHttpRequest(Unmask: true))
        };
        unmaskMsg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, _targetConnStr);

        var unmaskRes = await client.SendAsync(unmaskMsg, ct);
        unmaskRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        unmaskRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
        var unmaskedPayload = await unmaskRes.Content.ReadFromJsonAsync<IssuePreviewResult>(JsonOptions, ct);
        unmaskedPayload!.Masked.ShouldBeFalse();
        unmaskedPayload.Rows[0]["tax_id"]!.ToString().ShouldBe("RO123456");

        // 4. Scan 'subscribers' via named env var (PII 'email' PK -> EphemeralPredicateOnly)
        var subScanRes = await client.PostAsJsonAsync(
            "/api/v1/scans",
            new RunScanHttpRequest(
                "Subscribers PII-PK E2E",
                DatabaseDialect.Sqlite,
                ConnectionEnvVar: "DQC_TARGET_SUBSCRIBERS",
                SchemaName: "main",
                TableName: "subscribers",
                PrimaryKeyColumn: "email",
                IsPrimaryKeyPii: false, // Also tests automatic PII-column heuristic!
                NotNullColumns: ["status"]),
            JsonOptions,
            ct);

        subScanRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        var subSummary = await subScanRes.Content.ReadFromJsonAsync<ScanRunSummary>(JsonOptions, ct);
        subSummary.ShouldNotBeNull();
        subSummary.Issues.Count.ShouldBe(1);
        subSummary.Issues[0].FailedCount.ShouldBe(2);
        subSummary.Issues[0].LocatorStrategy.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);

        // 5. Preview 'subscribers' via empty POST body (including form Content-Type sent by some CLI/HTTP clients) -> EphemeralPredicateOnly + masked PII PK!
        using var emptySubPreviewContent = new StringContent(string.Empty);
        emptySubPreviewContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-www-form-urlencoded");
        var subPreviewRes = await client.PostAsync(
            $"/api/v1/runs/{subSummary.RunId}/issues/{subSummary.Issues[0].IssueId}/preview",
            emptySubPreviewContent,
            ct);
        subPreviewRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        subPreviewRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
        var subPreview = await subPreviewRes.Content.ReadFromJsonAsync<IssuePreviewResult>(JsonOptions, ct);
        subPreview.ShouldNotBeNull();
        subPreview.StrategyUsed.ShouldBe(LocatorStrategy.EphemeralPredicateOnly);
        subPreview.Rows.Count.ShouldBe(2);
        var maskedEmails = subPreview.Rows.Select(r => r["email"]?.ToString()).ToArray();
        maskedEmails.ShouldContain("j***@secretcorp.test");
        maskedEmails.ShouldContain("o***@secretcorp.test");

        // 6. CRITICAL PROOF: Query dqc.db directly to verify ZERO raw cell values, ZERO PII PKs, and ZERO connection strings exist at rest!
        var dumpText = await DumpAllStateDbTextAsync(_stateDbPath, ct);
        dumpText.ShouldNotContain("alice@acme.com");
        dumpText.ShouldNotContain("dave@acme.com");
        dumpText.ShouldNotContain("Bob MissingEmail");
        dumpText.ShouldNotContain("Carol BlankEmail");
        dumpText.ShouldNotContain("RO123456");
        dumpText.ShouldNotContain("jane.doe@secretcorp.test");
        dumpText.ShouldNotContain("john.smith@secretcorp.test");
        dumpText.ShouldNotContain("ops.blank@secretcorp.test");
        dumpText.ShouldNotContain(_targetDbPath);

        await using var stateConn = new SqliteConnection(_stateConnStr);
        await stateConn.OpenAsync(ct);
        await using var checkPiiPksCmd = stateConn.CreateCommand();
        checkPiiPksCmd.CommandText = """
            SELECT COUNT(*)
            FROM IssueLocators l
            INNER JOIN FoundIssues f ON l.FoundIssueId = f.Id
            WHERE f.LocatorStrategy = 'EphemeralPredicateOnly' AND l.SurrogatePkValue IS NOT NULL;
            """;
        var leakedPiiPks = Convert.ToInt64(await checkPiiPksCmd.ExecuteScalarAsync(ct));
        leakedPiiPks.ShouldBe(0);
    }

    [Fact]
    public async Task ApiPreview_RespectsDisableLivePreviewFlagWith403Forbidden()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = CreateFactory(disableLivePreview: true);
        using var client = factory.CreateClient();

        using var scanMsg = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(new RunScanHttpRequest(
                "Locked Preview Test",
                DatabaseDialect.Sqlite,
                ConnectionEnvVar: null,
                SchemaName: "main",
                TableName: "customers",
                PrimaryKeyColumn: "id",
                NotNullColumns: ["email"]))
        };
        scanMsg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, _targetConnStr);

        var scanRes = await client.SendAsync(scanMsg, ct);
        scanRes.EnsureSuccessStatusCode();
        var summary = await scanRes.Content.ReadFromJsonAsync<ScanRunSummary>(JsonOptions, ct);

        using var previewMsg = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/v1/runs/{summary!.RunId}/issues/{summary.Issues[0].IssueId}/preview")
        {
            Content = JsonContent.Create(new PreviewIssueHttpRequest())
        };
        previewMsg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, _targetConnStr);

        var previewRes = await client.SendAsync(previewMsg, ct);
        previewRes.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        previewRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
    }

    [Fact]
    public async Task CliScanCommand_ReturnsZeroWhenCleanAndOneWhenIssuesFound()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = CreateFactory(disableLivePreview: false);
        using var scope = factory.Services.CreateScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ScanOrchestrator>();

        var cleanOut = new StringWriter();
        var cleanErr = new StringWriter();
        var cleanExit = await CliScanCommand.ExecuteAsync(
            [
                "--dialect", "sqlite",
                "--connection", _targetConnStr,
                "--table", "clean_products",
                "--pk", "id",
                "--not-null", "sku",
                "--unique", "sku"
            ],
            orchestrator,
            cleanOut,
            cleanErr,
            ct);

        cleanExit.ShouldBe(0);
        cleanOut.ToString().ShouldContain("CLEAN");
        cleanErr.ToString().ShouldBeEmpty();

        var dirtyOut = new StringWriter();
        var dirtyErr = new StringWriter();
        var dirtyExit = await CliScanCommand.ExecuteAsync(
            [
                "--dialect", "sqlite",
                "--connection", _targetConnStr,
                "--table", "customers",
                "--pk", "id",
                "--not-null", "email",
                "--unique", "tax_id"
            ],
            orchestrator,
            dirtyOut,
            dirtyErr,
            ct);

        dirtyExit.ShouldBe(1);
        var dirtyReport = dirtyOut.ToString();
        dirtyReport.ShouldContain("ISSUES_FOUND (2)");
        dirtyReport.ShouldNotContain("RO123456");
        dirtyReport.ShouldNotContain("Bob MissingEmail");
    }

    [Fact]
    public async Task ApiScan_RejectsNonAllowlistedEnvVarSecretReflection_With400AndNoStore()
    {
        var ct = TestContext.Current.CancellationToken;
        Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", "ProdHmacKey9876543210==");

        try
        {
            await using var factory = CreateFactory(disableLivePreview: false);
            using var client = factory.CreateClient();

            var response = await client.PostAsJsonAsync(
                "/api/v1/scans",
                new RunScanHttpRequest(
                    "Blocked Env Var Test",
                    DatabaseDialect.Sqlite,
                    ConnectionEnvVar: "SECURITY__HMACSECRET",
                    SchemaName: "main",
                    TableName: "customers",
                    PrimaryKeyColumn: "id",
                    NotNullColumns: ["email"]),
                JsonOptions,
                ct);

            response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
            response.Headers.CacheControl?.NoStore.ShouldBeTrue();

            var body = await response.Content.ReadAsStringAsync(ct);
            body.Contains("prodhmackey", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
        }
        finally
        {
            Environment.SetEnvironmentVariable("SECURITY__HMACSECRET", null);
        }
    }

    [Fact]
    public async Task ApiScan_ScrubsMalformedConnectionStringErrors_ForHeaderAndEnvVar_With400AndNoStore()
    {
        var ct = TestContext.Current.CancellationToken;
        const string malformedSecretConn = "SuperSecretValue987654==";
        Environment.SetEnvironmentVariable("DQC_TARGET_BAD_CONN", malformedSecretConn);

        try
        {
            await using var factory = CreateFactory(disableLivePreview: false);
            using var client = factory.CreateClient();

            foreach (var dialect in new[] { DatabaseDialect.Sqlite, DatabaseDialect.PostgreSql })
            {
                var schemaName = dialect == DatabaseDialect.Sqlite ? "main" : "public";

                using var headerReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
                {
                    Content = JsonContent.Create(
                        new RunScanHttpRequest(
                            "Malformed Header Conn Test",
                            dialect,
                            ConnectionEnvVar: null,
                            SchemaName: schemaName,
                            TableName: "customers",
                            PrimaryKeyColumn: "id",
                            NotNullColumns: ["email"]),
                        options: JsonOptions)
                };
                headerReq.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, malformedSecretConn);

                var headerRes = await client.SendAsync(headerReq, ct);
                headerRes.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
                headerRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
                var headerBody = await headerRes.Content.ReadAsStringAsync(ct);
                headerBody.Contains("supersecretvalue", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();

                var envRes = await client.PostAsJsonAsync(
                    "/api/v1/scans",
                    new RunScanHttpRequest(
                        "Malformed Env Conn Test",
                        dialect,
                        ConnectionEnvVar: "DQC_TARGET_BAD_CONN",
                        SchemaName: schemaName,
                        TableName: "customers",
                        PrimaryKeyColumn: "id",
                        NotNullColumns: ["email"]),
                    JsonOptions,
                    ct);

                envRes.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
                envRes.Headers.CacheControl?.NoStore.ShouldBeTrue();
                var envBody = await envRes.Content.ReadAsStringAsync(ct);
                envBody.Contains("supersecretvalue", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("DQC_TARGET_BAD_CONN", null);
        }
    }

    private WebApplicationFactory<Program> CreateFactory(bool disableLivePreview)
    {
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = _stateConnStr,
                    ["Security:DisableLivePreview"] = disableLivePreview.ToString(),
                    ["Security:HmacSecret"] = "dqc-e2e-test-hmac-secret-key-32b"
                });
            });
        });
    }

    private static async Task<string> DumpAllStateDbTextAsync(string stateDbPath, CancellationToken ct)
    {
        await using var conn = new SqliteConnection($"Data Source={stateDbPath};Mode=ReadOnly");
        await conn.OpenAsync(ct);

        var tables = new[] { "ValidationConfigurations", "ValidationRuns", "FoundIssues", "IssueLocators", "Reports" };
        var dump = new StringWriter();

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
