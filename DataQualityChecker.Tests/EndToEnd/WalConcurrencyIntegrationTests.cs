using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Presentation.Api;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.EndToEnd;

[Collection(DataQualityChecker.Tests.Presentation.Cli.ProcessGlobalTestGroup.Name)]
public sealed class WalConcurrencyIntegrationTests : IAsyncLifetime
{
    private const int ConcurrentScanCount = 15;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "dqc-wal-concurrency-tests",
        Guid.NewGuid().ToString("N"));

    private string _targetDbPath = string.Empty;
    private string _targetConnStr = string.Empty;
    private string _stateDbPath = string.Empty;
    private string _stateConnStr = string.Empty;

    public async ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        _targetDbPath = Path.Combine(_tempDir, "target_wal_concurrent.db");
        _targetConnStr = $"Data Source={_targetDbPath}";
        _stateDbPath = Path.Combine(_tempDir, "App_Data", "dqc_wal_concurrent.db");
        _stateConnStr = $"Data Source={_stateDbPath}";

        await using var conn = new SqliteConnection(_targetConnStr);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                customer_email TEXT NULL,
                invoice_code TEXT NULL,
                order_status TEXT NOT NULL
            );
            INSERT INTO orders (id, customer_email, invoice_code, order_status) VALUES
                (1, 'alice@acme.test', 'INV-001', 'paid'),
                (2, NULL, 'INV-002', 'paid'),
                (3, '   ', 'INV-002', 'pending'),
                (4, 'dave@acme.test', 'INV-003', 'shipped'),
                (5, 'eve@acme.test', NULL, 'paid'),
                (6, 'frank@acme.test', 'INV-004', 'clean');
            """;
        await cmd.ExecuteNonQueryAsync();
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
    public async Task PostScans_15ConcurrentRequests_AllSucceedUnderSqliteWalWithoutLockErrors()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = _stateConnStr,
                    ["Security:HmacSecret"] = "dqc-wal-concurrency-hmac-secret-32b"
                });
            });
        });

        using var client = factory.CreateClient();

        // Warm up host initialization & migrations before releasing concurrent scan traffic.
        var healthRes = await client.GetAsync("/healthz", ct);
        healthRes.StatusCode.ShouldBe(HttpStatusCode.OK);

        var startBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var scanTasks = Enumerable.Range(0, ConcurrentScanCount)
            .Select(index => Task.Run(async () =>
            {
                await startBarrier.Task;

                var requestPayload = BuildConcurrentRequest(index);
                using var msg = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
                {
                    Content = JsonContent.Create(requestPayload, options: JsonOptions)
                };
                msg.Headers.Add(ConnectionStringResolver.TargetConnectionHeaderName, _targetConnStr);

                var response = await client.SendAsync(msg, ct);
                var body = await response.Content.ReadAsStringAsync(ct);

                response.StatusCode.ShouldBe(
                    HttpStatusCode.OK,
                    $"Concurrent scan #{index} ({requestPayload.Name}) returned {(int)response.StatusCode} {response.StatusCode}. Body: {body}");

                var summary = JsonSerializer.Deserialize<ScanRunSummary>(body, JsonOptions);
                summary.ShouldNotBeNull($"Concurrent scan #{index} returned null summary. Body: {body}");
                return summary;
            }, ct))
            .ToArray();

        startBarrier.SetResult();
        var summaries = await Task.WhenAll(scanTasks);

        summaries.Length.ShouldBe(ConcurrentScanCount);
        summaries.ShouldAllBe(s => s.Status == ValidationRunStatus.Completed);
        summaries.Select(s => s.RunId).Distinct().Count().ShouldBe(ConcurrentScanCount);

        // Verify SQLite state directly via read-only connection.
        await using var stateConn = new SqliteConnection($"Data Source={_stateDbPath};Mode=ReadOnly");
        await stateConn.OpenAsync(ct);

        await using (var pragmaCmd = stateConn.CreateCommand())
        {
            pragmaCmd.CommandText = "PRAGMA journal_mode;";
            var journalMode = (await pragmaCmd.ExecuteScalarAsync(ct))?.ToString();
            journalMode.ShouldBe("wal", StringCompareShould.IgnoreCase);
        }

        await using (var runsCmd = stateConn.CreateCommand())
        {
            runsCmd.CommandText = "SELECT COUNT(*) FROM ValidationRuns WHERE Status = 'Completed';";
            var completedRuns = Convert.ToInt64(await runsCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            completedRuns.ShouldBe(ConcurrentScanCount);
        }

        await using (var reportsCmd = stateConn.CreateCommand())
        {
            reportsCmd.CommandText = "SELECT COUNT(*) FROM Reports;";
            var reportCount = Convert.ToInt64(await reportsCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            reportCount.ShouldBe(ConcurrentScanCount);
        }
    }

    private static RunScanHttpRequest BuildConcurrentRequest(int index)
    {
        // Mix shared and distinct configuration names and rule sets so both ValidationConfigurations
        // lookups/inserts and ValidationRuns/FoundIssues/Reports writes collide concurrently.
        return (index % 3) switch
        {
            0 => new RunScanHttpRequest(
                Name: "Shared Failing Orders Check",
                Dialect: DatabaseDialect.Sqlite,
                ConnectionEnvVar: null,
                SchemaName: "main",
                TableName: "orders",
                PrimaryKeyColumn: "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: ["customer_email"],
                UniqueColumns: ["invoice_code"]),
            1 => new RunScanHttpRequest(
                Name: "Shared Clean Orders Check",
                Dialect: DatabaseDialect.Sqlite,
                ConnectionEnvVar: null,
                SchemaName: "main",
                TableName: "orders",
                PrimaryKeyColumn: "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: ["order_status"],
                UniqueColumns: null),
            _ => new RunScanHttpRequest(
                Name: $"Distinct Orders Check #{index}",
                Dialect: DatabaseDialect.Sqlite,
                ConnectionEnvVar: null,
                SchemaName: "main",
                TableName: "orders",
                PrimaryKeyColumn: "id",
                IsPrimaryKeyPii: false,
                NotNullColumns: index % 2 == 0 ? ["customer_email", "order_status"] : ["invoice_code"],
                UniqueColumns: index % 2 == 0 ? null : ["invoice_code"])
        };
    }
}
