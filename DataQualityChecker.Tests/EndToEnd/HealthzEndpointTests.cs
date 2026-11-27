using System.Globalization;
using System.Net;
using System.Text.Json;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.EndToEnd;

[Collection(DataQualityChecker.Tests.Presentation.Cli.CliAndStartupExitCodeCollection.Name)]
public sealed class HealthzEndpointTests
{
    [Fact]
    public async Task Healthz_Returns200HealthyWithWalMode_AndRunsPragmaInterceptor()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), "dqc-healthz-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var stateDbPath = Path.Combine(tempDir, "App_Data", "healthz_state.db");
        var stateConnStr = $"Data Source={stateDbPath}";

        try
        {
            await using var factory = CreateFactory(stateConnStr);
            using var client = factory.CreateClient();

            var response = await client.GetAsync("/healthz", ct);
            response.StatusCode.ShouldBe(HttpStatusCode.OK);

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            doc.RootElement.GetProperty("status").GetString().ShouldBe("healthy");
            doc.RootElement.GetProperty("storage").GetString().ShouldBe("sqlite");
            doc.RootElement.GetProperty("journalMode").GetString()
                .ShouldBe("wal", StringCompareShould.IgnoreCase);

            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<DqcDbContext>();
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                var conn = db.Database.GetDbConnection();

                await using var fkCmd = conn.CreateCommand();
                fkCmd.CommandText = "PRAGMA foreign_keys;";
                Convert.ToInt32(await fkCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture).ShouldBe(1);

                await using var busyCmd = conn.CreateCommand();
                busyCmd.CommandText = "PRAGMA busy_timeout;";
                Convert.ToInt32(await busyCmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture).ShouldBe(5000);
            }
            finally
            {
                await db.Database.CloseConnectionAsync();
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Healthz_Returns503Unhealthy_WhenInMemoryJournalModeIsActive()
    {
        var ct = TestContext.Current.CancellationToken;
        var memConnStr = $"Data Source=file:healthz_mem_test_{Guid.NewGuid():N}?mode=memory&cache=shared";

        await using var keeper = new SqliteConnection(memConnStr);
        await keeper.OpenAsync(ct);

        await using var factory = CreateFactory(memConnStr);
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/healthz", ct);
        response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);

        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        doc.RootElement.GetProperty("status").GetString().ShouldBe("unhealthy");
        doc.RootElement.GetProperty("storage").GetString().ShouldBe("sqlite");
        doc.RootElement.GetProperty("journalMode").GetString()
            .ShouldBe("memory", StringCompareShould.IgnoreCase);
    }

    [Fact]
    public async Task Healthz_Returns503Unhealthy_WhenStateDbConnectionFails()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), "dqc-healthz-fail-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var validStateDbPath = Path.Combine(tempDir, "App_Data", "valid_state.db");
        var mutableSource = new MutableConnectionStringSource($"Data Source={validStateDbPath}");

        try
        {
            await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Development");
                builder.ConfigureAppConfiguration((_, config) =>
                {
                    config.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Security:HmacSecret"] = "dqc-healthz-test-hmac-secret-32b"
                    });
                    config.Add(mutableSource);
                });
            });

            using var client = factory.CreateClient();

            // Point Data Source at an existing directory so OpenConnectionAsync throws SqliteException
            mutableSource.SetConnectionString($"Data Source={tempDir}");

            var response = await client.GetAsync("/healthz", ct);
            response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            doc.RootElement.GetProperty("status").GetString().ShouldBe("unhealthy");
            doc.RootElement.GetProperty("storage").GetString().ShouldBe("sqlite");
            doc.RootElement.GetProperty("detail").GetString().ShouldBe("Internal state database health check failed.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static WebApplicationFactory<Program> CreateFactory(string stateConnectionString)
    {
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = stateConnectionString,
                    ["Security:HmacSecret"] = "dqc-healthz-test-hmac-secret-32b"
                });
            });
        });
    }

    private sealed class MutableConnectionStringSource(string initialConnectionString) : IConfigurationSource
    {
        private readonly MutableConnectionStringProvider _provider = new(initialConnectionString);

        public IConfigurationProvider Build(IConfigurationBuilder builder) => _provider;

        public void SetConnectionString(string connectionString) => _provider.SetConnectionString(connectionString);

        private sealed class MutableConnectionStringProvider : ConfigurationProvider
        {
            public MutableConnectionStringProvider(string initialConnectionString)
            {
                Data["ConnectionStrings:DefaultConnection"] = initialConnectionString;
            }

            public void SetConnectionString(string connectionString)
            {
                Data["ConnectionStrings:DefaultConnection"] = connectionString;
                OnReload();
            }
        }
    }
}
