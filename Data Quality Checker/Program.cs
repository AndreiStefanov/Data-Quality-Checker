using System.Text.Json.Serialization;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Infrastructure.DependencyInjection;
using DataQualityChecker.Infrastructure.Logging;
using DataQualityChecker.Infrastructure.Persistence;
using DataQualityChecker.Presentation.Api;
using DataQualityChecker.Presentation.Cli;
using Microsoft.EntityFrameworkCore;
using Scalar.AspNetCore;
using Serilog;
using Serilog.Events;

var isCliScan = args.Length > 0 && args[0].Equals("scan", StringComparison.OrdinalIgnoreCase);

// Bootstrap logger captures startup errors with PII/secret scrubbing active
Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Is(isCliScan ? LogEventLevel.Warning : LogEventLevel.Information)
    .WriteTo.Console(new SanitizingTextFormatter())
    .CreateLogger();

try
{
    string? cliStateDbOverride = null;
    if (isCliScan && !CliScanCommand.TryValidateArgs(args[1..], out cliStateDbOverride, out var cliValidationError))
    {
        await Console.Error.WriteLineAsync($"Error: {cliValidationError}");
        await Console.Error.WriteLineAsync(CliScanCommand.UsageText);
        return 2;
    }

    // Prevent CLI scan flags (like boolean --pii-pk) from colliding with ASP.NET Core CommandLineConfigurationProvider.
    var builder = WebApplication.CreateBuilder(isCliScan ? [] : args);

    if (isCliScan && !string.IsNullOrWhiteSpace(cliStateDbOverride))
    {
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:DefaultConnection"] = cliStateDbOverride,
            ["Dqc:InternalStateConnectionString"] = cliStateDbOverride
        });
    }

    builder.Host.UseSerilog((context, services, config) =>
    {
        config
            .ReadFrom.Configuration(context.Configuration)
            .ReadFrom.Services(services)
            .Destructure.With<PiiRedactingDestructuringPolicy>()
            .Enrich.FromLogContext()
            .Enrich.With<PiiRedactingLogEventEnricher>()
            .WriteTo.Console(new SanitizingTextFormatter());

        if (isCliScan)
        {
            config.MinimumLevel.Warning();
        }
    });

    // Embedded SQLite (WAL) internal state store (resolve connection string lazily so test host overrides apply)
    builder.Services.AddSingleton<SqlitePragmaConnectionInterceptor>();
    builder.Services.AddDbContext<DqcDbContext>((serviceProvider, options) =>
    {
        var connStr = cliStateDbOverride
            ?? serviceProvider.GetRequiredService<IConfiguration>().GetConnectionString("DefaultConnection")
            ?? "Data Source=App_Data/dqc.db";
        options.UseSqlite(connStr)
            .AddInterceptors(serviceProvider.GetRequiredService<SqlitePragmaConnectionInterceptor>());
    });

    builder.Services.ConfigureHttpJsonOptions(options =>
        options.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));

    builder.Services.AddDqcValidationEngine(builder.Configuration, builder.Environment);
    builder.Services.AddOpenApi();

    var app = builder.Build();

    if (isCliScan)
    {
        // Fail fast on missing/invalid DQC_HMAC_SECRET before creating App_Data/dqc.db or running migrations
        _ = app.Services.GetRequiredService<DataQualityChecker.Domain.Security.HmacFingerprinter>();
    }

    // Ensure SQLite folder exists and apply migrations on startup
    var runtimeConnectionString = cliStateDbOverride
        ?? app.Configuration.GetConnectionString("DefaultConnection")
        ?? "Data Source=App_Data/dqc.db";
    SqliteDatabaseSetup.EnsureDirectoryExists(runtimeConnectionString);
    using (var scope = app.Services.CreateScope())
    {
        var db = scope.ServiceProvider.GetRequiredService<DqcDbContext>();
        await db.Database.MigrateAsync();
    }

    if (isCliScan)
    {
        using var cliScope = app.Services.CreateScope();
        var orchestrator = cliScope.ServiceProvider.GetRequiredService<ScanOrchestrator>();
        return await CliScanCommand.ExecuteAsync(args[1..], orchestrator, Console.Out, Console.Error);
    }

    app.MapOpenApi();
    app.MapScalarApiReference();

    app.MapGet("/healthz", async (DqcDbContext db, CancellationToken ct) =>
    {
        try
        {
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                await using var cmd = db.Database.GetDbConnection().CreateCommand();
                cmd.CommandText = "PRAGMA journal_mode;";
                var journalMode = (await cmd.ExecuteScalarAsync(ct))?.ToString() ?? "unknown";

                if (!string.Equals(journalMode, "wal", StringComparison.OrdinalIgnoreCase))
                {
                    return Results.Json(
                        new
                        {
                            status = "unhealthy",
                            storage = "sqlite",
                            journalMode,
                            detail = "SQLite WAL journal mode is not active."
                        },
                        statusCode: StatusCodes.Status503ServiceUnavailable);
                }

                return Results.Ok(new { status = "healthy", storage = "sqlite", journalMode });
            }
            finally
            {
                await db.Database.CloseConnectionAsync();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Log.Warning(ex, "Health check failed for internal SQLite state store.");
            return Results.Json(
                new
                {
                    status = "unhealthy",
                    storage = "sqlite",
                    detail = "Internal state database health check failed."
                },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    })
    .WithName("HealthCheck");

    app.MapScanEndpoints();

    await app.RunAsync();
    return 0;
}
catch (Exception ex) when (ex is not HostAbortedException)
{
    Log.Fatal(ex, "Application terminated unexpectedly");
    if (isCliScan)
    {
        await Console.Error.WriteLineAsync($"Error: {SensitiveValueScrubber.ScrubExceptionMessage(ex)}");
        return 2;
    }

    return 1;
}
finally
{
    await Log.CloseAndFlushAsync();
}

public partial class Program;
