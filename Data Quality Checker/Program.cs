using DataQualityChecker.Infrastructure.DependencyInjection;
using DataQualityChecker.Infrastructure.Logging;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Scalar.AspNetCore;
using Serilog;

// Bootstrap logger captures startup errors with PII/secret scrubbing active
Log.Logger = new LoggerConfiguration()
    .WriteTo.Console(new SanitizingTextFormatter())
    .CreateBootstrapLogger();

try
{
    var builder = WebApplication.CreateBuilder(args);

    builder.Host.UseSerilog((context, services, config) => config
        .ReadFrom.Configuration(context.Configuration)
        .ReadFrom.Services(services)
        .Destructure.With<PiiRedactingDestructuringPolicy>()
        .Enrich.FromLogContext()
        .Enrich.With<PiiRedactingLogEventEnricher>()
        .WriteTo.Console(new SanitizingTextFormatter()));

    var defaultConnectionString = builder.Configuration.GetConnectionString("DefaultConnection")
        ?? "Data Source=App_Data/dqc.db";

    // Embedded SQLite (WAL) internal state store
    builder.Services.AddSingleton<SqlitePragmaConnectionInterceptor>();
    builder.Services.AddDbContext<DqcDbContext>((serviceProvider, options) =>
        options.UseSqlite(defaultConnectionString)
            .AddInterceptors(serviceProvider.GetRequiredService<SqlitePragmaConnectionInterceptor>()));

    // Native .NET 10 OpenAPI + Scalar + Controllers + Validation Engine
    builder.Services.AddDqcValidationEngine();
    builder.Services.AddControllers();
    builder.Services.AddOpenApi();

    var app = builder.Build();

    // Ensure SQLite folder exists and apply migrations on startup
    SqliteDatabaseSetup.EnsureDirectoryExists(defaultConnectionString);
    using (var scope = app.Services.CreateScope())
    {
        var db = scope.ServiceProvider.GetRequiredService<DqcDbContext>();
        db.Database.Migrate();
    }

    app.MapOpenApi();
    app.MapScalarApiReference();

    app.MapGet("/healthz", async (DqcDbContext db, CancellationToken ct) =>
    {
        var connection = db.Database.GetDbConnection();
        await connection.OpenAsync(ct);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode;";
        var journalMode = (await cmd.ExecuteScalarAsync(ct))?.ToString() ?? "unknown";
        return Results.Ok(new { status = "healthy", storage = "sqlite", journalMode });
    })
    .WithName("HealthCheck");

    app.UseAuthorization();
    app.MapControllers();

    app.Run();
}
catch (Exception ex) when (ex is not HostAbortedException)
{
    Log.Fatal(ex, "Application terminated unexpectedly");
}
finally
{
    Log.CloseAndFlush();
}

public partial class Program;
