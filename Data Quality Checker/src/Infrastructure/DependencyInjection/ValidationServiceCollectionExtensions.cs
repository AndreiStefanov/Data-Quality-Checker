using System.Text;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Infrastructure.Dialects;
using Microsoft.Extensions.Options;

namespace DataQualityChecker.Infrastructure.DependencyInjection;

/// <summary>
/// Registers target SQL dialects, split scalar/relational executors, orchestration, and live preview services.
/// </summary>
public static partial class ValidationServiceCollectionExtensions
{
    private const string DevOnlyFallbackHmacSecret = "dqc-dev-only-hmac-key-not-for-prod";

    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Warning,
        Message = "DQC_HMAC_SECRET is not set; using development-only fallback HMAC key. Do not use in production.")]
    private static partial void LogDevFallbackHmacSecretWarning(ILogger logger);

    public static IServiceCollection AddDqcValidationEngine(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        services.Configure<SecurityOptions>(configuration.GetSection(SecurityOptions.SectionName));

        services.AddSingleton(sp =>
        {
            var options = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("DataQualityChecker.Security");
            var configuredSecret = Environment.GetEnvironmentVariable("DQC_HMAC_SECRET");
            if (string.IsNullOrWhiteSpace(configuredSecret))
            {
                configuredSecret = options.HmacSecret;
            }

            if (string.IsNullOrWhiteSpace(configuredSecret))
            {
                if (!environment.IsDevelopment())
                {
                    throw new InvalidOperationException(
                        "DQC_HMAC_SECRET must be configured with at least 16 bytes outside Development.");
                }

                LogDevFallbackHmacSecretWarning(logger);
                configuredSecret = DevOnlyFallbackHmacSecret;
            }

            return new HmacFingerprinter(Encoding.UTF8.GetBytes(configuredSecret));
        });

        services.AddSingleton<ISqlDialect, PostgresDialect>();
        services.AddSingleton<ISqlDialect, SqliteTargetDialect>();
        services.AddSingleton<ISqlDialectFactory, SqlDialectFactory>();
        services.AddSingleton<IScalarRuleCompiler, ScalarRuleCompiler>();
        services.AddScoped<IScalarBatchExecutor, ScalarBatchExecutor>();
        services.AddScoped<IRelationalRuleExecutor, RelationalRuleExecutor>();
        services.AddScoped<ScanOrchestrator>();
        services.AddScoped<EphemeralReadThroughService>();

        return services;
    }
}
