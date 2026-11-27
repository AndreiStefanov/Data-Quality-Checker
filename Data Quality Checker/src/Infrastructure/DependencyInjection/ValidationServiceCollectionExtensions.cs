using DataQualityChecker.Application.Validation;
using DataQualityChecker.Infrastructure.Dialects;

namespace DataQualityChecker.Infrastructure.DependencyInjection;

/// <summary>
/// Registers Task 4 target SQL dialects and split scalar/relational rule executors.
/// </summary>
public static class ValidationServiceCollectionExtensions
{
    public static IServiceCollection AddDqcValidationEngine(this IServiceCollection services)
    {
        services.AddSingleton<ISqlDialect, PostgresDialect>();
        services.AddSingleton<ISqlDialect, SqliteTargetDialect>();
        services.AddSingleton<ISqlDialectFactory, SqlDialectFactory>();
        services.AddSingleton<IScalarRuleCompiler, ScalarRuleCompiler>();
        services.AddScoped<IScalarBatchExecutor, ScalarBatchExecutor>();
        services.AddScoped<IRelationalRuleExecutor, RelationalRuleExecutor>();

        return services;
    }
}
