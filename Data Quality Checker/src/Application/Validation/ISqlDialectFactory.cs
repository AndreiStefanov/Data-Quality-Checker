using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Resolves an <see cref="ISqlDialect"/> implementation for a target operational SQL engine.
/// </summary>
public interface ISqlDialectFactory
{
    ISqlDialect GetDialect(DatabaseDialect dialect);
}

public sealed class SqlDialectFactory(IEnumerable<ISqlDialect> dialects) : ISqlDialectFactory
{
    private readonly IReadOnlyDictionary<DatabaseDialect, ISqlDialect> _dialects =
        dialects.ToDictionary(d => d.Dialect);

    public ISqlDialect GetDialect(DatabaseDialect dialect)
    {
        if (_dialects.TryGetValue(dialect, out var resolved))
        {
            return resolved;
        }

        throw new NotSupportedException(
            $"Database dialect '{dialect}' is not enabled in the current V1.0 build.");
    }
}
