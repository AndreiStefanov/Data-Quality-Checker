namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Compiles multiple scalar column rules for a single table into one single-pass SQL query.
/// </summary>
public interface IScalarRuleCompiler
{
    CompiledScalarBatch Compile(
        ISqlDialect dialect,
        string? schemaName,
        string tableName,
        IReadOnlyList<ScalarRuleDefinition> rules);
}

public sealed record CompiledScalarRuleEntry(
    ScalarRuleDefinition Rule,
    CompiledScalarCheck Check);

public sealed record CompiledScalarBatch(
    string AggregateSql,
    IReadOnlyList<CompiledScalarRuleEntry> Entries);

public sealed class ScalarRuleCompiler : IScalarRuleCompiler
{
    public CompiledScalarBatch Compile(
        ISqlDialect dialect,
        string? schemaName,
        string tableName,
        IReadOnlyList<ScalarRuleDefinition> rules)
    {
        ArgumentNullException.ThrowIfNull(dialect);
        ArgumentNullException.ThrowIfNull(rules);

        if (rules.Count == 0)
        {
            throw new ArgumentException("At least one scalar rule is required to compile a batch.", nameof(rules));
        }

        var entries = new List<CompiledScalarRuleEntry>(rules.Count);
        var checks = new List<CompiledScalarCheck>(rules.Count);
        var seenRuleIds = new HashSet<string>(StringComparer.Ordinal);

        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            ArgumentException.ThrowIfNullOrWhiteSpace(rule.RuleId);
            if (!seenRuleIds.Add(rule.RuleId))
            {
                throw new ArgumentException($"Duplicate RuleId '{rule.RuleId}' in scalar batch.", nameof(rules));
            }

            var predicateSql = rule switch
            {
                NotNullOrEmptyRule => dialect.BuildNotNullOrEmptyPredicate(rule.ColumnName),
                _ => throw new NotSupportedException($"Scalar rule '{rule.GetType().Name}' is not supported.")
            };

            var alias = $"Rule_{i}_Fail";
            var compiledCheck = new CompiledScalarCheck(rule.RuleId, alias, predicateSql);
            entries.Add(new CompiledScalarRuleEntry(rule, compiledCheck));
            checks.Add(compiledCheck);
        }

        var aggregateSql = dialect.BuildScalarBatchSelectSql(schemaName, tableName, checks);
        return new CompiledScalarBatch(aggregateSql, entries);
    }
}
