using System.Data.Common;
using System.Globalization;
using Dapper;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Executes set-based relational/aggregate rules (GROUP BY HAVING uniqueness and future LEFT JOIN IS NULL FK checks).
/// </summary>
public interface IRelationalRuleExecutor
{
    Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<RelationalRuleDefinition> rules,
        HmacFingerprinter fingerprinter,
        CancellationToken cancellationToken = default);

    Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<RelationalRuleDefinition> rules,
        HmacFingerprinter fingerprinter,
        DbConnection connection,
        DbTransaction? transaction,
        CancellationToken cancellationToken = default);
}

public sealed class RelationalRuleExecutor(ISqlDialectFactory dialectFactory) : IRelationalRuleExecutor
{
    public Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<RelationalRuleDefinition> rules,
        HmacFingerprinter fingerprinter,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(fingerprinter);

        if (rules.Count == 0)
        {
            return Task.FromResult(new RuleBatchResult(0, []));
        }

        return RuleExecutionHelper.ExecuteInScopedSnapshotAsync(
            dialectFactory,
            target,
            (connection, transaction, ct) => ExecuteAsync(target, rules, fingerprinter, connection, transaction, ct),
            cancellationToken);
    }

    public async Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<RelationalRuleDefinition> rules,
        HmacFingerprinter fingerprinter,
        DbConnection connection,
        DbTransaction? transaction,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(fingerprinter);
        ArgumentNullException.ThrowIfNull(connection);

        if (rules.Count == 0)
        {
            return new RuleBatchResult(0, []);
        }

        var dialect = dialectFactory.GetDialect(target.Dialect);

        long totalRows = 0;
        var issues = new List<FoundIssue>();

        foreach (var rule in rules)
        {
            switch (rule)
            {
                case UniqueColumnRule uniqueRule:
                {
                    var countSql = dialect.BuildUniqueCountSql(
                        target.SchemaName,
                        target.TableName,
                        uniqueRule.ColumnName);

                    var countRow = (IDictionary<string, object>)await connection.QuerySingleAsync(
                        new CommandDefinition(
                            countSql,
                            transaction: transaction,
                            commandTimeout: dialect.DefaultCommandTimeoutSeconds,
                            cancellationToken: cancellationToken));

                    totalRows = Convert.ToInt64(countRow["TotalRows"], CultureInfo.InvariantCulture);
                    var failedCount = Convert.ToInt64(countRow["FailedCount"], CultureInfo.InvariantCulture);

                    if (failedCount <= 0)
                    {
                        continue;
                    }

                    var sampleSql = dialect.BuildUniqueSamplePrimaryKeysSql(
                        target.SchemaName,
                        target.TableName,
                        target.PrimaryKeyColumn,
                        uniqueRule.ColumnName,
                        PiiKeyGuard.MaxSampleLocators);

                    var samplePks = (await connection.QueryAsync<string>(
                        new CommandDefinition(
                            sampleSql,
                            new { Limit = PiiKeyGuard.MaxSampleLocators },
                            transaction: transaction,
                            commandTimeout: dialect.DefaultCommandTimeoutSeconds,
                            cancellationToken: cancellationToken))).AsList();

                    var hasUninspectedNonSurrogatePk = await RuleExecutionHelper.HasUninspectedNonSurrogatePkAsync(
                        target,
                        samplePks,
                        failedCount,
                        dialect,
                        connection,
                        transaction,
                        () => dialect.BuildUniqueNonSurrogatePkProbeSql(
                            target.SchemaName,
                            target.TableName,
                            target.PrimaryKeyColumn,
                            uniqueRule.ColumnName),
                        cancellationToken);

                    issues.Add(RuleIssueFactory.CreateIssue(
                        target,
                        uniqueRule,
                        fingerprinter,
                        totalRows,
                        failedCount,
                        samplePks,
                        hasUninspectedNonSurrogatePk: hasUninspectedNonSurrogatePk));
                    break;
                }

                default:
                    throw new NotSupportedException(
                        $"Relational rule '{rule.GetType().Name}' is not implemented yet.");
            }
        }

        return new RuleBatchResult(totalRows, issues);
    }
}
