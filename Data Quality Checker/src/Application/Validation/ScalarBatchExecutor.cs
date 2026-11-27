using System.Data.Common;
using System.Globalization;
using Dapper;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;

namespace DataQualityChecker.Application.Validation;

/// <summary>
/// Executes compiled single-pass scalar checks and harvests bounded PK/HMAC samples
/// only when a rule reports FailedCount &gt; 0.
/// </summary>
public interface IScalarBatchExecutor
{
    Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<ScalarRuleDefinition> rules,
        HmacFingerprinter fingerprinter,
        CancellationToken cancellationToken = default);

    Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<ScalarRuleDefinition> rules,
        HmacFingerprinter fingerprinter,
        DbConnection connection,
        DbTransaction? transaction,
        CancellationToken cancellationToken = default);
}

public sealed class ScalarBatchExecutor(
    ISqlDialectFactory dialectFactory,
    IScalarRuleCompiler compiler) : IScalarBatchExecutor
{
    public Task<RuleBatchResult> ExecuteAsync(
        ValidationTarget target,
        IReadOnlyList<ScalarRuleDefinition> rules,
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
        IReadOnlyList<ScalarRuleDefinition> rules,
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
        var compiled = compiler.Compile(dialect, target.SchemaName, target.TableName, rules);

        var rowObject = await connection.QuerySingleAsync(
            new CommandDefinition(
                compiled.AggregateSql,
                transaction: transaction,
                commandTimeout: dialect.DefaultCommandTimeoutSeconds,
                cancellationToken: cancellationToken));

        var row = (IDictionary<string, object>)rowObject;
        var totalRows = Convert.ToInt64(row["TotalRows"], CultureInfo.InvariantCulture);

        var issues = new List<FoundIssue>();
        foreach (var entry in compiled.Entries)
        {
            var failedCount = Convert.ToInt64(row[entry.Check.ResultAlias], CultureInfo.InvariantCulture);
            if (failedCount <= 0)
            {
                continue;
            }

            var sampleSql = dialect.BuildSampleFailingPrimaryKeysSql(
                target.SchemaName,
                target.TableName,
                target.PrimaryKeyColumn,
                entry.Check.FailurePredicateSql,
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
                () => dialect.BuildScalarNonSurrogatePkProbeSql(
                    target.SchemaName,
                    target.TableName,
                    target.PrimaryKeyColumn,
                    entry.Check.FailurePredicateSql),
                cancellationToken);

            issues.Add(RuleIssueFactory.CreateIssue(
                target,
                entry.Rule,
                fingerprinter,
                totalRows,
                failedCount,
                samplePks,
                entry.Check.FailurePredicateSql,
                hasUninspectedNonSurrogatePk));
        }

        return new RuleBatchResult(totalRows, issues);
    }
}
