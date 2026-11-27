using System.Data.Common;
using System.Globalization;
using Dapper;
using DataQualityChecker.Domain.Enums;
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
    public async Task<RuleBatchResult> ExecuteAsync(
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
            return new RuleBatchResult(0, []);
        }

        var dialect = dialectFactory.GetDialect(target.Dialect);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(dialect.DefaultCommandTimeoutSeconds));
        var linkedCt = timeoutCts.Token;

        try
        {
            await using var connection = await dialect.OpenReadOnlyConnectionAsync(target.ConnectionString, linkedCt);
            await using var transaction = await dialect.BeginReadOnlyTransactionAsync(connection, linkedCt);

            return await ExecuteAsync(target, rules, fingerprinter, connection, transaction, linkedCt);
        }
        catch (OperationCanceledException oce) when (timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Target database scan exceeded the {dialect.DefaultCommandTimeoutSeconds}s timeout.",
                oce);
        }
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

                    var hasUninspectedNonSurrogatePk = false;
                    if (PiiKeyGuard.ResolveInitialStrategy(target.IsPrimaryKeyPii, target.PrimaryKeyColumn) == LocatorStrategy.SurrogatePkSample)
                    {
                        if (samplePks.Count == 0)
                        {
                            hasUninspectedNonSurrogatePk = true;
                        }
                        else if (samplePks.Count < failedCount
                            && samplePks.All(pk => PiiKeyGuard.IsSafeSurrogatePkValue(pk, target.PrimaryKeyColumn)))
                        {
                            var probeSql = dialect.BuildUniqueNonSurrogatePkProbeSql(
                                target.SchemaName,
                                target.TableName,
                                target.PrimaryKeyColumn,
                                uniqueRule.ColumnName);

                            var probeHit = await connection.QueryFirstOrDefaultAsync<int?>(
                                new CommandDefinition(
                                    probeSql,
                                    transaction: transaction,
                                    commandTimeout: dialect.DefaultCommandTimeoutSeconds,
                                    cancellationToken: cancellationToken));

                            hasUninspectedNonSurrogatePk = probeHit.HasValue;
                        }
                    }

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
