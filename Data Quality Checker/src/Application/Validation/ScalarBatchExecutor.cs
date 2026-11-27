using System.Data.Common;
using System.Globalization;
using Dapper;
using DataQualityChecker.Domain.Enums;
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
    public async Task<RuleBatchResult> ExecuteAsync(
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
                    var probeSql = dialect.BuildScalarNonSurrogatePkProbeSql(
                        target.SchemaName,
                        target.TableName,
                        target.PrimaryKeyColumn,
                        entry.Check.FailurePredicateSql);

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
