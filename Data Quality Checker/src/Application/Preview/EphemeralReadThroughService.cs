using System.Text.Json;
using Dapper;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.SystemEntities;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DataQualityChecker.Application.Preview;

/// <summary>
/// Executes bounded (LIMIT 50, 5s timeout), read-only live previews directly against the target
/// database in memory without writing raw cell values to disk or logs.
/// </summary>
public sealed class EphemeralReadThroughService(
    DqcDbContext dbContext,
    ISqlDialectFactory dialectFactory,
    IOptions<SecurityOptions> securityOptions)
{
    public const int MaxPreviewRows = 50;
    public const int PreviewTimeoutSeconds = 5;

    public async Task<IssuePreviewResult> PreviewAsync(
        IssuePreviewRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (securityOptions.Value.DisableLivePreview)
        {
            throw new LivePreviewDisabledException(
                "Live row preview is disabled by Security:DisableLivePreview.");
        }

        var issue = await dbContext.FoundIssues
            .AsNoTracking()
            .Include(i => i.Locators)
            .FirstOrDefaultAsync(i => i.ValidationRunId == request.RunId && i.Id == request.IssueId, cancellationToken)
            ?? throw new IssueNotFoundException($"Issue '{request.IssueId}' under run '{request.RunId}' was not found.");

        var run = await dbContext.ValidationRuns
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.Id == request.RunId, cancellationToken)
            ?? throw new IssueNotFoundException($"Validation run '{request.RunId}' was not found.");

        var config = await dbContext.ValidationConfigurations
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == run.ConfigurationId, cancellationToken)
            ?? throw new IssueNotFoundException($"Configuration '{run.ConfigurationId}' was not found.");

        var resolved = ConnectionStringResolver.Resolve(
            request.InlineConnectionString,
            request.ConnectionEnvVar,
            config.SourceIdentifier);

        var dialect = dialectFactory.GetDialect(run.Dialect);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(PreviewTimeoutSeconds));
        var previewCt = timeoutCts.Token;

        IEnumerable<dynamic> rawRows;
        try
        {
            await using var connection = await dialect.OpenReadOnlyConnectionAsync(resolved.ConnectionString, previewCt);
            await using var transaction = await dialect.BeginReadOnlyTransactionAsync(connection, previewCt);

            if (issue.LocatorStrategy == LocatorStrategy.SurrogatePkSample)
            {
                var samplePks = issue.Locators
                    .Select(l => l.SurrogatePkValue)
                    .Where(pk => !string.IsNullOrWhiteSpace(pk))
                    .Cast<string>()
                    .ToArray();

                if (samplePks.Length == 0)
                {
                    return new IssuePreviewResult(
                        run.Id,
                        issue.Id,
                        issue.LocatorStrategy,
                        Masked: !request.Unmask,
                        MaxPreviewRows,
                        []);
                }

                var ruleType = ResolveRuleType(issue);
                var additionalFailurePredicateSql = ruleType == nameof(NotNullOrEmptyRule)
                    ? dialect.BuildNotNullOrEmptyPredicate(issue.ColumnName)
                    : null;
                var uniqueColumnName = ruleType == nameof(UniqueColumnRule)
                    ? issue.ColumnName
                    : null;

                var (sql, parameters) = await dialect.PreparePreviewByPrimaryKeysAsync(
                    connection,
                    transaction,
                    run.SchemaName,
                    issue.TableName,
                    config.PrimaryKeyColumn,
                    samplePks,
                    MaxPreviewRows,
                    PreviewTimeoutSeconds,
                    additionalFailurePredicateSql,
                    uniqueColumnName,
                    previewCt);

                rawRows = await connection.QueryAsync(
                    new CommandDefinition(
                        sql,
                        parameters,
                        transaction: transaction,
                        commandTimeout: PreviewTimeoutSeconds,
                        cancellationToken: previewCt));
            }
            else
            {
                var sql = BuildEphemeralPredicatePreviewSql(dialect, run.SchemaName, config.PrimaryKeyColumn, issue);
                rawRows = await connection.QueryAsync(
                    new CommandDefinition(
                        sql,
                        new { Limit = MaxPreviewRows },
                        transaction: transaction,
                        commandTimeout: PreviewTimeoutSeconds,
                        cancellationToken: previewCt));
            }
        }
        catch (OperationCanceledException oce) when (timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Live preview exceeded the {PreviewTimeoutSeconds}s timeout.",
                oce);
        }

        var effectiveIsPrimaryKeyPii = config.IsPrimaryKeyPii
            || issue.LocatorStrategy == LocatorStrategy.EphemeralPredicateOnly;

        var maskedRows = rawRows
            .Cast<IDictionary<string, object>>()
            .Select(row => ValueMasker.MaskRow(
                row,
                config.PrimaryKeyColumn,
                effectiveIsPrimaryKeyPii,
                request.Unmask))
            .ToArray();

        return new IssuePreviewResult(
            run.Id,
            issue.Id,
            issue.LocatorStrategy,
            Masked: !request.Unmask,
            MaxPreviewRows,
            maskedRows);
    }

    private static string BuildEphemeralPredicatePreviewSql(
        ISqlDialect dialect,
        string schemaName,
        string primaryKeyColumn,
        FoundIssue issue)
    {
        var ruleType = ResolveRuleType(issue);

        return ruleType switch
        {
            nameof(NotNullOrEmptyRule) => dialect.BuildPreviewByScalarPredicateSql(
                schemaName,
                issue.TableName,
                primaryKeyColumn,
                dialect.BuildNotNullOrEmptyPredicate(issue.ColumnName)),

            nameof(UniqueColumnRule) => dialect.BuildPreviewUniqueDuplicatesSql(
                schemaName,
                issue.TableName,
                primaryKeyColumn,
                issue.ColumnName),

            _ => throw new NotSupportedException(
                $"Ephemeral live preview is not implemented for rule type '{ruleType ?? "unknown"}'.")
        };
    }

    private static string? ResolveRuleType(FoundIssue issue)
    {
        if (string.IsNullOrWhiteSpace(issue.RuleDefinitionJson))
        {
            return null;
        }

        using var doc = JsonDocument.Parse(issue.RuleDefinitionJson);
        return doc.RootElement.TryGetProperty("ruleType", out var prop)
            ? prop.GetString()
            : null;
    }
}

public sealed record IssuePreviewRequest(
    Guid RunId,
    Guid IssueId,
    string? InlineConnectionString,
    string? ConnectionEnvVar,
    bool Unmask);

public sealed record IssuePreviewResult(
    Guid RunId,
    Guid IssueId,
    LocatorStrategy StrategyUsed,
    bool Masked,
    int RowLimit,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows);

public sealed class LivePreviewDisabledException(string message) : InvalidOperationException(message);

public sealed class IssueNotFoundException(string message) : KeyNotFoundException(message);
