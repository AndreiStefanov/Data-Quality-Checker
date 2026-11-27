using System.Globalization;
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
        await using var connection = await dialect.OpenReadOnlyConnectionAsync(resolved.ConnectionString, cancellationToken);
        await using var transaction = await dialect.BeginReadOnlyTransactionAsync(connection, cancellationToken);

        IEnumerable<dynamic> rawRows;
        if (issue.LocatorStrategy == LocatorStrategy.SurrogatePkSample)
        {
            var samplePks = issue.Locators
                .Select(l => l.SurrogatePkValue)
                .Where(pk => !string.IsNullOrWhiteSpace(pk))
                .Cast<string>()
                .Take(MaxPreviewRows)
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

            var sql = dialect.BuildPreviewByPrimaryKeysSql(
                run.SchemaName,
                issue.TableName,
                config.PrimaryKeyColumn);

            var parameters = BuildPrimaryKeyParameters(samplePks, MaxPreviewRows);
            rawRows = await connection.QueryAsync(
                new CommandDefinition(
                    sql,
                    parameters,
                    transaction: transaction,
                    commandTimeout: PreviewTimeoutSeconds,
                    cancellationToken: cancellationToken));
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
                    cancellationToken: cancellationToken));
        }

        var maskedRows = rawRows
            .Cast<IDictionary<string, object>>()
            .Select(row => ValueMasker.MaskRow(
                row,
                config.PrimaryKeyColumn,
                config.IsPrimaryKeyPii,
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
        using var doc = JsonDocument.Parse(issue.RuleDefinitionJson);
        var ruleType = doc.RootElement.TryGetProperty("ruleType", out var prop)
            ? prop.GetString()
            : null;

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

    private static object BuildPrimaryKeyParameters(string[] samplePks, int limit)
    {
        var int64Values = new long[samplePks.Length];
        var allInt64 = true;
        for (var i = 0; i < samplePks.Length; i++)
        {
            if (!long.TryParse(samplePks[i], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int64Values[i]))
            {
                allInt64 = false;
                break;
            }
        }

        if (allInt64)
        {
            return new { PrimaryKeys = int64Values, Limit = limit };
        }

        var guidValues = new Guid[samplePks.Length];
        var allGuid = true;
        for (var i = 0; i < samplePks.Length; i++)
        {
            if (!Guid.TryParse(samplePks[i], out guidValues[i]))
            {
                allGuid = false;
                break;
            }
        }

        return allGuid
            ? new { PrimaryKeys = guidValues, Limit = limit }
            : new { PrimaryKeys = samplePks, Limit = limit };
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
