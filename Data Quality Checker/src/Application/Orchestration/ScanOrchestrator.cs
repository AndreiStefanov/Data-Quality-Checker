using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DataQualityChecker.Application.Validation;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using DataQualityChecker.Domain.SystemEntities;
using DataQualityChecker.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DataQualityChecker.Application.Orchestration;

/// <summary>
/// Coordinates scalar single-pass and relational/aggregate rule execution, zero-PII locator
/// generation, and metadata persistence inside Embedded SQLite.
/// </summary>
public sealed class ScanOrchestrator(
    DqcDbContext dbContext,
    ISqlDialectFactory dialectFactory,
    IScalarBatchExecutor scalarExecutor,
    IRelationalRuleExecutor relationalExecutor,
    HmacFingerprinter fingerprinter)
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web);

    public async Task<ScanRunSummary> RunScanAsync(
        ScanExecutionRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.ConnectionString);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.SourceIdentifier);

        var dialect = dialectFactory.GetDialect(request.Dialect);

        var safeTable = SqlIdentifierValidator.ValidateIdentifier(request.TableName?.Trim(), nameof(request));
        var safePk = SqlIdentifierValidator.ValidateIdentifier(request.PrimaryKeyColumn?.Trim(), nameof(request));
        var effectiveSchema = ResolveEffectiveSchema(request.Dialect, request.SchemaName);
        if (!string.IsNullOrWhiteSpace(effectiveSchema))
        {
            SqlIdentifierValidator.ValidateIdentifier(effectiveSchema, nameof(request));
        }

        var notNullColumns = DeduplicateColumns(request.NotNullColumns);
        var uniqueColumns = DeduplicateColumns(request.UniqueColumns);
        if (notNullColumns.Count == 0 && uniqueColumns.Count == 0)
        {
            throw new ArgumentException("At least one validation rule (--not-null or --unique) is required.");
        }

        dialect.QuoteIdentifier(safeTable);
        dialect.QuoteIdentifier(safePk);
        if (!string.IsNullOrWhiteSpace(effectiveSchema))
        {
            dialect.QuoteIdentifier(effectiveSchema);
        }

        foreach (var col in notNullColumns)
        {
            dialect.QuoteIdentifier(col);
        }

        foreach (var col in uniqueColumns)
        {
            dialect.QuoteIdentifier(col);
        }

        dialect.ValidateConnectionString(request.ConnectionString);

        var configName = ResolveConfigurationName(request.Name, effectiveSchema, safeTable, nameof(request));

        var scalarRules = notNullColumns
            .Select(col => (ScalarRuleDefinition)new NotNullOrEmptyRule(BuildSafeRuleId("not_null", col), col, Severity.High))
            .ToArray();

        var relationalRules = uniqueColumns
            .Select(col => (RelationalRuleDefinition)new UniqueColumnRule(BuildSafeRuleId("unique", col), col, Severity.High))
            .ToArray();

        var rulesMetadataJson = JsonSerializer.Serialize(
            new { notNullColumns, uniqueColumns },
            SerializerOptions);

        var configuration = await dbContext.ValidationConfigurations
            .FirstOrDefaultAsync(
                vc => vc.Name == configName
                      && vc.Dialect == request.Dialect
                      && vc.SourceIdentifier == request.SourceIdentifier
                      && vc.SchemaName == effectiveSchema
                      && vc.TableName == safeTable
                      && vc.PrimaryKeyColumn == safePk
                      && vc.IsPrimaryKeyPii == request.IsPrimaryKeyPii
                      && vc.RulesJson == rulesMetadataJson,
                cancellationToken);

        if (configuration is null)
        {
            configuration = new ValidationConfiguration
            {
                Name = configName,
                Dialect = request.Dialect,
                SourceIdentifier = request.SourceIdentifier,
                SchemaName = effectiveSchema,
                TableName = safeTable,
                PrimaryKeyColumn = safePk,
                IsPrimaryKeyPii = request.IsPrimaryKeyPii,
                RulesJson = rulesMetadataJson
            };
            dbContext.ValidationConfigurations.Add(configuration);
        }

        var run = new ValidationRunIdentifier
        {
            ConfigurationId = configuration.Id,
            Dialect = request.Dialect,
            SchemaName = effectiveSchema,
            TableName = safeTable,
            Status = ValidationRunStatus.Running
        };

        dbContext.ValidationRuns.Add(run);
        await dbContext.SaveChangesAsync(cancellationToken);

        using var scanTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scanTimeoutCts.CancelAfter(TimeSpan.FromSeconds(dialect.DefaultCommandTimeoutSeconds));
        var scanCt = scanTimeoutCts.Token;

        try
        {
            var target = new ValidationTarget(
                run.Id,
                request.Dialect,
                request.ConnectionString,
                effectiveSchema,
                safeTable,
                safePk,
                request.IsPrimaryKeyPii);

            await using var connection = await dialect.OpenReadOnlyConnectionAsync(request.ConnectionString, scanCt);
            await using var transaction = await dialect.BeginReadOnlyTransactionAsync(connection, scanCt);

            var scalarResult = await scalarExecutor.ExecuteAsync(
                target,
                scalarRules,
                fingerprinter,
                connection,
                transaction,
                scanCt);
            var relationalResult = await relationalExecutor.ExecuteAsync(
                target,
                relationalRules,
                fingerprinter,
                connection,
                transaction,
                scanCt);

            var totalRecords = scalarRules.Length > 0 ? scalarResult.TotalRows : relationalResult.TotalRows;
            var allIssues = scalarResult.Issues.Concat(relationalResult.Issues).ToArray();

            run.TotalRecords = totalRecords;
            run.Status = ValidationRunStatus.Completed;
            run.CompletedAt = DateTime.UtcNow;

            dbContext.FoundIssues.AddRange(allIssues);

            var reportSummaryJson = JsonSerializer.Serialize(
                new
                {
                    runId = run.Id,
                    dialect = run.Dialect.ToString(),
                    schemaName = run.SchemaName,
                    tableName = run.TableName,
                    totalRecords,
                    issuesFound = allIssues.Length,
                    totalFailingCells = allIssues.Sum(i => i.FailedCount)
                },
                SerializerOptions);

            dbContext.Reports.Add(new Report
            {
                ValidationRunId = run.Id,
                Summary = reportSummaryJson
            });

            await dbContext.SaveChangesAsync(cancellationToken);

            return new ScanRunSummary(
                run.Id,
                configuration.Id,
                run.Status,
                run.Dialect,
                run.SchemaName,
                run.TableName,
                totalRecords,
                allIssues.Length == 0,
                allIssues.Select(i => new ScanIssueSummary(
                    i.Id,
                    i.RuleId,
                    i.ColumnName,
                    i.IssueType,
                    i.DiagnosticCode,
                    i.Severity,
                    i.ExecutionMode,
                    i.FailedCount,
                    i.LocatorStrategy,
                    i.Locators.Count,
                    i.Description)).ToArray());
        }
        catch (Exception ex)
        {
            dbContext.ChangeTracker.Clear();

            await dbContext.FoundIssues
                .Where(f => f.ValidationRunId == run.Id)
                .ExecuteDeleteAsync(CancellationToken.None);
            await dbContext.Reports
                .Where(r => r.ValidationRunId == run.Id)
                .ExecuteDeleteAsync(CancellationToken.None);

            var completedAt = DateTime.UtcNow;
            run.Status = ValidationRunStatus.Failed;
            run.CompletedAt = completedAt;
            run.TotalRecords = 0;
            await dbContext.ValidationRuns
                .Where(r => r.Id == run.Id)
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(r => r.Status, ValidationRunStatus.Failed)
                        .SetProperty(r => r.CompletedAt, completedAt)
                        .SetProperty(r => r.TotalRecords, 0L),
                    CancellationToken.None);

            if (ex is OperationCanceledException oce
                && scanTimeoutCts.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Target database scan exceeded the {dialect.DefaultCommandTimeoutSeconds}s timeout.",
                    oce);
            }

            throw;
        }
    }

    private static string ResolveConfigurationName(
        string? requestedName,
        string effectiveSchema,
        string safeTable,
        string paramName)
    {
        if (!string.IsNullOrWhiteSpace(requestedName))
        {
            var trimmed = requestedName.Trim();
            if (trimmed.Length > 200)
            {
                throw new ArgumentException(
                    "Validation configuration name cannot exceed 200 characters.",
                    paramName);
            }

            return trimmed;
        }

        var defaultName = $"{effectiveSchema}.{safeTable}";
        return defaultName.Length <= 200 ? defaultName : defaultName[..200];
    }

    private static string BuildSafeRuleId(string prefix, string column)
    {
        var candidate = $"{prefix}:{column}";
        if (candidate.Length <= 128)
        {
            return candidate;
        }

        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(column)))[..16];
        return $"{prefix}:{column[..Math.Min(column.Length, 96)]}#{hash}";
    }

    private static string ResolveEffectiveSchema(DatabaseDialect dialect, string? schemaName)
    {
        if (!string.IsNullOrWhiteSpace(schemaName))
        {
            return schemaName.Trim();
        }

        return dialect switch
        {
            DatabaseDialect.Sqlite => "main",
            DatabaseDialect.SqlServer => "dbo",
            _ => "public"
        };
    }

    private static IReadOnlyList<string> DeduplicateColumns(IReadOnlyList<string>? columns)
    {
        if (columns is null || columns.Count == 0)
        {
            return [];
        }

        var result = new List<string>(columns.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawCol in columns)
        {
            if (string.IsNullOrWhiteSpace(rawCol))
            {
                continue;
            }

            var safe = SqlIdentifierValidator.ValidateIdentifier(rawCol.Trim(), nameof(columns));
            if (seen.Add(safe))
            {
                result.Add(safe);
            }
        }

        return result;
    }
}

public sealed record ScanExecutionRequest(
    string? Name,
    DatabaseDialect Dialect,
    string SourceIdentifier,
    string ConnectionString,
    string? SchemaName,
    string TableName,
    string PrimaryKeyColumn,
    bool IsPrimaryKeyPii,
    IReadOnlyList<string> NotNullColumns,
    IReadOnlyList<string> UniqueColumns);

public sealed record ScanRunSummary(
    Guid RunId,
    Guid ConfigurationId,
    ValidationRunStatus Status,
    DatabaseDialect Dialect,
    string SchemaName,
    string TableName,
    long TotalRecords,
    bool IsClean,
    IReadOnlyList<ScanIssueSummary> Issues);

public sealed record ScanIssueSummary(
    Guid IssueId,
    string RuleId,
    string ColumnName,
    IssueType IssueType,
    DiagnosticCode DiagnosticCode,
    Severity Severity,
    RuleExecutionMode ExecutionMode,
    long FailedCount,
    LocatorStrategy LocatorStrategy,
    int SampleLocatorCount,
    string Description);
