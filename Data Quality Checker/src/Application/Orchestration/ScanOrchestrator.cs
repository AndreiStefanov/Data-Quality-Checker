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

        var safeTable = SqlIdentifierValidator.ValidateIdentifier(request.TableName, nameof(request));
        var safePk = SqlIdentifierValidator.ValidateIdentifier(request.PrimaryKeyColumn, nameof(request));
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

        var scalarRules = notNullColumns
            .Select(col => (ScalarRuleDefinition)new NotNullOrEmptyRule($"not_null:{col}", col, Severity.High))
            .ToArray();

        var relationalRules = uniqueColumns
            .Select(col => (RelationalRuleDefinition)new UniqueColumnRule($"unique:{col}", col, Severity.High))
            .ToArray();

        var rulesMetadataJson = JsonSerializer.Serialize(
            new { notNullColumns, uniqueColumns },
            SerializerOptions);

        var configuration = new ValidationConfiguration
        {
            Name = string.IsNullOrWhiteSpace(request.Name) ? $"{effectiveSchema}.{safeTable}" : request.Name.Trim(),
            Dialect = request.Dialect,
            SourceIdentifier = request.SourceIdentifier,
            SchemaName = effectiveSchema,
            TableName = safeTable,
            PrimaryKeyColumn = safePk,
            IsPrimaryKeyPii = request.IsPrimaryKeyPii,
            RulesJson = rulesMetadataJson
        };

        var run = new ValidationRunIdentifier
        {
            ConfigurationId = configuration.Id,
            Dialect = request.Dialect,
            SchemaName = effectiveSchema,
            TableName = safeTable,
            Status = ValidationRunStatus.Running
        };

        dbContext.ValidationConfigurations.Add(configuration);
        dbContext.ValidationRuns.Add(run);
        await dbContext.SaveChangesAsync(cancellationToken);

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

            var scalarResult = await scalarExecutor.ExecuteAsync(target, scalarRules, fingerprinter, cancellationToken);
            var relationalResult = await relationalExecutor.ExecuteAsync(target, relationalRules, fingerprinter, cancellationToken);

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
        catch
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

            throw;
        }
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
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawCol in columns)
        {
            var safe = SqlIdentifierValidator.ValidateIdentifier(rawCol, nameof(columns));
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
