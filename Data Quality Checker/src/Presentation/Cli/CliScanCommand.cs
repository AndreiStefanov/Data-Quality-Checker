using System.Data.Common;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Infrastructure.Logging;
using Microsoft.Data.Sqlite;

namespace DataQualityChecker.Presentation.Cli;

/// <summary>
/// CLI runner for `dqc scan ...` returning 0 (clean), 1 (issues found), or 2 (usage/error).
/// </summary>
public static class CliScanCommand
{
    public const string UsageText =
        "Usage: scan --dialect <postgres|sqlite> (--connection <str> | --connection-env <VAR>) " +
        "--table <name> --pk <col> [--schema <name>] [--pii-pk] [--not-null <cols>] [--unique <cols>] [--name <label>] [--state-db <path|connstr>]";

    private const string MalformedConnectionStringMessage =
        "The target database connection string is malformed or contains an unsupported option.";

    public static async Task<int> ExecuteAsync(
        string[] args,
        ScanOrchestrator orchestrator,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default)
    {
        CliScanOptions options;
        try
        {
            options = ParseArgs(args);
        }
        catch (ArgumentException ex)
        {
            await error.WriteLineAsync($"Error: {BuildSafeErrorMessage(ex)}");
            await error.WriteLineAsync(UsageText);
            return 2;
        }

        try
        {
            var resolved = ConnectionStringResolver.Resolve(
                options.ConnectionString,
                options.ConnectionEnvVar,
                inlineLabel: "cli-inline");

            var summary = await orchestrator.RunScanAsync(
                new ScanExecutionRequest(
                    options.Name,
                    options.Dialect,
                    resolved.SafeSourceIdentifier,
                    resolved.ConnectionString,
                    options.SchemaName,
                    options.TableName,
                    options.PrimaryKeyColumn,
                    options.IsPrimaryKeyPii,
                    options.NotNullColumns,
                    options.UniqueColumns),
                cancellationToken);

            await WriteSummaryAsync(summary, output);
            return summary.IsClean ? 0 : 1;
        }
        catch (Exception ex)
        {
            await error.WriteLineAsync($"Scan failed: {ex.GetType().Name}: {BuildSafeErrorMessage(ex)}");
            return 2;
        }
    }

    public static string NormalizeStateDbConnectionString(string rawStateDb)
    {
        if (string.IsNullOrWhiteSpace(rawStateDb))
        {
            throw new ArgumentException("--state-db must not be empty or whitespace.");
        }

        if (rawStateDb.Contains('=', StringComparison.Ordinal))
        {
            return new SqliteConnectionStringBuilder(rawStateDb).ConnectionString;
        }

        return new SqliteConnectionStringBuilder
        {
            DataSource = rawStateDb.Trim()
        }.ConnectionString;
    }

    public static bool TryValidateArgs(
        string[] args,
        out string? normalizedStateDbConnStr,
        out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(args);

        try
        {
            var options = ParseArgs(args);
            normalizedStateDbConnStr = options.StateDbConnectionString;
            errorMessage = null;
            return true;
        }
        catch (ArgumentException ex)
        {
            normalizedStateDbConnStr = null;
            errorMessage = BuildSafeErrorMessage(ex);
            return false;
        }
    }

    public static string? ExtractStateDbOverride(string[] args)
        => TryValidateArgs(args, out var normalizedStateDbConnStr, out _)
            ? normalizedStateDbConnStr
            : null;

    internal static string BuildSafeErrorMessage(Exception ex)
    {
        if (ex is ArgumentException && IsConnectionStringParsingException(ex))
        {
            return MalformedConnectionStringMessage;
        }

        return SensitiveValueScrubber.Scrub(ex.Message);
    }

    private static bool IsConnectionStringParsingException(Exception ex)
    {
        var declaringType = ex.TargetSite?.DeclaringType;
        if (declaringType is not null)
        {
            if (typeof(DbConnectionStringBuilder).IsAssignableFrom(declaringType))
            {
                return true;
            }

            var ns = declaringType.Namespace;
            if (!string.IsNullOrEmpty(ns)
                && (ns.StartsWith("Npgsql", StringComparison.Ordinal)
                    || ns.StartsWith("Microsoft.Data.Sqlite", StringComparison.Ordinal)))
            {
                return true;
            }
        }

        var message = ex.Message;
        return message.Contains("Keyword not supported", StringComparison.OrdinalIgnoreCase)
            || message.Contains("initialization string", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Couldn't set", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Invalid value for key", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Format of the initialization", StringComparison.OrdinalIgnoreCase);
    }

    private static CliScanOptions ParseArgs(string[] args)
    {
        DatabaseDialect? dialect = null;
        string? connection = null;
        string? connectionEnv = null;
        string? schema = null;
        string? table = null;
        string? pk = null;
        string? name = null;
        string? stateDbConnectionString = null;
        var isPiiPk = false;
        var notNull = new List<string>();
        var unique = new List<string>();

        for (var i = 0; i < args.Length; i++)
        {
            var token = args[i];
            switch (token.ToLowerInvariant())
            {
                case "--dialect":
                    dialect = ParseDialect(RequireNextValue(args, ref i, "--dialect"));
                    break;
                case "--connection":
                    connection = RequireNextValue(args, ref i, "--connection");
                    break;
                case "--connection-env":
                    connectionEnv = RequireNextValue(args, ref i, "--connection-env");
                    break;
                case "--schema":
                    schema = RequireNextValue(args, ref i, "--schema");
                    break;
                case "--table":
                    table = RequireNextValue(args, ref i, "--table");
                    break;
                case "--pk":
                    pk = RequireNextValue(args, ref i, "--pk");
                    break;
                case "--name":
                    name = RequireNextValue(args, ref i, "--name");
                    break;
                case "--state-db":
                    stateDbConnectionString = NormalizeStateDbConnectionString(RequireNextValue(args, ref i, "--state-db"));
                    break;
                case "--pii-pk":
                    if (i + 1 < args.Length && bool.TryParse(args[i + 1], out var parsedBool))
                    {
                        isPiiPk = parsedBool;
                        i++;
                    }
                    else
                    {
                        isPiiPk = true;
                    }

                    break;
                case "--not-null":
                    AddCsvColumns(RequireNextValue(args, ref i, "--not-null"), notNull);
                    break;
                case "--unique":
                    AddCsvColumns(RequireNextValue(args, ref i, "--unique"), unique);
                    break;
                default:
                    throw new ArgumentException($"Unknown option '{token}'.");
            }
        }

        if (dialect is null)
        {
            throw new ArgumentException("--dialect is required.");
        }

        if (string.IsNullOrWhiteSpace(connection) && string.IsNullOrWhiteSpace(connectionEnv))
        {
            throw new ArgumentException("Either --connection or --connection-env is required.");
        }

        if (!string.IsNullOrWhiteSpace(connection) && !string.IsNullOrWhiteSpace(connectionEnv))
        {
            throw new ArgumentException("Specify either --connection or --connection-env, not both.");
        }

        if (string.IsNullOrWhiteSpace(table))
        {
            throw new ArgumentException("--table is required.");
        }

        if (string.IsNullOrWhiteSpace(pk))
        {
            throw new ArgumentException("--pk is required.");
        }

        if (notNull.Count == 0 && unique.Count == 0)
        {
            throw new ArgumentException("Provide at least one rule via --not-null or --unique.");
        }

        return new CliScanOptions(
            dialect.Value,
            connection,
            connectionEnv,
            schema,
            table,
            pk,
            isPiiPk,
            name,
            stateDbConnectionString,
            notNull,
            unique);
    }

    private static string RequireNextValue(string[] args, ref int index, string flagName)
    {
        if (index + 1 >= args.Length)
        {
            throw new ArgumentException($"Missing value for '{flagName}'.");
        }

        return args[++index];
    }

    private static DatabaseDialect ParseDialect(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "postgres" or "postgresql" => DatabaseDialect.PostgreSql,
        "sqlite" => DatabaseDialect.Sqlite,
        "sqlserver" or "mssql" => DatabaseDialect.SqlServer,
        "mysql" => DatabaseDialect.MySql,
        _ => throw new ArgumentException($"Unsupported dialect '{raw}'.")
    };

    private static void AddCsvColumns(string rawCsv, List<string> target)
    {
        foreach (var part in rawCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            target.Add(part);
        }
    }

    private static async Task WriteSummaryAsync(ScanRunSummary summary, TextWriter output)
    {
        await output.WriteLineAsync($"RunId:        {summary.RunId}");
        await output.WriteLineAsync($"Target:       {summary.Dialect} {summary.SchemaName}.{summary.TableName}");
        await output.WriteLineAsync($"TotalRecords: {summary.TotalRecords}");
        await output.WriteLineAsync($"Status:       {(summary.IsClean ? "CLEAN" : $"ISSUES_FOUND ({summary.Issues.Count})")}");

        foreach (var issue in summary.Issues)
        {
            await output.WriteLineAsync(
                $"  - [{issue.Severity}] {issue.RuleId} ({issue.DiagnosticCode} / {issue.ExecutionMode}): " +
                $"{issue.FailedCount} failed | Strategy={issue.LocatorStrategy} | Samples={issue.SampleLocatorCount}");
        }
    }

    private sealed record CliScanOptions(
        DatabaseDialect Dialect,
        string? ConnectionString,
        string? ConnectionEnvVar,
        string? SchemaName,
        string TableName,
        string PrimaryKeyColumn,
        bool IsPrimaryKeyPii,
        string? Name,
        string? StateDbConnectionString,
        IReadOnlyList<string> NotNullColumns,
        IReadOnlyList<string> UniqueColumns);
}
