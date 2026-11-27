using System.Data;
using System.Data.Common;
using System.Globalization;
using Dapper;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;

namespace DataQualityChecker.Infrastructure.Dialects;

/// <summary>
/// SQLite target dialect using Microsoft.Data.Sqlite with SqliteOpenMode.ReadOnly and PRAGMA query_only=ON enforcement.
/// Serves both as a V1.0 target engine and zero-infrastructure integration test target.
/// </summary>
public sealed class SqliteTargetDialect : AnsiSqlDialectBase
{
    public const string ReadOnlyPragmaSql = "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;";

    private readonly IConfiguration? _configuration;

    public SqliteTargetDialect(IConfiguration? configuration = null)
    {
        _configuration = configuration;
    }

    public override DatabaseDialect Dialect => DatabaseDialect.Sqlite;

    public override string FormatTableName(string? schemaName, string tableName)
    {
        if (string.IsNullOrWhiteSpace(schemaName) || schemaName.Equals("main", StringComparison.OrdinalIgnoreCase))
        {
            return QuoteIdentifier(tableName);
        }

        return $"{QuoteIdentifier(schemaName)}.{QuoteIdentifier(tableName)}";
    }

    public override string BuildNotNullOrEmptyPredicate(string columnName)
    {
        var quotedColumn = QuoteIdentifier(columnName);
        return $"({quotedColumn} IS NULL OR TRIM(CAST({quotedColumn} AS TEXT), ' ' || char(9) || char(10) || char(13)) = '')";
    }

    protected override string BuildNonSurrogatePrimaryKeyPredicate(
        string qualifiedQuotedPkExpr,
        string primaryKeyColumn)
    {
        var allowFullInt64 = PiiKeyGuard.IsExplicitSurrogateIdColumn(primaryKeyColumn);
        var v = $"CAST({qualifiedQuotedPkExpr} AS TEXT)";

        var uuidN = $"(LENGTH({v}) = 32 AND {v} NOT GLOB '*[^0-9a-fA-F]*')";
        var uuidD =
            $"(LENGTH({v}) = 36 AND SUBSTR({v}, 9, 1) = '-' AND SUBSTR({v}, 14, 1) = '-' AND SUBSTR({v}, 19, 1) = '-' AND SUBSTR({v}, 24, 1) = '-' AND LENGTH(REPLACE({v}, '-', '')) = 32 AND REPLACE({v}, '-', '') NOT GLOB '*[^0-9a-fA-F]*')";

        var posLenBound = allowFullInt64
            ? $"(LENGTH({v}) < 19 OR (LENGTH({v}) = 19 AND {v} <= '9223372036854775807'))"
            : $"LENGTH({v}) <= 8";

        var negLenBound = allowFullInt64
            ? $"(LENGTH({v}) < 20 OR (LENGTH({v}) = 20 AND {v} <= '-9223372036854775808'))"
            : $"LENGTH({v}) <= 9";

        var canonicalInt =
            $"({v} = '0' OR (SUBSTR({v}, 1, 1) GLOB '[1-9]' AND {v} NOT GLOB '*[^0-9]*' AND {posLenBound}) OR (SUBSTR({v}, 1, 1) = '-' AND SUBSTR({v}, 2, 1) GLOB '[1-9]' AND SUBSTR({v}, 2) NOT GLOB '*[^0-9]*' AND {negLenBound}))";

        return $"NOT ({uuidN} OR {uuidD} OR {canonicalInt})";
    }

    public override async Task<(string Sql, object Parameters)> PreparePreviewByPrimaryKeysAsync(
        DbConnection connection,
        DbTransaction? transaction,
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        IReadOnlyList<string> samplePks,
        int limit,
        int commandTimeoutSeconds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(samplePks);

        var int64Values = new long[samplePks.Count];
        var allInt64 = samplePks.Count > 0;
        for (var i = 0; i < samplePks.Count; i++)
        {
            if (!long.TryParse(samplePks[i], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int64Values[i]))
            {
                allInt64 = false;
                break;
            }
        }

        // Keep non-integer PKs (including lowercase "D" and 32-char "N" UUIDs) as string[]
        // because Microsoft.Data.Sqlite formats Guid parameters as uppercase "D" strings.
        if (!allInt64)
        {
            return (
                BuildPreviewByPrimaryKeysSql(schemaName, tableName, primaryKeyColumn),
                new { PrimaryKeys = samplePks.ToArray(), Limit = limit });
        }

        var schemaPrefix = string.IsNullOrWhiteSpace(schemaName) || schemaName.Equals("main", StringComparison.OrdinalIgnoreCase)
            ? string.Empty
            : $"{QuoteIdentifier(schemaName)}.";

        var pragmaSql = $"PRAGMA {schemaPrefix}table_info({QuoteIdentifier(tableName)});";
        var columns = await connection.QueryAsync(
            new CommandDefinition(
                pragmaSql,
                transaction: transaction,
                commandTimeout: commandTimeoutSeconds,
                cancellationToken: cancellationToken));

        string? declaredType = null;
        foreach (var colObj in columns)
        {
            var colDict = (IDictionary<string, object>)colObj;
            var colName = colDict.TryGetValue("name", out var nameObj)
                ? Convert.ToString(nameObj, CultureInfo.InvariantCulture)
                : null;

            if (string.Equals(colName, primaryKeyColumn, StringComparison.OrdinalIgnoreCase))
            {
                declaredType = colDict.TryGetValue("type", out var typeObj)
                    ? Convert.ToString(typeObj, CultureInfo.InvariantCulture) ?? string.Empty
                    : string.Empty;
                break;
            }
        }

        if (declaredType is not null
            && (declaredType.Contains("CHAR", StringComparison.OrdinalIgnoreCase)
                || declaredType.Contains("CLOB", StringComparison.OrdinalIgnoreCase)
                || declaredType.Contains("TEXT", StringComparison.OrdinalIgnoreCase)))
        {
            return (
                BuildPreviewByPrimaryKeysSql(schemaName, tableName, primaryKeyColumn),
                new { PrimaryKeys = samplePks.ToArray(), Limit = limit });
        }

        if (declaredType is not null && declaredType.Contains("INT", StringComparison.OrdinalIgnoreCase))
        {
            return (
                BuildPreviewByPrimaryKeysSql(schemaName, tableName, primaryKeyColumn),
                new { PrimaryKeys = int64Values, Limit = limit });
        }

        // Typeless / NUMERIC / BLOB PK columns in SQLite may store integers as either INTEGER or TEXT affinity.
        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var dualSql = $"""
            SELECT *
            FROM {formattedTable}
            WHERE ({quotedPk} IN @PrimaryKeysStrings OR {quotedPk} IN @PrimaryKeysInts)
            ORDER BY {quotedPk} ASC
            LIMIT @Limit;
            """;

        return (dualSql, new
        {
            PrimaryKeysStrings = samplePks.ToArray(),
            PrimaryKeysInts = int64Values,
            Limit = limit
        });
    }

    public override async Task<DbConnection> OpenReadOnlyConnectionAsync(
        string connectionString,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);

        var builder = new SqliteConnectionStringBuilder(connectionString);
        if (!IsInMemoryDataSource(builder))
        {
            var targetPath = NormalizeSqliteFilePath(builder.DataSource);
            var protectedPaths = BuildProtectedStateDbPaths();

            if (protectedPaths.Contains(targetPath))
            {
                throw new InvalidOperationException(
                    "Target connection cannot reference DQC's internal metadata database.");
            }

            builder.Mode = SqliteOpenMode.ReadOnly;
        }

        var connection = new SqliteConnection(builder.ConnectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            await using var cmd = connection.CreateCommand();
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.CommandText = ReadOnlyPragmaSql;
            await cmd.ExecuteNonQueryAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private HashSet<string> BuildProtectedStateDbPaths()
    {
        var comparer = OperatingSystem.IsWindows()
            ? StringComparer.OrdinalIgnoreCase
            : StringComparer.Ordinal;

        var protectedPaths = new HashSet<string>(comparer);

        void AddProtectedDb(string? rawConnectionOrPath, bool isPath)
        {
            if (string.IsNullOrWhiteSpace(rawConnectionOrPath))
            {
                return;
            }

            string? fullPath;
            if (isPath)
            {
                fullPath = Path.GetFullPath(rawConnectionOrPath);
            }
            else
            {
                var stateBuilder = new SqliteConnectionStringBuilder(rawConnectionOrPath);
                if (IsInMemoryDataSource(stateBuilder) || string.IsNullOrWhiteSpace(stateBuilder.DataSource))
                {
                    return;
                }

                fullPath = NormalizeSqliteFilePath(stateBuilder.DataSource);
            }

            protectedPaths.Add(fullPath);
            protectedPaths.Add($"{fullPath}-wal");
            protectedPaths.Add($"{fullPath}-shm");
            protectedPaths.Add($"{fullPath}-journal");
        }

        AddProtectedDb(Path.Combine("App_Data", "dqc.db"), isPath: true);
        AddProtectedDb(_configuration?.GetConnectionString("DefaultConnection"), isPath: false);
        AddProtectedDb(_configuration?["Dqc:InternalStateConnectionString"], isPath: false);

        return protectedPaths;
    }

    private static bool IsInMemoryDataSource(SqliteConnectionStringBuilder builder)
        => builder.Mode == SqliteOpenMode.Memory
            || string.Equals(builder.DataSource, ":memory:", StringComparison.OrdinalIgnoreCase)
            || builder.DataSource.StartsWith("file::memory:", StringComparison.OrdinalIgnoreCase)
            || builder.DataSource.Contains("mode=memory", StringComparison.OrdinalIgnoreCase);

    private static string NormalizeSqliteFilePath(string? rawDataSource)
    {
        if (string.IsNullOrWhiteSpace(rawDataSource))
        {
            throw new ArgumentException("SQLite target DataSource cannot be empty.", nameof(rawDataSource));
        }

        var path = rawDataSource.Trim();
        if (path.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            var queryIndex = path.IndexOf('?');
            var withoutQuery = queryIndex >= 0 ? path[..queryIndex] : path;

            if (withoutQuery.StartsWith("file://", StringComparison.OrdinalIgnoreCase)
                && Uri.TryCreate(withoutQuery, UriKind.Absolute, out var fileUri)
                && fileUri.IsFile)
            {
                path = fileUri.LocalPath;
            }
            else
            {
                path = Uri.UnescapeDataString(withoutQuery[5..]);
                if (OperatingSystem.IsWindows()
                    && path.Length >= 3
                    && path[0] == '/'
                    && char.IsAsciiLetter(path[1])
                    && path[2] == ':')
                {
                    path = path[1..];
                }
            }
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("SQLite target DataSource path cannot be empty.", nameof(rawDataSource));
        }

        return Path.GetFullPath(path);
    }

    public override Task<DbTransaction?> BeginReadOnlyTransactionAsync(
        DbConnection connection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        cancellationToken.ThrowIfCancellationRequested();

        // SQLite's IsolationLevel.Serializable defaults to BEGIN IMMEDIATE (write lock), which fails under PRAGMA query_only=ON.
        // Using deferred=true executes BEGIN DEFERRED, providing consistent read snapshot isolation without acquiring a write lock.
        DbTransaction transaction = connection is SqliteConnection sqliteConnection
            ? sqliteConnection.BeginTransaction(deferred: true)
            : connection.BeginTransaction(IsolationLevel.ReadCommitted);

        return Task.FromResult<DbTransaction?>(transaction);
    }
}
