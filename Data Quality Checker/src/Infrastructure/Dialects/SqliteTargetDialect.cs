using System.Data;
using System.Data.Common;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
using Microsoft.Data.Sqlite;

namespace DataQualityChecker.Infrastructure.Dialects;

/// <summary>
/// SQLite target dialect using Microsoft.Data.Sqlite with PRAGMA query_only=ON read-only enforcement.
/// Serves both as a V1.0 target engine and zero-infrastructure integration test target.
/// </summary>
public sealed class SqliteTargetDialect : AnsiSqlDialectBase
{
    public const string ReadOnlyPragmaSql = "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;";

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

    public override async Task<DbConnection> OpenReadOnlyConnectionAsync(
        string connectionString,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);

        var connection = new SqliteConnection(connectionString);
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
