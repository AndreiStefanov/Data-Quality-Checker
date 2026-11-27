using System.Data;
using System.Data.Common;
using DataQualityChecker.Domain.Enums;
using Npgsql;

namespace DataQualityChecker.Infrastructure.Dialects;

/// <summary>
/// PostgreSQL target dialect using Npgsql with explicit read-only transactions and 30s timeouts.
/// </summary>
public sealed class PostgresDialect : AnsiSqlDialectBase
{
    public const string ReadOnlyTransactionSql = "SET TRANSACTION READ ONLY;";

    public override DatabaseDialect Dialect => DatabaseDialect.PostgreSql;

    public override string FormatTableName(string? schemaName, string tableName)
    {
        var effectiveSchema = string.IsNullOrWhiteSpace(schemaName) ? "public" : schemaName;
        return $"{QuoteIdentifier(effectiveSchema)}.{QuoteIdentifier(tableName)}";
    }

    public override string BuildNotNullOrEmptyPredicate(string columnName)
    {
        var quotedColumn = QuoteIdentifier(columnName);
        return $"({quotedColumn} IS NULL OR BTRIM(CAST({quotedColumn} AS TEXT), E' \\t\\n\\r') = '')";
    }

    public override async Task<DbConnection> OpenReadOnlyConnectionAsync(
        string connectionString,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);

        var builder = new NpgsqlConnectionStringBuilder(connectionString);
        if (builder.CommandTimeout == 0 || builder.CommandTimeout > DefaultCommandTimeoutSeconds)
        {
            builder.CommandTimeout = DefaultCommandTimeoutSeconds;
        }

        var connection = new NpgsqlConnection(builder.ConnectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    public override async Task<DbTransaction?> BeginReadOnlyTransactionAsync(
        DbConnection connection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);

        var transaction = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken);
        try
        {
            await using var cmd = connection.CreateCommand();
            cmd.Transaction = transaction;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.CommandText = ReadOnlyTransactionSql;
            await cmd.ExecuteNonQueryAsync(cancellationToken);
            return transaction;
        }
        catch
        {
            await transaction.DisposeAsync();
            throw;
        }
    }
}
