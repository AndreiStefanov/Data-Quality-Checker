using System.Data;
using System.Data.Common;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Domain.Security;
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

    protected override string BuildNonSurrogatePrimaryKeyPredicate(
        string qualifiedQuotedPkExpr,
        string primaryKeyColumn)
    {
        var allowFullInt64 = PiiKeyGuard.IsExplicitSurrogateIdColumn(primaryKeyColumn);
        const string uuidPattern =
            "[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";

        var intPattern = allowFullInt64
            ? "0|-?([1-9][0-9]{0,17}|[1-8][0-9]{18}|9[0-1][0-9]{17}|92[0-1][0-9]{16}|922[0-2][0-9]{15}|9223[0-2][0-9]{14}|92233[0-6][0-9]{13}|922337[0-1][0-9]{12}|92233720[0-2][0-9]{10}|922337203[0-5][0-9]{9}|9223372036[0-7][0-9]{8}|92233720368[0-4][0-9]{7}|922337203685[0-3][0-9]{6}|9223372036854[0-6][0-9]{5}|92233720368547[0-6][0-9]{4}|922337203685477[0-4][0-9]{3}|9223372036854775[0-7][0-9]{2})|922337203685477580[0-7]|-922337203685477580[0-8]"
            : "0|-?[1-9][0-9]{0,7}";

        return $"(CAST({qualifiedQuotedPkExpr} AS TEXT) !~ '^({intPattern}|{uuidPattern})$')";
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
