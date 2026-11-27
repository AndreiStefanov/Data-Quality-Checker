using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Text;
using Dapper;
using DataQualityChecker.Application.Validation;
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
    public const int MaxIdentifierByteLength = 63;

    public override DatabaseDialect Dialect => DatabaseDialect.PostgreSql;

    public override string QuoteIdentifier(string identifier)
    {
        var validated = SqlIdentifierValidator.ValidateIdentifier(identifier, nameof(identifier));
        if (Encoding.UTF8.GetByteCount(validated) > MaxIdentifierByteLength)
        {
            throw new ArgumentException(
                $"PostgreSQL identifier '{validated}' exceeds the {MaxIdentifierByteLength}-byte limit.",
                nameof(identifier));
        }

        return $"\"{validated}\"";
    }

    public override void ValidateConnectionString(string connectionString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        _ = new NpgsqlConnectionStringBuilder(connectionString);
    }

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

    public override async Task<(string Sql, object Parameters)> PreparePreviewByPrimaryKeysAsync(
        DbConnection connection,
        DbTransaction? transaction,
        string? schemaName,
        string tableName,
        string primaryKeyColumn,
        IReadOnlyList<string> samplePks,
        int limit,
        int commandTimeoutSeconds,
        string? additionalFailurePredicateSql = null,
        string? uniqueColumnName = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(samplePks);

        var effectiveSchema = string.IsNullOrWhiteSpace(schemaName) ? "public" : schemaName;
        var formattedTable = FormatTableName(effectiveSchema, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var quotedUniqueColumn = string.IsNullOrWhiteSpace(uniqueColumnName) ? null : QuoteIdentifier(uniqueColumnName);

        const string typeLookupSql = """
            SELECT COALESCE(bt.typname, t.typname)
            FROM pg_catalog.pg_attribute a
            INNER JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
            INNER JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            INNER JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
            LEFT JOIN pg_catalog.pg_type bt ON bt.oid = t.typbasetype AND t.typtype = 'd'
            WHERE n.nspname = @SchemaName
              AND c.relname = @TableName
              AND a.attname = @ColumnName
              AND a.attnum > 0
              AND NOT a.attisdropped
            LIMIT 1;
            """;

        var pgTypeName = await connection.QueryFirstOrDefaultAsync<string?>(
            new CommandDefinition(
                typeLookupSql,
                new
                {
                    SchemaName = effectiveSchema,
                    TableName = tableName,
                    ColumnName = primaryKeyColumn
                },
                transaction: transaction,
                commandTimeout: commandTimeoutSeconds,
                cancellationToken: cancellationToken));

        return BuildTypedPostgresPreviewByPrimaryKeys(
            formattedTable,
            quotedPk,
            pgTypeName,
            samplePks,
            limit,
            additionalFailurePredicateSql,
            quotedUniqueColumn);
    }

    public static (string Sql, object Parameters) BuildTypedPostgresPreviewByPrimaryKeys(
        string formattedTable,
        string quotedPk,
        string? pgTypeName,
        IReadOnlyList<string> samplePks,
        int limit,
        string? additionalFailurePredicateSql = null,
        string? quotedUniqueColumn = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(formattedTable);
        ArgumentException.ThrowIfNullOrWhiteSpace(quotedPk);
        ArgumentNullException.ThrowIfNull(samplePks);

        var directSql = BuildFilteredPreviewByPrimaryKeysSql(
            formattedTable,
            quotedPk,
            $"{quotedPk} IN @PrimaryKeys",
            additionalFailurePredicateSql,
            quotedUniqueColumn);

        var textFallbackSql = BuildFilteredPreviewByPrimaryKeysSql(
            formattedTable,
            quotedPk,
            $"CAST({quotedPk} AS TEXT) IN @PrimaryKeys",
            additionalFailurePredicateSql,
            quotedUniqueColumn);

        var normalizedType = pgTypeName?.Trim().ToLowerInvariant();
        switch (normalizedType)
        {
            case "int2":
            case "int4":
            case "int8":
                if (TryParseAllInt64(samplePks, out var int64Values))
                {
                    return (directSql, new { PrimaryKeys = int64Values, Limit = limit });
                }

                break;

            case "numeric":
                if (TryParseAllDecimals(samplePks, out var decimalValues))
                {
                    return (directSql, new { PrimaryKeys = decimalValues, Limit = limit });
                }

                break;

            case "uuid":
                if (TryParseAllGuids(samplePks, out var guidValues))
                {
                    return (directSql, new { PrimaryKeys = guidValues, Limit = limit });
                }

                break;

            case "text":
            case "varchar":
            case "bpchar":
            case "name":
            case "citext":
                return (directSql, new { PrimaryKeys = samplePks.ToArray(), Limit = limit });
        }

        return (textFallbackSql, new { PrimaryKeys = samplePks.ToArray(), Limit = limit });
    }

    private static bool TryParseAllInt64(IReadOnlyList<string> samplePks, out long[] values)
    {
        values = new long[samplePks.Count];
        for (var i = 0; i < samplePks.Count; i++)
        {
            if (!long.TryParse(samplePks[i], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out values[i]))
            {
                return false;
            }
        }

        return samplePks.Count > 0;
    }

    private static bool TryParseAllDecimals(IReadOnlyList<string> samplePks, out decimal[] values)
    {
        values = new decimal[samplePks.Count];
        for (var i = 0; i < samplePks.Count; i++)
        {
            if (!decimal.TryParse(samplePks[i], NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out values[i]))
            {
                return false;
            }
        }

        return samplePks.Count > 0;
    }

    private static bool TryParseAllGuids(IReadOnlyList<string> samplePks, out Guid[] values)
    {
        values = new Guid[samplePks.Count];
        for (var i = 0; i < samplePks.Count; i++)
        {
            if (!Guid.TryParse(samplePks[i], out values[i]))
            {
                return false;
            }
        }

        return samplePks.Count > 0;
    }

    public static NpgsqlConnectionStringBuilder BuildReadOnlyConnectionBuilder(
        string connectionString,
        int timeoutSeconds)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);

        var builder = new NpgsqlConnectionStringBuilder(connectionString);
        if (builder.Timeout == 0 || builder.Timeout > timeoutSeconds)
        {
            builder.Timeout = timeoutSeconds;
        }

        if (builder.CommandTimeout == 0 || builder.CommandTimeout > timeoutSeconds)
        {
            builder.CommandTimeout = timeoutSeconds;
        }

        return builder;
    }

    public override async Task<DbConnection> OpenReadOnlyConnectionAsync(
        string connectionString,
        CancellationToken cancellationToken = default)
    {
        var builder = BuildReadOnlyConnectionBuilder(connectionString, DefaultCommandTimeoutSeconds);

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

        var transaction = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, cancellationToken);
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
