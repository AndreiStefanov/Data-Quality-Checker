using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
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

    public override void ValidateConnectionString(string connectionString)
        => _ = BuildReadOnlyConnectionBuilder(connectionString);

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
        string? additionalFailurePredicateSql = null,
        string? uniqueColumnName = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(samplePks);

        var formattedTable = FormatTableName(schemaName, tableName);
        var quotedPk = QuoteIdentifier(primaryKeyColumn);
        var quotedUniqueColumn = string.IsNullOrWhiteSpace(uniqueColumnName) ? null : QuoteIdentifier(uniqueColumnName);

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
                BuildFilteredPreviewByPrimaryKeysSql(
                    formattedTable,
                    quotedPk,
                    $"{quotedPk} IN @PrimaryKeys",
                    additionalFailurePredicateSql,
                    quotedUniqueColumn),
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
                BuildFilteredPreviewByPrimaryKeysSql(
                    formattedTable,
                    quotedPk,
                    $"{quotedPk} IN @PrimaryKeys",
                    additionalFailurePredicateSql,
                    quotedUniqueColumn),
                new { PrimaryKeys = samplePks.ToArray(), Limit = limit });
        }

        if (declaredType is not null && declaredType.Contains("INT", StringComparison.OrdinalIgnoreCase))
        {
            return (
                BuildFilteredPreviewByPrimaryKeysSql(
                    formattedTable,
                    quotedPk,
                    $"{quotedPk} IN @PrimaryKeys",
                    additionalFailurePredicateSql,
                    quotedUniqueColumn),
                new { PrimaryKeys = int64Values, Limit = limit });
        }

        // Typeless / NUMERIC / BLOB PK columns in SQLite may store integers as either INTEGER or TEXT affinity.
        var dualSql = BuildFilteredPreviewByPrimaryKeysSql(
            formattedTable,
            quotedPk,
            $"({quotedPk} IN @PrimaryKeysStrings OR {quotedPk} IN @PrimaryKeysInts)",
            additionalFailurePredicateSql,
            quotedUniqueColumn);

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
        var builder = BuildReadOnlyConnectionBuilder(connectionString);

        var innerConnection = new SqliteConnection(builder.ConnectionString);
        var wrappedConnection = new CancellableSqliteConnection(innerConnection);
        try
        {
            await wrappedConnection.OpenAsync(cancellationToken);
            await using var cmd = wrappedConnection.CreateCommand();
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.CommandText = ReadOnlyPragmaSql;
            await cmd.ExecuteNonQueryAsync(cancellationToken);
            return wrappedConnection;
        }
        catch
        {
            await wrappedConnection.DisposeAsync();
            throw;
        }
    }

    private SqliteConnectionStringBuilder BuildReadOnlyConnectionBuilder(string connectionString)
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

        return builder;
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

        var innerConnection = connection is CancellableSqliteConnection cancellable
            ? cancellable.InnerConnection
            : connection;

        // SQLite's IsolationLevel.Serializable defaults to BEGIN IMMEDIATE (write lock), which fails under PRAGMA query_only=ON.
        // Using deferred=true executes BEGIN DEFERRED, providing consistent read snapshot isolation without acquiring a write lock.
        DbTransaction transaction = innerConnection is SqliteConnection sqliteConnection
            ? sqliteConnection.BeginTransaction(deferred: true)
            : innerConnection.BeginTransaction(IsolationLevel.ReadCommitted);

        return Task.FromResult<DbTransaction?>(transaction);
    }

    /// <summary>
    /// Wraps <see cref="SqliteConnection"/> so async command execution hooks CancellationToken -> sqlite3_interrupt
    /// and translates SQLITE_INTERRUPT (error code 9) into <see cref="OperationCanceledException"/>.
    /// </summary>
    private sealed class CancellableSqliteConnection(SqliteConnection innerConnection) : DbConnection
    {
        public SqliteConnection InnerConnection { get; } = innerConnection;

        [AllowNull]
        public override string ConnectionString
        {
            get => InnerConnection.ConnectionString;
            set => InnerConnection.ConnectionString = value;
        }

        public override string Database => InnerConnection.Database;
        public override string DataSource => InnerConnection.DataSource;
        public override string ServerVersion => InnerConnection.ServerVersion;
        public override ConnectionState State => InnerConnection.State;
        public override int ConnectionTimeout => InnerConnection.ConnectionTimeout;

        public override void ChangeDatabase(string databaseName) => InnerConnection.ChangeDatabase(databaseName);
        public override void Close() => InnerConnection.Close();
        public override Task CloseAsync() => InnerConnection.CloseAsync();
        public override void Open() => InnerConnection.Open();
        public override Task OpenAsync(CancellationToken cancellationToken) => InnerConnection.OpenAsync(cancellationToken);

        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
            => InnerConnection.BeginTransaction(isolationLevel);

        protected override ValueTask<DbTransaction> BeginDbTransactionAsync(
            IsolationLevel isolationLevel,
            CancellationToken cancellationToken)
            => InnerConnection.BeginTransactionAsync(isolationLevel, cancellationToken);

        protected override DbCommand CreateDbCommand()
            => new CancellableSqliteCommand(InnerConnection.CreateCommand(), this);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                InnerConnection.Dispose();
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync() => InnerConnection.DisposeAsync();
    }

    private sealed class CancellableSqliteCommand(
        SqliteCommand innerCommand,
        CancellableSqliteConnection owner) : DbCommand
    {
        private readonly SqliteCommand _inner = innerCommand;
        private CancellableSqliteConnection _owner = owner;

        [AllowNull]
        public override string CommandText
        {
            get => _inner.CommandText;
            set => _inner.CommandText = value;
        }

        public override int CommandTimeout
        {
            get => _inner.CommandTimeout;
            set => _inner.CommandTimeout = value;
        }

        public override CommandType CommandType
        {
            get => _inner.CommandType;
            set => _inner.CommandType = value;
        }

        public override bool DesignTimeVisible
        {
            get => _inner.DesignTimeVisible;
            set => _inner.DesignTimeVisible = value;
        }

        public override UpdateRowSource UpdatedRowSource
        {
            get => _inner.UpdatedRowSource;
            set => _inner.UpdatedRowSource = value;
        }

        protected override DbConnection? DbConnection
        {
            get => _owner;
            set
            {
                if (value is CancellableSqliteConnection cancellable)
                {
                    _owner = cancellable;
                    _inner.Connection = cancellable.InnerConnection;
                }
                else
                {
                    _inner.Connection = value as SqliteConnection;
                }
            }
        }

        protected override DbParameterCollection DbParameterCollection => _inner.Parameters;

        protected override DbTransaction? DbTransaction
        {
            get => _inner.Transaction;
            set => _inner.Transaction = value as SqliteTransaction;
        }

        public override void Cancel()
        {
            try
            {
                var handle = _inner.Connection?.Handle;
                if (handle is { IsInvalid: false, IsClosed: false })
                {
                    SQLitePCL.raw.sqlite3_interrupt(handle);
                }
            }
            catch (ObjectDisposedException)
            {
                // Connection already closed/disposed; nothing left to interrupt.
            }
        }

        public override void Prepare() => _inner.Prepare();
        public override Task PrepareAsync(CancellationToken cancellationToken = default)
            => _inner.PrepareAsync(cancellationToken);

        protected override DbParameter CreateDbParameter() => _inner.CreateParameter();
        public override int ExecuteNonQuery() => _inner.ExecuteNonQuery();
        public override object? ExecuteScalar() => _inner.ExecuteScalar();
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
            => _inner.ExecuteReader(behavior);

        public override Task<int> ExecuteNonQueryAsync(CancellationToken cancellationToken)
            => ExecuteWithCancellationAsync(ct => _inner.ExecuteNonQueryAsync(ct), cancellationToken);

        public override Task<object?> ExecuteScalarAsync(CancellationToken cancellationToken)
            => ExecuteWithCancellationAsync(ct => _inner.ExecuteScalarAsync(ct), cancellationToken);

        protected override async Task<DbDataReader> ExecuteDbDataReaderAsync(
            CommandBehavior behavior,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var registration = cancellationToken.CanBeCanceled
                ? cancellationToken.Register(static state => ((CancellableSqliteCommand)state!).Cancel(), this)
                : default;

            try
            {
                var reader = await _inner.ExecuteReaderAsync(behavior, cancellationToken).ConfigureAwait(false);
                return new CancellableSqliteDataReader(reader, registration, cancellationToken);
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 9 && cancellationToken.IsCancellationRequested)
            {
                await registration.DisposeAsync().ConfigureAwait(false);
                throw new OperationCanceledException(cancellationToken);
            }
            catch
            {
                await registration.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        private async Task<T> ExecuteWithCancellationAsync<T>(
            Func<CancellationToken, Task<T>> action,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using var registration = cancellationToken.CanBeCanceled
                ? cancellationToken.Register(static state => ((CancellableSqliteCommand)state!).Cancel(), this)
                : default;

            try
            {
                return await action(cancellationToken).ConfigureAwait(false);
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 9 && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync() => _inner.DisposeAsync();
    }

    private sealed class CancellableSqliteDataReader(
        SqliteDataReader innerReader,
        CancellationTokenRegistration registration,
        CancellationToken cancellationToken) : DbDataReader
    {
        public override int Depth => innerReader.Depth;
        public override int FieldCount => innerReader.FieldCount;
        public override bool HasRows => innerReader.HasRows;
        public override bool IsClosed => innerReader.IsClosed;
        public override int RecordsAffected => innerReader.RecordsAffected;
        public override object this[int ordinal] => innerReader[ordinal];
        public override object this[string name] => innerReader[name];

        public override bool GetBoolean(int ordinal) => innerReader.GetBoolean(ordinal);
        public override byte GetByte(int ordinal) => innerReader.GetByte(ordinal);
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length)
            => innerReader.GetBytes(ordinal, dataOffset, buffer, bufferOffset, length);
        public override char GetChar(int ordinal) => innerReader.GetChar(ordinal);
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length)
            => innerReader.GetChars(ordinal, dataOffset, buffer, bufferOffset, length);
        public override string GetDataTypeName(int ordinal) => innerReader.GetDataTypeName(ordinal);
        public override DateTime GetDateTime(int ordinal) => innerReader.GetDateTime(ordinal);
        public override decimal GetDecimal(int ordinal) => innerReader.GetDecimal(ordinal);
        public override double GetDouble(int ordinal) => innerReader.GetDouble(ordinal);
        public override System.Collections.IEnumerator GetEnumerator() => innerReader.GetEnumerator();
        public override Type GetFieldType(int ordinal) => innerReader.GetFieldType(ordinal);
        public override float GetFloat(int ordinal) => innerReader.GetFloat(ordinal);
        public override Guid GetGuid(int ordinal) => innerReader.GetGuid(ordinal);
        public override short GetInt16(int ordinal) => innerReader.GetInt16(ordinal);
        public override int GetInt32(int ordinal) => innerReader.GetInt32(ordinal);
        public override long GetInt64(int ordinal) => innerReader.GetInt64(ordinal);
        public override string GetName(int ordinal) => innerReader.GetName(ordinal);
        public override int GetOrdinal(string name) => innerReader.GetOrdinal(name);
        public override string GetString(int ordinal) => innerReader.GetString(ordinal);
        public override object GetValue(int ordinal) => innerReader.GetValue(ordinal);
        public override int GetValues(object[] values) => innerReader.GetValues(values);
        public override bool IsDBNull(int ordinal) => innerReader.IsDBNull(ordinal);

        public override bool Read()
        {
            try
            {
                return innerReader.Read();
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 9 && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
        }

        public override async Task<bool> ReadAsync(CancellationToken ct)
        {
            try
            {
                return await innerReader.ReadAsync(ct).ConfigureAwait(false);
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 9 && (cancellationToken.IsCancellationRequested || ct.IsCancellationRequested))
            {
                throw new OperationCanceledException(ct.IsCancellationRequested ? ct : cancellationToken);
            }
        }

        public override bool NextResult()
        {
            try
            {
                return innerReader.NextResult();
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 9 && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
        }

        public override async Task<bool> NextResultAsync(CancellationToken ct)
        {
            try
            {
                return await innerReader.NextResultAsync(ct).ConfigureAwait(false);
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 9 && (cancellationToken.IsCancellationRequested || ct.IsCancellationRequested))
            {
                throw new OperationCanceledException(ct.IsCancellationRequested ? ct : cancellationToken);
            }
        }

        public override void Close()
        {
            registration.Dispose();
            innerReader.Close();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                registration.Dispose();
                innerReader.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await registration.DisposeAsync().ConfigureAwait(false);
            await innerReader.DisposeAsync().ConfigureAwait(false);
        }
    }
}
