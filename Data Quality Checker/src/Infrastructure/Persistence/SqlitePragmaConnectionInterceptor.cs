using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace DataQualityChecker.Infrastructure.Persistence;

/// <summary>
/// Applies embedded SQLite durability, concurrency (WAL), and foreign-key pragmas whenever a connection opens.
/// </summary>
public sealed class SqlitePragmaConnectionInterceptor : DbConnectionInterceptor
{
    // busy_timeout must precede journal_mode=WAL so concurrent opens wait cleanly instead of failing SQLITE_BUSY.
    private const string PragmasSql = """
        PRAGMA busy_timeout = 5000;
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA foreign_keys = ON;
        """;

    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        using var command = connection.CreateCommand();
        command.CommandText = PragmasSql;
        command.ExecuteNonQuery();
    }

    public override async Task ConnectionOpenedAsync(
        DbConnection connection,
        ConnectionEndEventData eventData,
        CancellationToken cancellationToken = default)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = PragmasSql;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
