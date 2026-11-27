using Microsoft.Data.Sqlite;

namespace DataQualityChecker.Infrastructure.Persistence;

/// <summary>
/// Ensures the parent directory for file-backed SQLite state databases exists before migrations execute.
/// </summary>
public static class SqliteDatabaseSetup
{
    public static void EnsureDirectoryExists(string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return;
        }

        var builder = new SqliteConnectionStringBuilder(connectionString);
        var dataSource = builder.DataSource;
        if (string.IsNullOrWhiteSpace(dataSource)
            || string.Equals(dataSource, ":memory:", StringComparison.OrdinalIgnoreCase)
            || dataSource.StartsWith("file::memory:", StringComparison.OrdinalIgnoreCase)
            || dataSource.Contains("mode=memory", StringComparison.OrdinalIgnoreCase)
            || builder.Mode == SqliteOpenMode.Memory)
        {
            return;
        }

        var path = dataSource.Trim();
        if (path.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            var queryIdx = path.IndexOf('?');
            var withoutQuery = queryIdx >= 0 ? path[..queryIdx] : path;
            path = withoutQuery.StartsWith("file://", StringComparison.OrdinalIgnoreCase)
                && Uri.TryCreate(withoutQuery, UriKind.Absolute, out var fileUri)
                && fileUri.IsFile
                ? fileUri.LocalPath
                : Uri.UnescapeDataString(withoutQuery[5..]);
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }
}
