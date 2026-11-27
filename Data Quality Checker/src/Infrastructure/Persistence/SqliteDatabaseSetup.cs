using Microsoft.Data.Sqlite;

namespace DataQualityChecker.Infrastructure.Persistence;

/// <summary>
/// Shared SQLite file-path normalization and state-directory initialization helpers.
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
        if (IsInMemoryDataSource(builder))
        {
            return;
        }

        var fullPath = TryNormalizeFilePath(builder.DataSource);
        if (fullPath is null)
        {
            return;
        }

        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }

    internal static bool IsInMemoryDataSource(SqliteConnectionStringBuilder builder)
        => builder.Mode == SqliteOpenMode.Memory
            || string.Equals(builder.DataSource, ":memory:", StringComparison.OrdinalIgnoreCase)
            || builder.DataSource.StartsWith("file::memory:", StringComparison.OrdinalIgnoreCase)
            || builder.DataSource.Contains("mode=memory", StringComparison.OrdinalIgnoreCase);

    internal static string? TryNormalizeFilePath(string? rawDataSource)
    {
        if (string.IsNullOrWhiteSpace(rawDataSource))
        {
            return null;
        }

        var path = rawDataSource.Trim();
        if (path.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            var queryIdx = path.IndexOf('?');
            var withoutQuery = queryIdx >= 0 ? path[..queryIdx] : path;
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

        return string.IsNullOrWhiteSpace(path) ? null : Path.GetFullPath(path);
    }
}
