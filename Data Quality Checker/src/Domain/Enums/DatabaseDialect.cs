using System.Text.Json;
using System.Text.Json.Serialization;

namespace DataQualityChecker.Domain.Enums;

/// <summary>
/// Supported V1.0 operational SQL engine dialects.
/// </summary>
[JsonConverter(typeof(DatabaseDialectJsonConverter))]
public enum DatabaseDialect
{
    PostgreSql,
    SqlServer,
    MySql,
    Sqlite
}

/// <summary>
/// Accepts canonical enum names and common CLI/API aliases (e.g. "postgres", "mssql")
/// case-insensitively while serializing canonical enum names.
/// </summary>
public sealed class DatabaseDialectJsonConverter : JsonConverter<DatabaseDialect>
{
    public static bool TryParseAlias(string? raw, out DatabaseDialect dialect)
    {
        switch (raw?.Trim().ToLowerInvariant())
        {
            case "postgres" or "postgresql":
                dialect = DatabaseDialect.PostgreSql;
                return true;
            case "sqlite":
                dialect = DatabaseDialect.Sqlite;
                return true;
            case "sqlserver" or "mssql":
                dialect = DatabaseDialect.SqlServer;
                return true;
            case "mysql":
                dialect = DatabaseDialect.MySql;
                return true;
            default:
                dialect = default;
                return false;
        }
    }

    public override DatabaseDialect Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException("Expected a string value for DatabaseDialect.");
        }

        var raw = reader.GetString();
        return TryParseAlias(raw, out var dialect)
            ? dialect
            : throw new JsonException($"Unsupported database dialect '{raw?.Trim()}'.");
    }

    public override void Write(
        Utf8JsonWriter writer,
        DatabaseDialect value,
        JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToString());
    }
}
