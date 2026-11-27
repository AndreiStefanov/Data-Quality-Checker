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
    public override DatabaseDialect Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException("Expected a string value for DatabaseDialect.");
        }

        var raw = reader.GetString()?.Trim();
        return raw?.ToLowerInvariant() switch
        {
            "postgres" or "postgresql" => DatabaseDialect.PostgreSql,
            "sqlite" => DatabaseDialect.Sqlite,
            "sqlserver" or "mssql" => DatabaseDialect.SqlServer,
            "mysql" => DatabaseDialect.MySql,
            _ => throw new JsonException($"Unsupported database dialect '{raw}'.")
        };
    }

    public override void Write(
        Utf8JsonWriter writer,
        DatabaseDialect value,
        JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToString());
    }
}
