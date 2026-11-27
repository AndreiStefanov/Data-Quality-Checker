using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DataQualityChecker.Domain.Enums;

namespace DataQualityChecker.Domain.Security;

/// <summary>
/// Computes deterministic, keyed HMAC-SHA256 row fingerprints for cross-run deduplication
/// without storing plaintext natural-key PII primary keys at rest.
/// </summary>
public sealed class HmacFingerprinter
{
    public const int MinimumKeyLengthBytes = 16;

    private readonly byte[] _secretKey;

    public HmacFingerprinter(ReadOnlySpan<byte> secretKey)
    {
        if (secretKey.Length < MinimumKeyLengthBytes)
        {
            throw new ArgumentException(
                $"HMAC secret key must be at least {MinimumKeyLengthBytes} bytes.",
                nameof(secretKey));
        }

        _secretKey = secretKey.ToArray();
    }

    public HmacFingerprinter(string secretKey)
        : this(Encoding.UTF8.GetBytes(secretKey ?? throw new ArgumentNullException(nameof(secretKey))))
    {
    }

    /// <summary>
    /// Resolves the canonical default schema name for a database dialect.
    /// </summary>
    public static string ResolveEffectiveSchema(DatabaseDialect dialect, string? schemaName)
    {
        if (!string.IsNullOrWhiteSpace(schemaName))
        {
            var trimmed = schemaName.Trim();
            return dialect == DatabaseDialect.Sqlite && trimmed.Equals("main", StringComparison.OrdinalIgnoreCase)
                ? "main"
                : trimmed;
        }

        return dialect switch
        {
            DatabaseDialect.Sqlite => "main",
            DatabaseDialect.SqlServer => "dbo",
            _ => "public"
        };
    }

    /// <summary>
    /// Computes a collision-resistant, length-prefixed HMAC-SHA256 lowercase hex digest for a failing row locator.
    /// </summary>
    public string ComputeRowFingerprint(
        DatabaseDialect dialect,
        string schemaName,
        string tableName,
        string primaryKeyColumn,
        string rawPrimaryKeyValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(schemaName);
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        ArgumentException.ThrowIfNullOrWhiteSpace(primaryKeyColumn);
        ArgumentNullException.ThrowIfNull(rawPrimaryKeyValue);

        var normalizedSchema = dialect == DatabaseDialect.Sqlite
            ? schemaName.Trim().ToLowerInvariant()
            : schemaName;
        var normalizedTable = dialect == DatabaseDialect.Sqlite
            ? tableName.Trim().ToLowerInvariant()
            : tableName;
        var normalizedPkColumn = dialect == DatabaseDialect.Sqlite
            ? primaryKeyColumn.Trim().ToLowerInvariant()
            : primaryKeyColumn;

        // Length-prefix every field so embedded delimiters in identifiers or keys cannot collide.
        ReadOnlySpan<string> segments =
        [
            dialect.ToString(),
            normalizedSchema,
            normalizedTable,
            normalizedPkColumn,
            rawPrimaryKeyValue
        ];

        var totalBytes = 0;
        foreach (var segment in segments)
        {
            totalBytes += sizeof(int) + Encoding.UTF8.GetByteCount(segment);
        }

        var buffer = new byte[totalBytes];
        var offset = 0;
        foreach (var segment in segments)
        {
            var byteCount = Encoding.UTF8.GetByteCount(segment);
            BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(offset, sizeof(int)), byteCount);
            offset += sizeof(int);
            offset += Encoding.UTF8.GetBytes(segment, buffer.AsSpan(offset, byteCount));
        }

        Span<byte> hash = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(_secretKey, buffer, hash);
        return Convert.ToHexStringLower(hash);
    }
}
