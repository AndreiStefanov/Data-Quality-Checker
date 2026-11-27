namespace DataQualityChecker.Application.Security;

/// <summary>
/// Resolves ephemeral target connection strings from request headers or allowlisted environment variables
/// without ever persisting raw credentials into DQC's internal SQLite metadata database.
/// </summary>
public static class ConnectionStringResolver
{
    public const string TargetConnectionHeaderName = "X-Dqc-Target-Connection";
    public const string EnvSourcePrefix = "env:";
    private const int MaxSanitizedEnvVarLength = 64;

    public static readonly IReadOnlyList<string> AllowedEnvVarPrefixes = ["DQC_TARGET_", "DQC_CONN_"];

    public static ResolvedConnection Resolve(
        string? inlineOrHeaderConnection,
        string? explicitEnvVarName,
        string? storedSourceIdentifier = null,
        string inlineLabel = "ephemeral-header")
    {
        if (!string.IsNullOrWhiteSpace(inlineOrHeaderConnection)
            && !string.IsNullOrWhiteSpace(explicitEnvVarName))
        {
            throw new ArgumentException(
                "Provide either an inline/header target connection or a connection environment variable, not both.");
        }

        if (!string.IsNullOrWhiteSpace(inlineOrHeaderConnection))
        {
            return new ResolvedConnection(inlineOrHeaderConnection, inlineLabel);
        }

        var envName = explicitEnvVarName;
        if (string.IsNullOrWhiteSpace(envName)
            && !string.IsNullOrWhiteSpace(storedSourceIdentifier)
            && storedSourceIdentifier.StartsWith(EnvSourcePrefix, StringComparison.OrdinalIgnoreCase))
        {
            envName = storedSourceIdentifier[EnvSourcePrefix.Length..];
        }

        if (string.IsNullOrWhiteSpace(envName))
        {
            throw new MissingTargetConnectionException(
                $"Target connection must be provided via '{TargetConnectionHeaderName}' header or a named connection environment variable.");
        }

        var trimmedEnvName = envName.Trim();
        if (!IsAllowedTargetEnvVar(trimmedEnvName))
        {
            throw new InvalidOperationException(
                $"Environment variable '{SanitizeEnvVarNameForError(trimmedEnvName)}' is not permitted. Target connection environment variables must use the 'DQC_TARGET_' or 'DQC_CONN_' prefix.");
        }

        var value = Environment.GetEnvironmentVariable(trimmedEnvName);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new MissingTargetConnectionException(
                $"Target connection environment variable '{trimmedEnvName}' is not set or empty.");
        }

        return new ResolvedConnection(value, $"{EnvSourcePrefix}{trimmedEnvName}");
    }

    public static bool IsAllowedTargetEnvVar(string? envVarName)
    {
        if (string.IsNullOrWhiteSpace(envVarName))
        {
            return false;
        }

        foreach (var ch in envVarName)
        {
            var isAsciiWordChar = ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_';
            if (!isAsciiWordChar)
            {
                return false;
            }
        }

        foreach (var prefix in AllowedEnvVarPrefixes)
        {
            if (envVarName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                && envVarName.Length > prefix.Length)
            {
                return true;
            }
        }

        return false;
    }

    private static string SanitizeEnvVarNameForError(string value)
    {
        var length = Math.Min(value.Length, MaxSanitizedEnvVarLength);
        return string.Create(length, value, static (span, src) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                var ch = src[i];
                span[i] = ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or ':' or '-'
                    ? ch
                    : '_';
            }
        });
    }
}

public sealed record ResolvedConnection(string ConnectionString, string SafeSourceIdentifier);

public sealed class MissingTargetConnectionException(string message) : InvalidOperationException(message);
