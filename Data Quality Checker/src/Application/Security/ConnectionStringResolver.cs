namespace DataQualityChecker.Application.Security;

/// <summary>
/// Resolves ephemeral target connection strings from request headers or allowlisted environment variables
/// without ever persisting raw credentials into DQC's internal SQLite metadata database.
/// </summary>
public static class ConnectionStringResolver
{
    public const string TargetConnectionHeaderName = "X-Dqc-Target-Connection";
    public const string EnvSourcePrefix = "env:";

    private static readonly string[] BlockedEnvVarPrefixes =
    [
        "DQC_HMAC",
        "CONNECTIONSTRINGS",
        "ASPNETCORE_",
        "DOTNET_",
        "AWS_",
        "AZURE_",
        "GOOGLE_"
    ];

    public static ResolvedConnection Resolve(
        string? inlineOrHeaderConnection,
        string? explicitEnvVarName,
        string? storedSourceIdentifier = null,
        string inlineLabel = "ephemeral-header")
    {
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
        if (IsBlockedInternalEnvVar(trimmedEnvName))
        {
            throw new InvalidOperationException(
                $"Environment variable '{trimmedEnvName}' is restricted and cannot be read as a target database connection.");
        }

        var value = Environment.GetEnvironmentVariable(trimmedEnvName);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new MissingTargetConnectionException(
                $"Target connection environment variable '{trimmedEnvName}' is not set or empty.");
        }

        return new ResolvedConnection(value, $"{EnvSourcePrefix}{trimmedEnvName}");
    }

    private static bool IsBlockedInternalEnvVar(string envVarName)
    {
        foreach (var prefix in BlockedEnvVarPrefixes)
        {
            if (envVarName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return string.Equals(envVarName, "PATH", StringComparison.OrdinalIgnoreCase);
    }
}

public sealed record ResolvedConnection(string ConnectionString, string SafeSourceIdentifier);

public sealed class MissingTargetConnectionException(string message) : InvalidOperationException(message);
