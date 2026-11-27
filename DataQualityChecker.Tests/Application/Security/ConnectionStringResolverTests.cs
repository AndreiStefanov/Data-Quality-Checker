using DataQualityChecker.Application.Security;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Application.Security;

[Collection(DataQualityChecker.Tests.Presentation.Cli.CliAndStartupExitCodeCollection.Name)]
public sealed class ConnectionStringResolverTests
{
    [Theory]
    [InlineData("DQC_TARGET_PG", true)]
    [InlineData("DQC_CONN_SQLITE", true)]
    [InlineData("dqc_target_analytics_01", true)]
    [InlineData("dqc_conn_main", true)]
    [InlineData("DQC_TARGET_", false)]
    [InlineData("DQC_CONN_", false)]
    [InlineData("dqc_target_", false)]
    [InlineData("dqc_conn_", false)]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData(" DQC_TARGET_PG", false)]
    [InlineData("DQC_TARGET_PG ", false)]
    [InlineData("DQC_TARGET_BAD-CHAR", false)]
    [InlineData("DQC_TARGET_BAD.CHAR", false)]
    [InlineData("DQC_TARGET_BAD:CHAR", false)]
    [InlineData("DQC_TARGET_BAD=CHAR", false)]
    [InlineData("DQC_TARGET_Ü", false)]
    [InlineData("SECURITY__HMACSECRET", false)]
    [InlineData("DQC_HMAC_SECRET", false)]
    [InlineData("GITHUB_TOKEN", false)]
    [InlineData("OPENAI_API_KEY", false)]
    [InlineData("VAULT_TOKEN", false)]
    [InlineData("PGPASSWORD", false)]
    [InlineData("DATABASE_URL", false)]
    [InlineData("CONNECTIONSTRINGS__DEFAULTCONNECTION", false)]
    [InlineData("PATH", false)]
    public void IsAllowedTargetEnvVar_EnforcesStrictPrefixAndAsciiIdentifierRules(string? envVarName, bool expected)
    {
        ConnectionStringResolver.IsAllowedTargetEnvVar(envVarName).ShouldBe(expected);
    }

    [Theory]
    [InlineData("DQC_TARGET_UNIT_PG", "Host=localhost;Database=dqc")]
    [InlineData("dqc_target_unit_lower", "Data Source=:memory:")]
    [InlineData("DQC_CONN_UNIT_SQLITE", "Data Source=app.db")]
    [InlineData("dqc_conn_unit_lower", "Host=pg;Database=analytics")]
    public void Resolve_AllowsValidPrefixedEnvVarsCaseInsensitively(string envVarName, string expectedConnStr)
    {
        try
        {
            Environment.SetEnvironmentVariable(envVarName, expectedConnStr);

            var resolved = ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: null,
                explicitEnvVarName: $"  {envVarName}  ");

            resolved.ConnectionString.ShouldBe(expectedConnStr);
            resolved.SafeSourceIdentifier.ShouldBe($"env:{envVarName}");
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVarName, null);
        }
    }

    [Fact]
    public void Resolve_AllowsStoredSourceIdentifierWithAllowedPrefix()
    {
        const string envVarName = "DQC_TARGET_UNIT_STORED";
        const string expectedConnStr = "Data Source=stored_target.db";

        try
        {
            Environment.SetEnvironmentVariable(envVarName, expectedConnStr);

            var resolved = ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: null,
                explicitEnvVarName: null,
                storedSourceIdentifier: $"env:{envVarName}");

            resolved.ConnectionString.ShouldBe(expectedConnStr);
            resolved.SafeSourceIdentifier.ShouldBe($"env:{envVarName}");
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVarName, null);
        }
    }

    [Theory]
    [InlineData("SECURITY__HMACSECRET")]
    [InlineData("DQC_HMAC_SECRET")]
    [InlineData("GITHUB_TOKEN")]
    [InlineData("OPENAI_API_KEY")]
    [InlineData("VAULT_TOKEN")]
    [InlineData("PGPASSWORD")]
    [InlineData("DATABASE_URL")]
    [InlineData("CONNECTIONSTRINGS__DEFAULTCONNECTION")]
    [InlineData("PATH")]
    [InlineData("DQC_TARGET_")]
    [InlineData("DQC_CONN_")]
    public void Resolve_BlocksNonAllowlistedAndBarePrefixEnvVars(string blockedEnvVarName)
    {
        var ex = Should.Throw<InvalidOperationException>(() =>
            ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: null,
                explicitEnvVarName: blockedEnvVarName));

        ex.Message.ShouldContain("is not permitted");
        ex.Message.ShouldContain("DQC_TARGET_");
        ex.Message.ShouldContain("DQC_CONN_");
    }

    [Fact]
    public void Resolve_BlocksStoredSourceIdentifierWithNonAllowlistedEnvVar()
    {
        var ex = Should.Throw<InvalidOperationException>(() =>
            ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: null,
                explicitEnvVarName: null,
                storedSourceIdentifier: "env:SECURITY__HMACSECRET"));

        ex.Message.ShouldContain("SECURITY__HMACSECRET");
        ex.Message.ShouldContain("is not permitted");
    }

    [Fact]
    public void Resolve_DoesNotReadPopulatedNonAllowlistedEnvVarAndSanitizesErrorName()
    {
        const string nonAllowlistedVar = "DQC_UNIT_UNLISTED_SECRET";
        const string secretValue = "UnitSecretShouldNeverLeak123";

        try
        {
            Environment.SetEnvironmentVariable(nonAllowlistedVar, secretValue);

            var ex = Should.Throw<InvalidOperationException>(() =>
                ConnectionStringResolver.Resolve(
                    inlineOrHeaderConnection: null,
                    explicitEnvVarName: nonAllowlistedVar));

            ex.Message.ShouldNotContain(secretValue);

            var longPayload = "BAD=PAYLOAD\r\n<script>" + new string('X', 80);
            var payloadEx = Should.Throw<InvalidOperationException>(() =>
                ConnectionStringResolver.Resolve(
                    inlineOrHeaderConnection: null,
                    explicitEnvVarName: longPayload));

            payloadEx.Message.ShouldNotContain("=");
            payloadEx.Message.ShouldNotContain("<script>");
            payloadEx.Message.ShouldNotContain(new string('X', 65));
        }
        finally
        {
            Environment.SetEnvironmentVariable(nonAllowlistedVar, null);
        }
    }

    [Fact]
    public void Resolve_ThrowsMissingTargetConnectionException_WhenNoSourceIsProvided()
    {
        Should.Throw<MissingTargetConnectionException>(() =>
            ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: null,
                explicitEnvVarName: null,
                storedSourceIdentifier: null));

        Should.Throw<MissingTargetConnectionException>(() =>
            ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: "   ",
                explicitEnvVarName: "   ",
                storedSourceIdentifier: "ephemeral-header"));
    }

    [Fact]
    public void Resolve_ThrowsMissingTargetConnectionException_WhenAllowlistedEnvVarIsUnsetOrWhitespace()
    {
        const string envVarName = "DQC_TARGET_MISSING";

        try
        {
            Environment.SetEnvironmentVariable(envVarName, null);
            Should.Throw<MissingTargetConnectionException>(() =>
                ConnectionStringResolver.Resolve(
                    inlineOrHeaderConnection: null,
                    explicitEnvVarName: envVarName));

            Environment.SetEnvironmentVariable(envVarName, "   ");
            Should.Throw<MissingTargetConnectionException>(() =>
                ConnectionStringResolver.Resolve(
                    inlineOrHeaderConnection: null,
                    explicitEnvVarName: envVarName));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVarName, null);
        }
    }

    [Fact]
    public void Resolve_ThrowsArgumentException_WhenBothInlineAndExplicitEnvVarAreProvided()
    {
        var ex = Should.Throw<ArgumentException>(() =>
            ConnectionStringResolver.Resolve(
                inlineOrHeaderConnection: "Data Source=inline.db",
                explicitEnvVarName: "DQC_TARGET_PG"));

        ex.Message.ShouldContain("not both");
    }

    [Fact]
    public void Resolve_AllowsInlineHeaderOverride_WhenStoredSourceIdentifierIsEnvVar()
    {
        var resolved = ConnectionStringResolver.Resolve(
            inlineOrHeaderConnection: "Data Source=preview_override.db",
            explicitEnvVarName: null,
            storedSourceIdentifier: "env:DQC_TARGET_PG");

        resolved.ConnectionString.ShouldBe("Data Source=preview_override.db");
        resolved.SafeSourceIdentifier.ShouldBe("ephemeral-header");
    }
}
