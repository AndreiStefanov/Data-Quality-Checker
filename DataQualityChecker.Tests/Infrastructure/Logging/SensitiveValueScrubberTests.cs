using System.Globalization;
using DataQualityChecker.Infrastructure.Logging;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Shouldly;
using Xunit;

namespace DataQualityChecker.Tests.Infrastructure.Logging;

public sealed class SensitiveValueScrubberTests
{
    [Theory]
    [InlineData(
        "Host=localhost;Database=app;Username=dqc;Password=SuperSecret!123;SslMode=Require",
        "Host=localhost;Database=app;Username=dqc;Password=[REDACTED];SslMode=Require")]
    [InlineData(
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "Authorization: Bearer [REDACTED]")]
    [InlineData(
        "postgres://admin:S3cr3tPass@db.internal:5432/prod",
        "postgres://[REDACTED]@db.internal:5432/prod")]
    [InlineData(
        "23505: duplicate key value violates unique constraint. DETAIL: Key (email)=(alice@acme.com) already exists.",
        "23505: duplicate key value violates unique constraint. DETAIL: Key ([REDACTED])=([REDACTED]) already exists.")]
    [InlineData(
        "Cannot insert duplicate key row in object 'dbo.Customers'. The duplicate key value is (alice@acme.com).",
        "Cannot insert duplicate key row in object 'dbo.Customers'. The duplicate key value is ([REDACTED]).")]
    public void Scrub_RedactsSecretsAndSqlConstraintPiiLiterals(string rawInput, string expectedOutput)
    {
        SensitiveValueScrubber.Scrub(rawInput).ShouldBe(expectedOutput);
    }

    [Fact]
    public void SerilogPipeline_RedactsDestructuredObjectsPropertiesAndExceptions()
    {
        var buffer = new StringWriter(CultureInfo.InvariantCulture);
        using var logger = new LoggerConfiguration()
            .Destructure.With<PiiRedactingDestructuringPolicy>()
            .Enrich.With<PiiRedactingLogEventEnricher>()
            .WriteTo.Sink(new TextWriterSink(buffer, new SanitizingTextFormatter()))
            .CreateLogger();

        var fakeConfig = new
        {
            Name = "Prod Customers",
            ConnectionString = "Host=pg;Password=SecretValue99",
            ApiKey = "live_key_123456789",
            Note = "Using postgres://svc:TopSecret@pg.internal/crm"
        };

        var dbEx = new InvalidOperationException(
            "Failed query for Password=InlineSecret! DETAIL: Key (email)=(alice@acme.com) already exists.");

        logger.Error(dbEx, "Failed scan with {@Config} and token {BearerToken}", fakeConfig, "Bearer abcdefgh12345");

        var output = buffer.ToString();
        output.ShouldNotContain("SecretValue99");
        output.ShouldNotContain("live_key_123456789");
        output.ShouldNotContain("TopSecret");
        output.ShouldNotContain("InlineSecret!");
        output.ShouldNotContain("alice@acme.com");
        output.ShouldNotContain("abcdefgh12345");
        output.ShouldContain("[REDACTED]");
    }

    private sealed class TextWriterSink(TextWriter writer, SanitizingTextFormatter formatter) : ILogEventSink
    {
        public void Emit(LogEvent logEvent) => formatter.Format(logEvent, writer);
    }
}
