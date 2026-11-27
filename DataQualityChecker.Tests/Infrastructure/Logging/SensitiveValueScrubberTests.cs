using System.Collections;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Reflection;
using System.Text.RegularExpressions;
using DataQualityChecker.Infrastructure.Logging;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Parsing;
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
        "Host=pg;SslPassword=CertSecret99;Password=My Secret Pass;Username=dqc",
        "Host=pg;SslPassword=[REDACTED];Password=[REDACTED];Username=dqc")]
    [InlineData(
        "AccessToken=tok_live_999;RefreshToken=ref_tok_777;HmacSecret=my_hmac_secret;DbPassword=db_pass_123",
        "AccessToken=[REDACTED];RefreshToken=[REDACTED];HmacSecret=[REDACTED];DbPassword=[REDACTED]")]
    [InlineData(
        "SECURITY__HMACSECRET=secret",
        "SECURITY__HMACSECRET=[REDACTED]")]
    [InlineData(
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "Authorization: Bearer [REDACTED]")]
    [InlineData(
        "postgres://admin:S3cr3tPass@db.internal:5432/prod",
        "postgres://[REDACTED]@db.internal:5432/prod")]
    [InlineData(
        "postgres://:SecretPass@db.internal/prod",
        "postgres://[REDACTED]@db.internal/prod")]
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
    public void ScrubCore_ReturnsRedactedPlaceholder_OnRegexMatchTimeoutException()
    {
        var scrubCore = typeof(SensitiveValueScrubber).GetMethod(
            "ScrubCore",
            BindingFlags.Static | BindingFlags.NonPublic);
        scrubCore.ShouldNotBeNull();

        Func<string, string> throwingTransform = _ =>
            throw new RegexMatchTimeoutException("raw-secret-input", "pattern", TimeSpan.FromMilliseconds(100));

        var result = scrubCore.Invoke(null, ["Password=MustNotLeak", throwingTransform]) as string;
        result.ShouldBe("[REDACTED]");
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

    [Fact]
    public void SerilogPipeline_RedactsDictionariesReadOnlyDictionariesAndNestedLists()
    {
        var sink = new CapturingSink();
        var buffer = new StringWriter(CultureInfo.InvariantCulture);
        using var logger = new LoggerConfiguration()
            .Destructure.With<PiiRedactingDestructuringPolicy>()
            .Enrich.With<PiiRedactingLogEventEnricher>()
            .WriteTo.Sink(sink)
            .WriteTo.Sink(new TextWriterSink(buffer, new SanitizingTextFormatter()))
            .CreateLogger();

        var dictPayload = new Dictionary<string, object?>
        {
            ["Label"] = "dict-scan",
            ["SslPassword"] = "DictSslSecret99",
            ["ConnectionNote"] = "postgres://:DictUriPass@db.internal/prod",
            ["NestedDto"] = new
            {
                AccessToken = "nested_tok_secret",
                Summary = "Host=pg;Password=My Nested Pass;Username=dqc"
            }
        };

        IReadOnlyDictionary<string, object?> readOnlyDict = new CustomReadOnlyDictionary(
            new Dictionary<string, object?>
            {
                ["HmacSecret"] = "ro_hmac_secret_val",
                ["Details"] = "Bearer ro_bearer_secret_12345",
                ["Label"] = "readonly-dict"
            });

        var listPayload = new List<object>
        {
            "Password=ListInlineSecret",
            new
            {
                RefreshToken = "list_refresh_secret",
                Message = "Key (email)=(bob@acme.com) already exists."
            }
        };

        logger.Information(
            "Payload {@Dict} {@ReadOnlyDict} {@Items}",
            dictPayload,
            readOnlyDict,
            listPayload);

        var formatted = buffer.ToString();
        formatted.ShouldNotContain("DictSslSecret99");
        formatted.ShouldNotContain("DictUriPass");
        formatted.ShouldNotContain("nested_tok_secret");
        formatted.ShouldNotContain("My Nested Pass");
        formatted.ShouldNotContain("ro_hmac_secret_val");
        formatted.ShouldNotContain("ro_bearer_secret_12345");
        formatted.ShouldNotContain("ListInlineSecret");
        formatted.ShouldNotContain("list_refresh_secret");
        formatted.ShouldNotContain("bob@acme.com");

        sink.Events.Count.ShouldBe(1);
        var logEvent = sink.Events[0];

        var dictVal = logEvent.Properties["Dict"].ShouldBeOfType<DictionaryValue>();
        dictVal.Elements[new ScalarValue("SslPassword")].ShouldBe(new ScalarValue("[REDACTED]"));
        dictVal.Elements[new ScalarValue("ConnectionNote")].ShouldBe(new ScalarValue("postgres://[REDACTED]@db.internal/prod"));

        var roVal = logEvent.Properties["ReadOnlyDict"].ShouldBeOfType<DictionaryValue>();
        roVal.Elements[new ScalarValue("HmacSecret")].ShouldBe(new ScalarValue("[REDACTED]"));
        roVal.Elements[new ScalarValue("Details")].ShouldBe(new ScalarValue("Bearer [REDACTED]"));

        var seqVal = logEvent.Properties["Items"].ShouldBeOfType<SequenceValue>();
        seqVal.Elements[0].ShouldBe(new ScalarValue("Password=[REDACTED]"));
        var nestedStructure = seqVal.Elements[1].ShouldBeOfType<StructureValue>();
        nestedStructure.Properties.Single(p => p.Name == "RefreshToken").Value.ShouldBe(new ScalarValue("[REDACTED]"));
        nestedStructure.Properties.Single(p => p.Name == "Message").Value.ShouldBe(
            new ScalarValue("Key ([REDACTED])=([REDACTED]) already exists."));
    }

    [Fact]
    public void PiiRedactingLogEventEnricher_RecursivelyRedactsPreBuiltComplexProperties()
    {
        var enricher = new PiiRedactingLogEventEnricher();
        var parser = new MessageTemplateParser();
        var template = parser.Parse("Event {@Payload}");

        var preBuiltStructure = new StructureValue(
            [
                new LogEventProperty("Name", new ScalarValue("safe-name")),
                new LogEventProperty("AccessToken", new ScalarValue("raw_token_123")),
                new LogEventProperty("Children", new SequenceValue(
                    [
                        new ScalarValue("Host=pg;Password=Child Secret;Username=dqc"),
                        new DictionaryValue(new Dictionary<ScalarValue, LogEventPropertyValue>
                        {
                            [new ScalarValue("Password=KeySecret")] = new ScalarValue("val"),
                            [new ScalarValue("DbPassword")] = new ScalarValue("inner_db_secret"),
                            [new ScalarValue("Note")] = new ScalarValue("postgres://:UriPass99@pg/db")
                        })
                    ]))
            ],
            "SampleDto");

        var logEvent = new LogEvent(
            DateTimeOffset.UtcNow,
            LogEventLevel.Information,
            exception: null,
            template,
            [new LogEventProperty("Payload", preBuiltStructure)]);

        enricher.Enrich(logEvent, new SimplePropertyFactory());

        var enriched = logEvent.Properties["Payload"].ShouldBeOfType<StructureValue>();
        enriched.Properties.Single(p => p.Name == "AccessToken").Value.ShouldBe(new ScalarValue("[REDACTED]"));

        var children = enriched.Properties.Single(p => p.Name == "Children").Value.ShouldBeOfType<SequenceValue>();
        children.Elements[0].ShouldBe(new ScalarValue("Host=pg;Password=[REDACTED];Username=dqc"));

        var innerDict = children.Elements[1].ShouldBeOfType<DictionaryValue>();
        innerDict.Elements.ContainsKey(new ScalarValue("Password=[REDACTED]")).ShouldBeTrue();
        innerDict.Elements[new ScalarValue("DbPassword")].ShouldBe(new ScalarValue("[REDACTED]"));
        innerDict.Elements[new ScalarValue("Note")].ShouldBe(new ScalarValue("postgres://[REDACTED]@pg/db"));
    }

    private sealed class TextWriterSink(TextWriter writer, SanitizingTextFormatter formatter) : ILogEventSink
    {
        public void Emit(LogEvent logEvent) => formatter.Format(logEvent, writer);
    }

    private sealed class CapturingSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];
        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }

    private sealed class SimplePropertyFactory : ILogEventPropertyFactory
    {
        public LogEventProperty CreateProperty(string name, object? value, bool destructureObjects = false)
            => new(name, new ScalarValue(value));
    }

    private sealed class CustomReadOnlyDictionary(IReadOnlyDictionary<string, object?> inner)
        : IReadOnlyDictionary<string, object?>
    {
        private readonly ReadOnlyDictionary<string, object?> _inner = new(new Dictionary<string, object?>(inner));

        public object? this[string key] => _inner[key];
        public IEnumerable<string> Keys => _inner.Keys;
        public IEnumerable<object?> Values => _inner.Values;
        public int Count => _inner.Count;
        public bool ContainsKey(string key) => _inner.ContainsKey(key);
        public bool TryGetValue(string key, out object? value) => _inner.TryGetValue(key, out value);
        public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() => _inner.GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => _inner.GetEnumerator();
    }
}
