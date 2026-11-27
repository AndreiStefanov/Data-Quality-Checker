using System.Globalization;
using Serilog.Events;
using Serilog.Formatting;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Formats Serilog log events to plain text after scrubbing rendered messages and exception traces
/// for database passwords, tokens, and SQL constraint PII leaks.
/// </summary>
public sealed class SanitizingTextFormatter : ITextFormatter
{
    public void Format(LogEvent logEvent, TextWriter output)
    {
        ArgumentNullException.ThrowIfNull(logEvent);
        ArgumentNullException.ThrowIfNull(output);

        var timestamp = logEvent.Timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff zzz", CultureInfo.InvariantCulture);
        var level = ToShortLevel(logEvent.Level);
        var renderedMessage = SensitiveValueScrubber.Scrub(logEvent.RenderMessage(CultureInfo.InvariantCulture));

        output.Write('[');
        output.Write(timestamp);
        output.Write(' ');
        output.Write(level);
        output.Write("] ");
        output.WriteLine(renderedMessage);

        if (logEvent.Exception is not null)
        {
            output.WriteLine(SensitiveValueScrubber.Scrub(logEvent.Exception.ToString()));
        }
    }

    private static string ToShortLevel(LogEventLevel level) => level switch
    {
        LogEventLevel.Verbose => "VRB",
        LogEventLevel.Debug => "DBG",
        LogEventLevel.Information => "INF",
        LogEventLevel.Warning => "WRN",
        LogEventLevel.Error => "ERR",
        LogEventLevel.Fatal => "FTL",
        _ => "INF"
    };
}
