using Serilog.Core;
using Serilog.Events;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Scrubs sensitive property keys and string scalar values on every Serilog log event.
/// </summary>
public sealed class PiiRedactingLogEventEnricher : ILogEventEnricher
{
    public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory)
    {
        ArgumentNullException.ThrowIfNull(logEvent);
        ArgumentNullException.ThrowIfNull(propertyFactory);

        var keys = logEvent.Properties.Keys.ToArray();
        foreach (var key in keys)
        {
            if (SensitiveValueScrubber.IsSensitivePropertyName(key))
            {
                logEvent.AddOrUpdateProperty(propertyFactory.CreateProperty(key, "[REDACTED]"));
                continue;
            }

            if (logEvent.Properties[key] is ScalarValue { Value: string rawString })
            {
                var scrubbed = SensitiveValueScrubber.Scrub(rawString);
                if (!string.Equals(rawString, scrubbed, StringComparison.Ordinal))
                {
                    logEvent.AddOrUpdateProperty(propertyFactory.CreateProperty(key, scrubbed));
                }
            }
        }
    }
}
