using System.Globalization;
using Serilog.Core;
using Serilog.Events;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Scrubs sensitive property keys and recursively redacts scalar, structure, dictionary, and
/// sequence property values on every Serilog log event.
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
                if (logEvent.Properties[key] is not ScalarValue { Value: SensitiveValueScrubber.RedactedPlaceholder })
                {
                    logEvent.AddOrUpdateProperty(propertyFactory.CreateProperty(key, SensitiveValueScrubber.RedactedPlaceholder));
                }

                continue;
            }

            var currentValue = logEvent.Properties[key];
            var scrubbedValue = ScrubPropertyValue(currentValue);
            if (!ReferenceEquals(scrubbedValue, currentValue))
            {
                logEvent.AddOrUpdateProperty(new LogEventProperty(key, scrubbedValue));
            }
        }
    }

    private static LogEventPropertyValue ScrubPropertyValue(LogEventPropertyValue value)
    {
        switch (value)
        {
            case ScalarValue { Value: string rawString }:
            {
                var scrubbed = SensitiveValueScrubber.Scrub(rawString);
                return string.Equals(rawString, scrubbed, StringComparison.Ordinal)
                    ? value
                    : new ScalarValue(scrubbed);
            }

            case StructureValue structure:
            {
                var changed = false;
                var updatedProps = new List<LogEventProperty>(structure.Properties.Count);
                foreach (var prop in structure.Properties)
                {
                    if (SensitiveValueScrubber.IsSensitivePropertyName(prop.Name))
                    {
                        if (prop.Value is ScalarValue { Value: SensitiveValueScrubber.RedactedPlaceholder })
                        {
                            updatedProps.Add(prop);
                        }
                        else
                        {
                            updatedProps.Add(new LogEventProperty(prop.Name, new ScalarValue(SensitiveValueScrubber.RedactedPlaceholder)));
                            changed = true;
                        }

                        continue;
                    }

                    var scrubbedPropVal = ScrubPropertyValue(prop.Value);
                    if (!ReferenceEquals(scrubbedPropVal, prop.Value))
                    {
                        updatedProps.Add(new LogEventProperty(prop.Name, scrubbedPropVal));
                        changed = true;
                    }
                    else
                    {
                        updatedProps.Add(prop);
                    }
                }

                return changed ? new StructureValue(updatedProps, structure.TypeTag) : value;
            }

            case DictionaryValue dictionary:
            {
                var changed = false;
                var updatedElements = new Dictionary<ScalarValue, LogEventPropertyValue>(dictionary.Elements.Count);
                foreach (var (dictKey, dictVal) in dictionary.Elements)
                {
                    var keyString = dictKey.Value as string
                        ?? Convert.ToString(dictKey.Value, CultureInfo.InvariantCulture);

                    var newKey = dictKey;
                    if (dictKey.Value is string rawKey)
                    {
                        var scrubbedKey = SensitiveValueScrubber.Scrub(rawKey);
                        if (!string.Equals(rawKey, scrubbedKey, StringComparison.Ordinal))
                        {
                            newKey = new ScalarValue(scrubbedKey);
                            changed = true;
                        }
                    }

                    LogEventPropertyValue newVal;
                    if (SensitiveValueScrubber.IsSensitivePropertyName(keyString))
                    {
                        if (dictVal is ScalarValue { Value: SensitiveValueScrubber.RedactedPlaceholder })
                        {
                            newVal = dictVal;
                        }
                        else
                        {
                            newVal = new ScalarValue(SensitiveValueScrubber.RedactedPlaceholder);
                            changed = true;
                        }
                    }
                    else
                    {
                        newVal = ScrubPropertyValue(dictVal);
                        if (!ReferenceEquals(newVal, dictVal))
                        {
                            changed = true;
                        }
                    }

                    updatedElements[newKey] = newVal;
                }

                return changed ? new DictionaryValue(updatedElements) : value;
            }

            case SequenceValue sequence:
            {
                var changed = false;
                var updatedElements = new List<LogEventPropertyValue>(sequence.Elements.Count);
                foreach (var element in sequence.Elements)
                {
                    var scrubbedElement = ScrubPropertyValue(element);
                    if (!ReferenceEquals(scrubbedElement, element))
                    {
                        changed = true;
                    }

                    updatedElements.Add(scrubbedElement);
                }

                return changed ? new SequenceValue(updatedElements) : value;
            }

            default:
                return value;
        }
    }
}
