using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Reflection;
using Serilog.Core;
using Serilog.Events;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Redacts sensitive properties (passwords, connection strings, tokens, raw keys) when complex
/// objects, dictionaries, or collections are destructured into Serilog log events via {@Object}.
/// </summary>
public sealed class PiiRedactingDestructuringPolicy : IDestructuringPolicy
{
    private const string RedactedPlaceholder = "[REDACTED]";

    public bool TryDestructure(
        object value,
        ILogEventPropertyValueFactory propertyValueFactory,
        [NotNullWhen(true)] out LogEventPropertyValue? result)
    {
        if (value is null || IsScalarOrSystemType(value))
        {
            result = null;
            return false;
        }

        if (value is IDictionary dictionary)
        {
            result = DestructureNonGenericDictionary(dictionary, propertyValueFactory);
            return true;
        }

        var type = value.GetType();
        if (value is IEnumerable kvpEnumerable && IsGenericKeyValueEnumerable(type))
        {
            result = DestructureGenericKeyValueEnumerable(kvpEnumerable, propertyValueFactory);
            return true;
        }

        if (value is IEnumerable sequence)
        {
            var elements = new List<LogEventPropertyValue>();
            foreach (var item in sequence)
            {
                elements.Add(DestructureValue(item, propertyValueFactory));
            }

            result = new SequenceValue(elements);
            return true;
        }

        var properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance);
        if (properties.Length == 0)
        {
            result = null;
            return false;
        }

        var logProperties = new List<LogEventProperty>(properties.Length);
        foreach (var property in properties)
        {
            if (!property.CanRead || property.GetIndexParameters().Length > 0)
            {
                continue;
            }

            if (SensitiveValueScrubber.IsSensitivePropertyName(property.Name))
            {
                logProperties.Add(new LogEventProperty(property.Name, new ScalarValue(RedactedPlaceholder)));
                continue;
            }

            object? propValue;
            try
            {
                propValue = property.GetValue(value);
            }
            catch
            {
                logProperties.Add(new LogEventProperty(property.Name, new ScalarValue("[UNREADABLE]")));
                continue;
            }

            logProperties.Add(new LogEventProperty(
                property.Name,
                DestructureValue(propValue, propertyValueFactory)));
        }

        result = new StructureValue(logProperties, type.Name);
        return true;
    }

    private static DictionaryValue DestructureNonGenericDictionary(
        IDictionary dictionary,
        ILogEventPropertyValueFactory propertyValueFactory)
    {
        var entries = new Dictionary<ScalarValue, LogEventPropertyValue>(dictionary.Count);
        foreach (DictionaryEntry entry in dictionary)
        {
            AddDictionaryEntry(entries, entry.Key, entry.Value, propertyValueFactory);
        }

        return new DictionaryValue(entries);
    }

    private static DictionaryValue DestructureGenericKeyValueEnumerable(
        IEnumerable enumerable,
        ILogEventPropertyValueFactory propertyValueFactory)
    {
        var entries = new Dictionary<ScalarValue, LogEventPropertyValue>();
        PropertyInfo? keyProp = null;
        PropertyInfo? valProp = null;

        foreach (var item in enumerable)
        {
            if (item is null)
            {
                continue;
            }

            if (keyProp is null || valProp is null)
            {
                var itemType = item.GetType();
                keyProp = itemType.GetProperty("Key");
                valProp = itemType.GetProperty("Value");
            }

            if (keyProp is null || valProp is null)
            {
                continue;
            }

            var entryKey = keyProp.GetValue(item);
            var entryVal = valProp.GetValue(item);
            AddDictionaryEntry(entries, entryKey, entryVal, propertyValueFactory);
        }

        return new DictionaryValue(entries);
    }

    private static void AddDictionaryEntry(
        Dictionary<ScalarValue, LogEventPropertyValue> entries,
        object? entryKey,
        object? entryVal,
        ILogEventPropertyValueFactory propertyValueFactory)
    {
        string? keyString;
        ScalarValue scalarKey;

        if (entryKey is string rawKey)
        {
            keyString = rawKey;
            scalarKey = new ScalarValue(SensitiveValueScrubber.Scrub(rawKey));
        }
        else
        {
            keyString = Convert.ToString(entryKey, CultureInfo.InvariantCulture);
            scalarKey = new ScalarValue(entryKey);
        }

        var scrubbedValue = SensitiveValueScrubber.IsSensitivePropertyName(keyString)
            ? new ScalarValue(RedactedPlaceholder)
            : DestructureValue(entryVal, propertyValueFactory);

        entries[scalarKey] = scrubbedValue;
    }

    private static LogEventPropertyValue DestructureValue(
        object? value,
        ILogEventPropertyValueFactory propertyValueFactory)
    {
        if (value is string strValue)
        {
            return new ScalarValue(SensitiveValueScrubber.Scrub(strValue));
        }

        return propertyValueFactory.CreatePropertyValue(value, destructureObjects: true);
    }

    private static bool IsGenericKeyValueEnumerable(Type type)
    {
        if (IsKeyValuePairEnumerableInterface(type))
        {
            return true;
        }

        foreach (var iface in type.GetInterfaces())
        {
            if (IsKeyValuePairEnumerableInterface(iface))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsKeyValuePairEnumerableInterface(Type iface)
    {
        if (!iface.IsGenericType || iface.GetGenericTypeDefinition() != typeof(IEnumerable<>))
        {
            return false;
        }

        var elementType = iface.GetGenericArguments()[0];
        return elementType.IsGenericType
            && elementType.GetGenericTypeDefinition() == typeof(KeyValuePair<,>);
    }

    private static bool IsScalarOrSystemType(object value)
    {
        var type = value.GetType();
        return type.IsPrimitive
            || type.IsEnum
            || value is string
            || value is decimal
            || value is DateTime
            || value is DateTimeOffset
            || value is DateOnly
            || value is TimeOnly
            || value is TimeSpan
            || value is Guid
            || value is Uri
            || value is MemberInfo
            || value is Delegate;
    }
}
