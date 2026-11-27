using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using Serilog.Core;
using Serilog.Events;

namespace DataQualityChecker.Infrastructure.Logging;

/// <summary>
/// Redacts sensitive properties (passwords, connection strings, tokens, raw keys) when complex
/// objects are destructured into Serilog log events via {@Object}.
/// </summary>
public sealed class PiiRedactingDestructuringPolicy : IDestructuringPolicy
{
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

        var type = value.GetType();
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
                logProperties.Add(new LogEventProperty(property.Name, new ScalarValue("[REDACTED]")));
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

            if (propValue is string strValue)
            {
                logProperties.Add(new LogEventProperty(
                    property.Name,
                    new ScalarValue(SensitiveValueScrubber.Scrub(strValue))));
                continue;
            }

            logProperties.Add(new LogEventProperty(
                property.Name,
                propertyValueFactory.CreatePropertyValue(propValue, destructureObjects: true)));
        }

        result = new StructureValue(logProperties, type.Name);
        return true;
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
            || value is IEnumerable
            || value is MemberInfo
            || value is Delegate;
    }
}
