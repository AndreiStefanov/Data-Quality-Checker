using System.Data.Common;
using System.Text.Json;
using System.Text.Json.Serialization;
using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Domain.Enums;
using DataQualityChecker.Infrastructure.Logging;

namespace DataQualityChecker.Presentation.Api;

/// <summary>
/// Minimal API endpoints for executing scans and zero-retention ephemeral previews.
/// </summary>
public static class ScanEndpoints
{
    public static IEndpointRouteBuilder MapScanEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1")
            .WithTags("Scans");

        group.MapPost("/scans", async (
            RunScanHttpRequest request,
            HttpContext httpContext,
            ScanOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            httpContext.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
            httpContext.Response.Headers.Pragma = "no-cache";

            try
            {
                var headerConnection = httpContext.Request.Headers[ConnectionStringResolver.TargetConnectionHeaderName]
                    .FirstOrDefault();

                var resolved = ConnectionStringResolver.Resolve(
                    headerConnection,
                    request.ConnectionEnvVar);

                var summary = await orchestrator.RunScanAsync(
                    new ScanExecutionRequest(
                        request.Name,
                        request.Dialect,
                        resolved.SafeSourceIdentifier,
                        resolved.ConnectionString,
                        request.SchemaName,
                        request.TableName,
                        request.PrimaryKeyColumn,
                        request.IsPrimaryKeyPii,
                        request.NotNullColumns ?? [],
                        request.UniqueColumns ?? []),
                    ct);

                return Results.Ok(summary);
            }
            catch (TimeoutException ex)
            {
                return Results.Problem(
                    title: "Target database timeout",
                    detail: BuildSafeErrorDetail(ex),
                    statusCode: StatusCodes.Status504GatewayTimeout);
            }
            catch (DbException ex)
            {
                return Results.Problem(
                    title: "Target database error",
                    detail: BuildSafeErrorDetail(ex),
                    statusCode: StatusCodes.Status422UnprocessableEntity);
            }
            catch (Exception ex) when (ex is ArgumentException or MissingTargetConnectionException or InvalidOperationException or NotSupportedException)
            {
                return Results.Problem(
                    title: "Invalid scan request",
                    detail: BuildSafeErrorDetail(ex),
                    statusCode: StatusCodes.Status400BadRequest);
            }
        })
        .WithName("RunScan")
        .Produces<ScanRunSummary>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status422UnprocessableEntity)
        .ProducesProblem(StatusCodes.Status504GatewayTimeout);

        group.MapPost("/runs/{runId:guid}/issues/{issueId:guid}/preview", async (
            Guid runId,
            Guid issueId,
            HttpContext httpContext,
            EphemeralReadThroughService previewService,
            CancellationToken ct) =>
        {
            httpContext.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
            httpContext.Response.Headers.Pragma = "no-cache";

            PreviewIssueHttpRequest? body = null;
            var readResult = await httpContext.Request.BodyReader.ReadAsync(ct);
            var hasBodyBytes = !readResult.Buffer.IsEmpty;
            httpContext.Request.BodyReader.AdvanceTo(readResult.Buffer.Start);

            if (hasBodyBytes)
            {
                if (!httpContext.Request.HasJsonContentType())
                {
                    return Results.Problem(
                        title: "Unsupported Media Type",
                        detail: "Preview request body must use application/json when provided.",
                        statusCode: StatusCodes.Status415UnsupportedMediaType);
                }

                try
                {
                    body = await httpContext.Request.ReadFromJsonAsync<PreviewIssueHttpRequest>(ct);
                }
                catch (JsonException)
                {
                    return Results.Problem(
                        title: "Invalid preview request",
                        detail: "Preview request body is not valid JSON.",
                        statusCode: StatusCodes.Status400BadRequest);
                }
            }

            var headerConnection = httpContext.Request.Headers[ConnectionStringResolver.TargetConnectionHeaderName]
                .FirstOrDefault();

            try
            {
                var result = await previewService.PreviewAsync(
                    new IssuePreviewRequest(
                        runId,
                        issueId,
                        headerConnection,
                        body?.ConnectionEnvVar,
                        body?.Unmask ?? false),
                    ct);

                return Results.Ok(result);
            }
            catch (LivePreviewDisabledException ex)
            {
                return Results.Problem(
                    title: "Live preview disabled",
                    detail: SensitiveValueScrubber.Scrub(ex.Message),
                    statusCode: StatusCodes.Status403Forbidden);
            }
            catch (IssueNotFoundException ex)
            {
                return Results.Problem(
                    title: "Issue not found",
                    detail: SensitiveValueScrubber.Scrub(ex.Message),
                    statusCode: StatusCodes.Status404NotFound);
            }
            catch (TimeoutException ex)
            {
                return Results.Problem(
                    title: "Target database timeout",
                    detail: BuildSafeErrorDetail(ex),
                    statusCode: StatusCodes.Status504GatewayTimeout);
            }
            catch (DbException ex)
            {
                return Results.Problem(
                    title: "Target database error",
                    detail: BuildSafeErrorDetail(ex),
                    statusCode: StatusCodes.Status422UnprocessableEntity);
            }
            catch (Exception ex) when (ex is ArgumentException or MissingTargetConnectionException or InvalidOperationException or NotSupportedException)
            {
                return Results.Problem(
                    title: "Invalid preview request",
                    detail: BuildSafeErrorDetail(ex),
                    statusCode: StatusCodes.Status400BadRequest);
            }
        })
        .WithName("PreviewIssue")
        .Produces<IssuePreviewResult>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status403Forbidden)
        .ProducesProblem(StatusCodes.Status404NotFound)
        .ProducesProblem(StatusCodes.Status415UnsupportedMediaType)
        .ProducesProblem(StatusCodes.Status422UnprocessableEntity)
        .ProducesProblem(StatusCodes.Status504GatewayTimeout);

        return endpoints;
    }

    private static string BuildSafeErrorDetail(Exception ex)
    {
        if (ex is ArgumentException && IsConnectionStringParsingException(ex))
        {
            return "The target database connection string is malformed or contains an unsupported option.";
        }

        return SensitiveValueScrubber.Scrub(ex.Message);
    }

    private static bool IsConnectionStringParsingException(Exception ex)
    {
        var declaringType = ex.TargetSite?.DeclaringType;
        if (declaringType is not null)
        {
            if (typeof(DbConnectionStringBuilder).IsAssignableFrom(declaringType))
            {
                return true;
            }

            var ns = declaringType.Namespace;
            if (!string.IsNullOrEmpty(ns)
                && (ns.StartsWith("Npgsql", StringComparison.Ordinal)
                    || ns.StartsWith("Microsoft.Data.Sqlite", StringComparison.Ordinal)))
            {
                return true;
            }
        }

        var message = ex.Message;
        return message.Contains("Keyword not supported", StringComparison.OrdinalIgnoreCase)
            || message.Contains("initialization string", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Couldn't set", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Invalid value for key", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Format of the initialization", StringComparison.OrdinalIgnoreCase);
    }
}

public sealed record RunScanHttpRequest(
    string? Name,
    [property: JsonConverter(typeof(DatabaseDialectJsonConverter))] DatabaseDialect Dialect,
    string? ConnectionEnvVar,
    string? SchemaName,
    string TableName,
    string PrimaryKeyColumn,
    bool IsPrimaryKeyPii = false,
    IReadOnlyList<string>? NotNullColumns = null,
    IReadOnlyList<string>? UniqueColumns = null);

public sealed record PreviewIssueHttpRequest(
    string? ConnectionEnvVar = null,
    bool Unmask = false);
