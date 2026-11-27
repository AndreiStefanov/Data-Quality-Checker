using DataQualityChecker.Application.Orchestration;
using DataQualityChecker.Application.Preview;
using DataQualityChecker.Application.Security;
using DataQualityChecker.Domain.Enums;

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
            catch (Exception ex) when (ex is ArgumentException or MissingTargetConnectionException or InvalidOperationException or NotSupportedException)
            {
                return Results.Problem(
                    title: "Invalid scan request",
                    detail: ex.Message,
                    statusCode: StatusCodes.Status400BadRequest);
            }
        })
        .WithName("RunScan")
        .Produces<ScanRunSummary>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status400BadRequest);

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
            if (httpContext.Request.ContentLength is > 0)
            {
                if (!httpContext.Request.HasJsonContentType())
                {
                    return Results.Problem(
                        title: "Unsupported Media Type",
                        detail: "Preview request body must use application/json when provided.",
                        statusCode: StatusCodes.Status415UnsupportedMediaType);
                }

                body = await httpContext.Request.ReadFromJsonAsync<PreviewIssueHttpRequest>(ct);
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
                    detail: ex.Message,
                    statusCode: StatusCodes.Status403Forbidden);
            }
            catch (IssueNotFoundException ex)
            {
                return Results.Problem(
                    title: "Issue not found",
                    detail: ex.Message,
                    statusCode: StatusCodes.Status404NotFound);
            }
            catch (Exception ex) when (ex is ArgumentException or MissingTargetConnectionException or InvalidOperationException or NotSupportedException)
            {
                return Results.Problem(
                    title: "Invalid preview request",
                    detail: ex.Message,
                    statusCode: StatusCodes.Status400BadRequest);
            }
        })
        .WithName("PreviewIssue")
        .Produces<IssuePreviewResult>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status403Forbidden)
        .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }
}

public sealed record RunScanHttpRequest(
    string? Name,
    DatabaseDialect Dialect,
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
