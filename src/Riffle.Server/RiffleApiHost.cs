using Riffle.Core;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Riffle.Classifiers;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Engine.Remediation;
using Riffle.Core.Security;
using Riffle.Core.Serialization;
using Riffle.Engine;

namespace Riffle.Server;

/// <summary>
/// 100% Native AOT Minimal API host for Riffle DSPM (WebApplication.CreateSlimBuilder +
/// explicit RiffleJsonContext source-generated serialisation, zero reflection).
/// </summary>
public static partial class RiffleApiHost
{
    public const string ProductVersion = "0.1.0";

    public static WebApplication BuildApp(
        RiffleEngine engine,
        RiffleServerOptions options,
        string[]? args = null)
    {
        options.ValidateSecurityGuard();

        var builder = WebApplication.CreateSlimBuilder(args ?? []);
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(static c =>
        {
            c.SingleLine = true;
            c.TimestampFormat = "yyyy-MM-dd HH:mm:ss zzz ";
        });

        // Otherwise every request writes several lines, and a real problem is lost among them.
        builder.Logging.AddFilter("Microsoft", LogLevel.Warning);

        // Program says in a sentence why Riffle could not start, and this would add the whole stack.
        builder.Logging.AddFilter("Microsoft.Extensions.Hosting.Internal.Host", LogLevel.None);

        builder.WebHost.UseUrls($"http://{options.Host}:{options.Port}");
        var maxBodyBytes = Math.Clamp(options.MaxRequestBodyBytes, 4 * 1024, 10L * 1024 * 1024);
        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = maxBodyBytes);

        builder.Services.AddHostedService(sp => new RiffleScanScheduler(
            engine, options.ScanIntervalMinutes >= 5 ? TimeSpan.FromMinutes(options.ScanIntervalMinutes) : null, sp.GetRequiredService<ILogger<RiffleScanScheduler>>()));

        var app = builder.Build();
        var startedAtUtc = DateTimeOffset.UtcNow;
        var openApi = new Lazy<(string Json, string ETag)>(static () =>
        {
            var json = OpenApiSpecBuilder.BuildJson(ProductVersion);
            return (json, $"\"{SecurityHelpers.Sha256Hex(json)[..24]}\"");
        });
        var alignr = new AlignrEmbeddingAdapter(engine);
        var hasAdminKey = !string.IsNullOrWhiteSpace(options.ApiKey);
        var hasReadOnlyKey = !string.IsNullOrWhiteSpace(options.ReadOnlyApiKey);
        var authEnabled = hasAdminKey || hasReadOnlyKey;
        var rateLimiter = options.RateLimitRequestsPerMinute > 0
            ? new FixedWindowRateLimiter(options.RateLimitRequestsPerMinute, TimeSpan.FromMinutes(1))
            : null;
        var sessions = new ConsoleSessions(TimeProvider.System);
        var signInLimiter = new FixedWindowRateLimiter(10, TimeSpan.FromMinutes(1));
        var allowedHosts = options.AllowedHosts ?? [];
        var webDistCanonical = options.WebDistPath is not null && Directory.Exists(options.WebDistPath)
            ? Path.GetFullPath(options.WebDistPath)
            : null;

        string? RoleForKey(string? key) =>
            key is null ? null
            : hasAdminKey && SecurityHelpers.ConstantTimeEquals(key, options.ApiKey!) ? ConsoleSessions.AdminRole
            : hasReadOnlyKey && SecurityHelpers.ConstantTimeEquals(key, options.ReadOnlyApiKey!) ? ConsoleSessions.ReadOnlyRole
            : null;

        // 1. Security headers, API key authentication, body size guard, and compute rate limiting
        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
            ctx.Response.Headers["Content-Security-Policy"] =
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

            var path = ctx.Request.Path.Value ?? string.Empty;
            if (BrowserRequestGuard.Refuse(ctx.Request, authEnabled, allowedHosts) is { } refusal)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status403Forbidden, refusal);
                return;
            }

            // Falling back to another workspace would show or change the wrong organisation's data.
            if (path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase) &&
                RequestedWorkspace(ctx) is { } workspace && !WorkspaceIdRegex().IsMatch(workspace))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "That workspace name is not valid. Use letters, numbers, hyphens and underscores, up to 64 characters.");
                return;
            }

            if (authEnabled &&
                path.StartsWith("/api/v1/", StringComparison.OrdinalIgnoreCase) &&
                !path.Equals("/api/v1/health", StringComparison.OrdinalIgnoreCase) &&
                !path.Equals("/api/v1/session", StringComparison.OrdinalIgnoreCase))
            {
                var role = RoleForKey(ExtractApiKey(ctx.Request)) ?? sessions.RoleOf(ctx.Request.Cookies[ConsoleSessions.CookieName]);
                var isAdmin = role == ConsoleSessions.AdminRole;
                var isReadOnly = role == ConsoleSessions.ReadOnlyRole;

                if (!isAdmin && !isReadOnly)
                {
                    await WriteJsonAsync(ctx, StatusCodes.Status401Unauthorized, new ErrorResponse("Authentication required. Supply Authorization: Bearer <RIFFLE_API_KEY> or X-API-Key."), RiffleJsonContext.Default.ErrorResponse);
                    return;
                }

                if (isReadOnly && !IsReadOnlyAllowedRequest(ctx.Request.Method, path))
                {
                    var ws = ResolveWorkspace(ctx);
                    engine.RecordAuditEvent(
                        "auth.forbidden_readonly_key",
                        $"Refused {ctx.Request.Method} {path}, because the key can only view.",
                        path,
                        ResolveActor(ctx),
                        ws);
                    await WriteJsonAsync(ctx, StatusCodes.Status403Forbidden, new ErrorResponse("This key can only view. Use the key that can make changes."), RiffleJsonContext.Default.ErrorResponse);
                    return;
                }
            }

            // An assessor pack from a large organisation is far bigger than anything else that is sent here.
            var bodyLimit = maxBodyBytes;
            if (path is "/api/v1/alignr/assessor-pack/verify" or "/api/v1/reports/verify-signature")
            {
                bodyLimit = MaxEvidenceBytes;
                if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } allowed) allowed.MaxRequestBodySize = bodyLimit;
            }

            if (ctx.Request.ContentLength is long cl && cl > bodyLimit)
            {
                ctx.Response.Headers.Connection = "close";
                await WriteErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, $"That is too large. The limit is {bodyLimit / 1024:N0} KB.");
                return;
            }

            if (rateLimiter is not null &&
                HttpMethods.IsPost(ctx.Request.Method) &&
                IsRateLimitedPath(path))
            {
                var clientKey = ctx.Connection.RemoteIpAddress?.ToString() ?? "local";
                if (!rateLimiter.TryAcquire(clientKey, out var retryAfterSeconds))
                {
                    ctx.Response.Headers["Retry-After"] = retryAfterSeconds.ToString();
                    await WriteErrorAsync(ctx, StatusCodes.Status429TooManyRequests, $"Too many requests. Try again in {Words.Count(retryAfterSeconds, "second")}.");
                    return;
                }
            }

            try
            {
                await next();
            }
            catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
            {
                if (!ctx.Response.HasStarted)
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, $"That is too large. The limit is {bodyLimit / 1024:N0} KB.");
                }
            }
        });

        // 2. Health, System Diagnostics & OpenAPI 3.1 Specification
        app.MapGet("/api/v1/health", async ctx =>
        {
            var payload = new HealthResponse(
                Status: "ok",
                Product: "Riffle",
                Version: ProductVersion,
                Runtime: RuntimeInformation.FrameworkDescription,
                Sovereignty: new SovereigntyPosture(true, false, false, options.DataResidency),
                AuthEnabled: authEnabled,
                Timestamp: DateTimeOffset.UtcNow.ToString("O"));
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, payload, RiffleJsonContext.Default.HealthResponse);
        });

        // Sign-in for the web console. Scripts and integrations keep sending the API key directly.
        app.MapGet("/api/v1/session", async ctx =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var role = authEnabled ? sessions.RoleOf(ctx.Request.Cookies[ConsoleSessions.CookieName]) : ConsoleSessions.AdminRole;
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new SessionResponse(authEnabled, role), RiffleJsonContext.Default.SessionResponse);
        });

        app.MapPost("/api/v1/session", async ctx =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!signInLimiter.TryAcquire(ctx.Connection.RemoteIpAddress?.ToString() ?? "local", out var retryAfter))
            {
                ctx.Response.Headers["Retry-After"] = retryAfter.ToString();
                await WriteErrorAsync(ctx, StatusCodes.Status429TooManyRequests, $"Too many attempts. Try again in {retryAfter} seconds.");
                return;
            }

            var role = RoleForKey((await ReadJsonAsync(ctx, RiffleJsonContext.Default.SignInRequest))?.ApiKey?.Trim());
            if (role is null)
            {
                engine.RecordAuditEvent("auth.sign_in_failed", "A console sign-in was refused because the key was not recognised.", null, "console", "default");
                await WriteErrorAsync(ctx, StatusCodes.Status401Unauthorized, "That key was not recognised.");
                return;
            }

            ctx.Response.Cookies.Append(ConsoleSessions.CookieName, sessions.Create(role), new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Strict,
                Secure = ctx.Request.IsHttps || string.Equals(ctx.Request.Headers["X-Forwarded-Proto"].FirstOrDefault(), "https", StringComparison.OrdinalIgnoreCase),
                Path = "/",
                MaxAge = ConsoleSessions.Lifetime,
            });
            engine.RecordAuditEvent("auth.signed_in", $"Signed in to the console with the {role} role.", null, "console", "default");
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new SessionResponse(authEnabled, role), RiffleJsonContext.Default.SessionResponse);
        });

        app.MapDelete("/api/v1/session", async ctx =>
        {
            sessions.End(ctx.Request.Cookies[ConsoleSessions.CookieName]);
            ctx.Response.Cookies.Delete(ConsoleSessions.CookieName);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new SessionResponse(authEnabled, null), RiffleJsonContext.Default.SessionResponse);
        });

        app.MapGet("/api/v1/openapi.json", async ctx =>
        {
            var (openApiJson, etag) = openApi.Value;
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            ctx.Response.ContentType = "application/json; charset=utf-8";
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            await ctx.Response.WriteAsync(openApiJson, Encoding.UTF8, ctx.RequestAborted);
        });

        (DateTimeOffset At, bool Ok)? integrity = null;
        app.MapGet("/api/v1/system/diagnostics", async ctx =>
        {
            long? dbSizeBytes = null;
            long? walBytes = null;
            var storageEngine = options.DbPath == ":memory:" ? "In-Memory" : "SQLite WAL";
            if (!string.IsNullOrWhiteSpace(options.DbPath) &&
                !options.DbPath.Equals(":memory:", StringComparison.OrdinalIgnoreCase) &&
                File.Exists(options.DbPath))
            {
                var total = new FileInfo(options.DbPath).Length;
                var walPath = options.DbPath + "-wal";
                var walLen = File.Exists(walPath) ? new FileInfo(walPath).Length : 0L;
                walBytes = walLen;
                dbSizeBytes = total + walLen;
            }

            // Checking a large database takes a while, and the console asks each time it loads.
            if (engine.Store is Riffle.Engine.Store.SqliteRiffleStore checkedStore && (integrity is not { } last || DateTimeOffset.UtcNow - last.At > TimeSpan.FromMinutes(10))) integrity = (DateTimeOffset.UtcNow, checkedStore.CheckIntegrity());
            var integrityOk = integrity?.Ok ?? true;

            var proc = Process.GetCurrentProcess();
            var workingSetMiB = Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 2);
            var uptimeSec = Math.Max(0, (long)(DateTimeOffset.UtcNow - startedAtUtc).TotalSeconds);

            var diag = new SystemDiagnosticsResponse(
                Product: "Riffle",
                Version: ProductVersion,
                Runtime: RuntimeInformation.FrameworkDescription,
                OsArchitecture: $"{RuntimeInformation.OSDescription} ({RuntimeInformation.ProcessArchitecture})",
                NativeAotCompiled: !RuntimeFeature.IsDynamicCodeSupported,
                UptimeSeconds: uptimeSec,
                WorkingSetMiB: workingSetMiB,
                StorageEngine: storageEngine,
                DatabaseSizeBytes: dbSizeBytes,
                WorkspacesCount: engine.Store.ListWorkspaces().Count,
                RegisteredConnectors: engine.RegisteredConnectors,
                ComplianceControlsCount: ComplianceCatalogue.Controls.Count,
                AuthEnabled: authEnabled,
                MaxRequestBodyBytes: maxBodyBytes,
                RateLimitRequestsPerMinute: options.RateLimitRequestsPerMinute,
                ScheduledScanIntervalMinutes: options.ScanIntervalMinutes,
                Sovereignty: new SovereigntyPosture(true, false, false, options.DataResidency),
                Timestamp: DateTimeOffset.UtcNow.ToString("O"),
                ReadOnlyKeyEnabled: hasReadOnlyKey,
                SqliteIntegrityOk: integrityOk,
                SqliteWalBytes: walBytes);

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, diag, RiffleJsonContext.Default.SystemDiagnosticsResponse);
        });

        app.MapPost("/api/v1/system/wal-checkpoint", async ctx =>
        {
            var actor = ResolveActor(ctx);
            var storageEngine = options.DbPath == ":memory:" ? "In-Memory" : "SQLite WAL";
            int busy = 0, log = 0, checkpointed = 0;
            var integrityOk = true;
            if (engine.Store is Riffle.Engine.Store.SqliteRiffleStore sqliteStore)
            {
                (busy, log, checkpointed) = sqliteStore.CheckpointWal();
                integrityOk = sqliteStore.CheckIntegrity();
            }

            long? dbSizeAfter = null;
            long? walSizeAfter = null;
            if (!string.IsNullOrWhiteSpace(options.DbPath) &&
                !options.DbPath.Equals(":memory:", StringComparison.OrdinalIgnoreCase) &&
                File.Exists(options.DbPath))
            {
                var dbLen = new FileInfo(options.DbPath).Length;
                var walPath = options.DbPath + "-wal";
                var walLen = File.Exists(walPath) ? new FileInfo(walPath).Length : 0L;
                dbSizeAfter = dbLen + walLen;
                walSizeAfter = walLen;
            }

            engine.RecordAuditEvent(
                "system.wal_checkpoint",
                $"Tidied the database. {(integrityOk ? "It is intact." : "It is damaged. Restore a backup.")}",
                "sqlite-wal",
                actor,
                "default");

            var resp = new WalCheckpointResponse(
                Ok: busy == 0 && integrityOk,
                StorageEngine: storageEngine,
                BusyFrames: busy,
                LogFrames: log,
                CheckpointedFrames: checkpointed,
                DatabaseSizeBytesAfter: dbSizeAfter,
                WalBytesAfter: walSizeAfter,
                IntegrityOk: integrityOk,
                Timestamp: DateTimeOffset.UtcNow.ToString("O"));

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, resp, RiffleJsonContext.Default.WalCheckpointResponse);
        });

        app.MapGet("/api/v1/scheduler/status", async ctx =>
        {
            var status = engine.GetSchedulerStatus(options.ScanIntervalMinutes);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, status, RiffleJsonContext.Default.SchedulerStatusResponse);
        });

        // 3. Workspaces, Dashboard & Demo Bootstrap
        app.MapGet("/api/v1/workspaces", async ctx =>
        {
            var resp = engine.ListWorkspaceOverviews();
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, resp, RiffleJsonContext.Default.WorkspacesListResponse);
        });

        app.MapGet("/api/v1/fleet/summary", async ctx =>
        {
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            if (format is not ("json" or "csv"))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use json or csv.");
                return;
            }

            var wsList = engine.Store.ListWorkspaces();
            var sigSb = new StringBuilder(256);
            sigSb.Append("fleet-summary|").Append(format).Append('|');
            foreach (var ws in wsList.OrderBy(static w => w, StringComparer.Ordinal))
            {
                sigSb.Append(ComputeWorkspaceETag(engine, ws, "f")).Append('|');
            }

            var etag = $"\"{SecurityHelpers.Sha256Hex(sigSb.ToString())[..24]}\"";
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";

            var fleet = engine.GetFleetExecutiveSummary(options.OrganisationName);
            if (format == "csv")
            {
                var inline = string.Equals(ctx.Request.Query["inline"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
                var csv = Spreadsheets.Workspaces(fleet);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-fleet-summary.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, fleet, RiffleJsonContext.Default.FleetExecutiveSummaryResponse);
        });

        app.MapGet("/api/v1/fleet/irap-summary", async ctx =>
        {
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            if (format is not ("json" or "csv"))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use json or csv.");
                return;
            }

            var wsList = engine.Store.ListWorkspaces();
            var sigSb = new StringBuilder(256);
            sigSb.Append("fleet-irap-summary|").Append(format).Append('|');
            foreach (var ws in wsList.OrderBy(static w => w, StringComparer.Ordinal))
            {
                sigSb.Append(ComputeWorkspaceETag(engine, ws, "irap")).Append('|');
            }

            var etag = $"\"{SecurityHelpers.Sha256Hex(sigSb.ToString())[..24]}\"";
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";

            var summary = engine.GetFleetIrapSummary(options.OrganisationName);
            if (format == "csv")
            {
                var inline = string.Equals(ctx.Request.Query["inline"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
                var csv = Spreadsheets.WorkspacesIrap(summary);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-fleet-irap-summary.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, summary, RiffleJsonContext.Default.FleetIrapSummaryResponse);
        });

        app.MapGet("/api/v1/fleet/residency-summary", async ctx =>
        {
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            if (format is not ("json" or "csv"))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use json or csv.");
                return;
            }

            var wsList = engine.Store.ListWorkspaces();
            var sigSb = new StringBuilder(256);
            sigSb.Append("fleet-residency-summary|").Append(format).Append('|');
            foreach (var ws in wsList.OrderBy(static w => w, StringComparer.Ordinal))
            {
                sigSb.Append(ComputeWorkspaceETag(engine, ws, "res")).Append('|');
            }

            var etag = $"\"{SecurityHelpers.Sha256Hex(sigSb.ToString())[..24]}\"";
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";

            var summary = engine.GetFleetResidencySummary(options.OrganisationName);
            if (format == "csv")
            {
                var inline = string.Equals(ctx.Request.Query["inline"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
                var csv = Spreadsheets.WorkspacesLocation(summary);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-fleet-residency-summary.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, summary, RiffleJsonContext.Default.FleetResidencySummaryResponse);
        });

        app.MapDelete("/api/v1/workspaces/{id}", async (HttpContext ctx, string id) =>
        {
            var actor = ResolveActor(ctx);
            try
            {
                var result = engine.PurgeWorkspace(id, actor);
                if (!result.Purged)
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no workspace '{result.WorkspaceId}'.");
                    return;
                }

                await WriteJsonAsync(ctx, StatusCodes.Status200OK, result, RiffleJsonContext.Default.WorkspacePurgeResponse);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
            catch (WorkspaceScanInProgressException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status409Conflict, ex.Message);
            }
        });

        app.MapGet("/api/v1/workspace/config-bundle", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var download = string.Equals(ctx.Request.Query["download"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
            var bundle = engine.ExportWorkspaceConfigBundle(ws, actor);
            var json = JsonSerializer.Serialize(bundle, RifflePrettyJsonContext.Default.WorkspaceConfigBundle);
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            ctx.Response.ContentType = "application/json; charset=utf-8";
            if (download)
            {
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-config-{ws}.json\"";
            }
            await ctx.Response.WriteAsync(json, Encoding.UTF8, ctx.RequestAborted);
        });

        app.MapPost("/api/v1/workspace/config-bundle", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var bundle = await ReadJsonAsync(ctx, RiffleJsonContext.Default.WorkspaceConfigBundle);
            if (bundle is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            try
            {
                var result = engine.ImportWorkspaceConfigBundle(bundle, ws, actor);
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, result, RiffleJsonContext.Default.WorkspaceConfigImportResult);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapGet("/api/v1/dashboard", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var summary = engine.GetDashboardSummary(ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, summary, RiffleJsonContext.Default.DashboardSummary);
        });

        app.MapGet("/api/v1/analytics/posture", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, "analytics-posture");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var analytics = engine.GetPostureAnalytics(ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, analytics, RiffleJsonContext.Default.PostureAnalyticsResponse);
        });

        app.MapGet("/api/v1/analytics/trends", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var limitRaw = ctx.Request.Query["limit"].FirstOrDefault();
            var limit = int.TryParse(limitRaw, out var parsed) ? Math.Clamp(parsed, 1, 100) : 50;
            var etag = ComputeWorkspaceETag(engine, ws, $"analytics-trends:{limit}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var trends = engine.GetPostureTrends(ws, limit);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, trends, RiffleJsonContext.Default.PostureTrendsResponse);
        });

        app.MapPost("/api/v1/demo/bootstrap", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            try
            {
                var resp = await engine.BootstrapDemoTenancyAsync(options.DemoFixturesPath, ws, ctx.RequestAborted);
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, resp, RiffleJsonContext.Default.BootstrapResponse);
            }
            catch (WorkspaceScanInProgressException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status409Conflict, ex.Message);
            }
        });

        // 4. Data Sources CRUD & Read-Only Connection Test
        app.MapGet("/api/v1/sources", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var sources = engine.ListSources(ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new SourcesListResponse(sources), RiffleJsonContext.Default.SourcesListResponse);
        });

        app.MapPost("/api/v1/sources", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.CreateSourceRequest);
            if (req is null || string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.ConnectorType))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "A source needs a name, a connectorType and settings.");
                return;
            }

            try
            {
                var created = engine.CreateSource(req, ws, ResolveActor(ctx));
                await WriteJsonAsync(ctx, StatusCodes.Status201Created, created, RiffleJsonContext.Default.DataSourceConfig);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapPatch("/api/v1/sources/{id}", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.UpdateSourceRequest);
            if (req is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            DataSourceConfig? updated;
            try
            {
                updated = engine.UpdateSource(id, req, ws, ResolveActor(ctx));
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
                return;
            }

            if (updated is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no source '{id}'.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, updated, RiffleJsonContext.Default.DataSourceConfig);
        });

        app.MapDelete("/api/v1/sources/{id}", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var deleted = engine.DeleteSource(id, ws, ResolveActor(ctx));
            if (!deleted)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no source '{id}'.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new DeleteResponse(true), RiffleJsonContext.Default.DeleteResponse);
        });

        app.MapPost("/api/v1/sources/{id}/test", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            try
            {
                var res = await engine.TestSourceAsync(id, ws, ctx.RequestAborted, ResolveActor(ctx));
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, res, RiffleJsonContext.Default.ConnectorTestResult);
            }
            catch (KeyNotFoundException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, ex.Message);
            }
        });

        // 5. Scans
        app.MapGet("/api/v1/scans", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var scans = engine.Store.ListScans(ws, 25);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new ScansListResponse(scans), RiffleJsonContext.Default.ScansListResponse);
        });

        app.MapGet("/api/v1/scans/{id}/diff", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var against = ctx.Request.Query["against"].FirstOrDefault();
            var diff = engine.GetScanDiff(id, ws, against);
            if (diff is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finished scan '{id}'.");
                return;
            }

            var listed = AskLimit(ctx);
            diff = diff with { NewSensitiveAssets = First(diff.NewSensitiveAssets, listed), RemovedSensitiveAssets = First(diff.RemovedSensitiveAssets, listed), ExposureChanges = First(diff.ExposureChanges, listed) };
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, diff, RiffleJsonContext.Default.ScanDiffReport);
        });

        // 5b. Workspace Scan Policy (Custom Rules, Exclusions, Stale Threshold)
        app.MapGet("/api/v1/policy", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var policy = engine.GetPolicy(ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, policy, RiffleJsonContext.Default.WorkspaceScanPolicy);
        });

        app.MapPut("/api/v1/policy", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var incoming = await ReadJsonAsync(ctx, RiffleJsonContext.Default.WorkspaceScanPolicy);
            if (incoming is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            try
            {
                var saved = engine.SavePolicy(incoming, ws, ResolveActor(ctx));
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, saved, RiffleJsonContext.Default.WorkspaceScanPolicy);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapGet("/api/v1/policy/presets", async ctx =>
        {
            var presets = RiffleEngine.GetPolicyPresets();
            const string etag = "\"policy-presets-v1-4\"";
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, presets, RiffleJsonContext.Default.PolicyPresetsResponse);
        });

        app.MapPost("/api/v1/policy/apply-preset", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.ApplyPolicyPresetRequest);
            if (req is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            try
            {
                var applied = engine.ApplyPolicyPreset(req, ws, actor);
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, applied, RiffleJsonContext.Default.ApplyPolicyPresetResponse);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapPost("/api/v1/policy/dry-run", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var incoming = await ReadJsonAsync(ctx, RiffleJsonContext.Default.WorkspaceScanPolicy);
            if (incoming is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            try
            {
                var result = engine.SimulatePolicyDryRun(incoming, ws);
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, result, RiffleJsonContext.Default.PolicyDryRunResult);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapPost("/api/v1/policy/webhook/test", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var res = await engine.TestAlertWebhookAsync(ws, actor, ctx.RequestAborted);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, res, RiffleJsonContext.Default.WebhookDispatchResult);
        });

        app.MapPost("/api/v1/scans", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            TriggerScanRequest? req = null;
            if (ctx.Request.ContentLength is > 0)
            {
                req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.TriggerScanRequest);
            }

            // A scan belongs to the server, not to the connection that asked for it. Closing a tab or a
            // proxy timeout must not stop it, so it ends only when cancelled or when Riffle shuts down.
            var stopping = app.Lifetime.ApplicationStopping;
            if (string.Equals(ctx.Request.Query["wait"].FirstOrDefault(), "false", StringComparison.OrdinalIgnoreCase))
            {
                if (engine.IsScanRunning(ws))
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status409Conflict, "A scan of this workspace is already running.");
                    return;
                }

                if (!engine.ListSources(ws).Any(s => s.Enabled && (req?.SourceIds is not { Count: > 0 } ids || ids.Contains(s.Id))))
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "There is nothing to scan. Add a source, or switch one on.");
                    return;
                }

                var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Riffle.Scans");
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await engine.RunScanAsync(req, ws, stopping);
                    }
                    catch (Exception ex)
                    {
                        // The engine has already recorded the outcome on the scan and in the audit log.
                        logger.LogWarning("Scan for workspace '{Workspace}' did not finish: {Reason}", ws, ex.Message);
                    }
                }, CancellationToken.None);
                await WriteJsonAsync(ctx, StatusCodes.Status202Accepted, new ScanProgressResponse(ws, Running: true, Phase: "listing"), RiffleJsonContext.Default.ScanProgressResponse);
                return;
            }

            try
            {
                var result = await engine.RunScanAsync(req, ws, stopping);
                var payload = new TriggerScanResponse(
                    result.Scan,
                    result.Scan.AssetsScanned,
                    result.Findings.Count,
                    result.Compliance.OverallReadinessScore);
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, payload, RiffleJsonContext.Default.TriggerScanResponse);
            }
            catch (WorkspaceScanInProgressException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status409Conflict, ex.Message);
            }
            catch (OperationCanceledException)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status409Conflict, "The scan was cancelled before it finished.");
            }
            catch (ScanSourcesUnavailableException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status502BadGateway, ex.Message);
            }
            catch (InvalidOperationException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapGet("/api/v1/scans/progress", async ctx =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, engine.GetScanProgress(ResolveWorkspace(ctx)), RiffleJsonContext.Default.ScanProgressResponse);
        });

        app.MapPost("/api/v1/scans/cancel", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            if (!engine.CancelScan(ws, ResolveActor(ctx)))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, "No scan is running.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status202Accepted, engine.GetScanProgress(ws), RiffleJsonContext.Default.ScanProgressResponse);
        });

        app.MapPost("/api/v1/scans/prune", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            PruneScansRequest? req = null;
            if (ctx.Request.ContentLength is > 0)
            {
                req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.PruneScansRequest);
                if (req is null)
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                    return;
                }
            }

            try
            {
                var res = engine.PruneScanHistory(req?.RetainLastN, ws, actor);
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, res, RiffleJsonContext.Default.PruneScansResponse);
            }
            catch (WorkspaceScanInProgressException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status409Conflict, ex.Message);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        // 6. Findings & Triage
        app.MapGet("/api/v1/findings", async ctx =>
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, engine.SearchFindings(ReadFindingQuery(ctx), ResolveWorkspace(ctx)), RiffleJsonContext.Default.FindingsListResponse));

        app.MapGet("/api/v1/findings/ids", async ctx =>
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, engine.MatchingFindingIds(ReadFindingQuery(ctx), ResolveWorkspace(ctx)), RiffleJsonContext.Default.FindingIdsResponse));

        app.MapGet("/api/v1/findings/{id}", async (HttpContext ctx, string id) =>
        {
            if (engine.GetFindingDetail(id, ResolveWorkspace(ctx)) is { } detail) await WriteJsonAsync(ctx, StatusCodes.Status200OK, detail, RiffleJsonContext.Default.FindingDetailResponse);
            else await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finding '{id}'.");
        });

        app.MapGet("/api/v1/findings/sla-breaches", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var dueWithinRaw = ctx.Request.Query["dueWithinDays"].FirstOrDefault();
            var dueWithin = int.TryParse(dueWithinRaw, out var d) ? Math.Clamp(d, 1, 30) : FindingSlaPolicy.DueSoonDays;
            var connFilter = ctx.Request.Query["connectorType"].FirstOrDefault();
            var listed = AskLimit(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, $"sla-breaches:{dueWithin}:{connFilter}:{listed}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";

            var digest = engine.GetSlaEscalationDigest(ws, dueWithin, connFilter);
            digest = digest with { BreachedFindings = First(digest.BreachedFindings, listed), DueSoonFindings = First(digest.DueSoonFindings, listed) };
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, digest, RiffleJsonContext.Default.FindingSlaEscalationDigestResponse);
        });

        app.MapPost("/api/v1/findings/bulk-triage", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.BulkTriageRequest);
            if (req is null || req.FindingIds.Count == 0 || string.IsNullOrWhiteSpace(req.Status))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "Say which findings to change, in 'findingIds', and their 'status'.");
                return;
            }

            try
            {
                var resp = engine.BulkTriageFindings(req, ws, ResolveActor(ctx));
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, resp, RiffleJsonContext.Default.BulkTriageResponse);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapPatch("/api/v1/findings/{id}", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.UpdateFindingRequest);
            if (req is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            try
            {
                var updated = engine.UpdateFinding(id, req, ws, ResolveActor(ctx));
                if (updated is null)
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finding '{id}'.");
                    return;
                }

                await WriteJsonAsync(ctx, StatusCodes.Status200OK, updated, RiffleJsonContext.Default.FindingRecord);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapGet("/api/v1/findings/{id}/remediation", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var playbook = engine.GetRemediationPlaybook(id, ws);
            if (playbook is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finding '{id}'.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, playbook, RiffleJsonContext.Default.RemediationPlaybook);
        });

        app.MapGet("/api/v1/findings/{id}/ticket-draft", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var format = ctx.Request.Query["format"].FirstOrDefault() ?? "jira";
            try
            {
                var draft = engine.GetFindingTicketDraft(id, format, ws);
                if (draft is null)
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finding '{id}'.");
                    return;
                }

                await WriteJsonAsync(ctx, StatusCodes.Status200OK, draft, RiffleJsonContext.Default.FindingTicketDraftResponse);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        app.MapGet("/api/v1/remediation/plan", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            var sevFilter = ctx.Request.Query["severity"].FirstOrDefault();
            var connFilter = ctx.Request.Query["connectorType"].FirstOrDefault();
            var inline = string.Equals(ctx.Request.Query["inline"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);

            var listed = AskLimit(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, $"remediation-plan:{format}:{sevFilter}:{connFilter}:{listed}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";

            var plan = engine.GetRemediationPlan(ws, options.OrganisationName, sevFilter, connFilter);
            if (format is "markdown" or "md")
            {
                var md = RemediationRunbook.RenderPlanMarkdown(plan);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/markdown; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-remediation-runbook-{ws}.md\"";
                await ctx.Response.WriteAsync(md, Encoding.UTF8, ctx.RequestAborted);
                return;
            }

            if (format != "json")
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use json or markdown.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, plan with { Actions = First(plan.Actions, listed) }, RiffleJsonContext.Default.RemediationPlanResponse);
        });

        app.MapGet("/api/v1/findings/{id}/history", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var history = engine.GetFindingHistory(id, ws);
            if (history is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finding '{id}'.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, history, RiffleJsonContext.Default.FindingHistoryResponse);
        });

        app.MapPost("/api/v1/findings/{id}/suppress", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.SuppressFindingRequest);
            if (req is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "The request is not the JSON Riffle expects.");
                return;
            }

            try
            {
                var result = engine.SuppressFinding(id, req, ws, actor);
                if (result is null)
                {
                    await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no finding '{id}'.");
                    return;
                }

                await WriteJsonAsync(ctx, StatusCodes.Status200OK, result, RiffleJsonContext.Default.SuppressFindingResponse);
            }
            catch (ArgumentException ex)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, ex.Message);
            }
        });

        // 7. Assets, Blast-Radius Graph & Compliance
        app.MapGet("/api/v1/assets", async ctx =>
        {
            var query = new AssetQuery(
                Ask(ctx, "search"), Ask(ctx, "connectorType"), AskFlag(ctx, "sensitiveOnly"), AskFlag(ctx, "orUnread"), AskFlag(ctx, "shadowOnly"), AskFlag(ctx, "exposedOnly"),
                Ask(ctx, "sortBy") ?? "riskScore", Ask(ctx, "sortDir") == "asc", AskNumber(ctx, "offset", 0, 0, int.MaxValue), AskLimit(ctx));
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, engine.SearchAssets(query, ResolveWorkspace(ctx)), RiffleJsonContext.Default.AssetsListResponse);
        });

        app.MapGet("/api/v1/assets/{id}", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var detail = engine.GetAssetDetail(id, ws);
            if (detail is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no item '{id}' in the latest scan.");
                return;
            }

            var listed = AskLimit(ctx);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, detail with { AccessPaths = First(detail.AccessPaths, listed), DuplicateSiblings = First(detail.DuplicateSiblings, listed) }, RiffleJsonContext.Default.AssetDetailResponse);
        });

        app.MapGet("/api/v1/assets/{id}/label-recommendation", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var rec = engine.GetAssetLabelRecommendation(id, ws);
            if (rec is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no item '{id}' in the latest scan.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, rec, RiffleJsonContext.Default.AssetLabelRecommendation);
        });

        app.MapGet("/api/v1/graph", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var graph = engine.GetGraph(ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, graph, RiffleJsonContext.Default.BlastRadiusGraph);
        });

        app.MapGet("/api/v1/graph/access", async ctx =>
        {
            var limit = int.TryParse(ctx.Request.Query["limit"].FirstOrDefault(), out var asked) ? Math.Clamp(asked, 1, 1_000) : 100;
            var found = engine.SearchAccess(ctx.Request.Query["q"].FirstOrDefault(), ctx.Request.Query["scope"].FirstOrDefault(), limit, ResolveWorkspace(ctx));
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, found, RiffleJsonContext.Default.AccessSearchResponse);
        });

        app.MapGet("/api/v1/graph/identities/{**id}", async (HttpContext ctx, string id) =>
        {
            var ws = ResolveWorkspace(ctx);
            var decoded = Uri.UnescapeDataString(id);
            var detail = engine.GetIdentityDetail(decoded, ws);
            if (detail is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, "No one with that ID can reach a sensitive item.");
                return;
            }

            var listed = AskLimit(ctx);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, detail with { Paths = First(detail.Paths, listed), LinkedFindings = First(detail.LinkedFindings, listed) }, RiffleJsonContext.Default.IdentityDetailResponse);
        });

        app.MapGet("/api/v1/graph/export", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "csv").ToLowerInvariant();
            var scope = ctx.Request.Query["scope"].FirstOrDefault();
            var connectorType = ctx.Request.Query["connectorType"].FirstOrDefault();

            if (format is not ("csv" or "json"))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use csv or json.");
                return;
            }

            var matrix = engine.GetEntitlementMatrix(ws, scope, connectorType);
            var scopeNote = string.IsNullOrWhiteSpace(scope) ? string.Empty : $", only {scope}";
            engine.RecordAuditEvent(
                "report.exported",
                $"Exported who can reach what as {format.ToUpperInvariant()}, {Words.Count(matrix.TotalEntitlements, "row")}{scopeNote}.",
                matrix.ScanId,
                actor,
                ws);

            if (format == "json")
            {
                var json = JsonSerializer.Serialize(matrix, RifflePrettyJsonContext.Default.EntitlementMatrixExport);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json; charset=utf-8";
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-entitlements-{ws}.json\"";
                await ctx.Response.WriteAsync(json, Encoding.UTF8, ctx.RequestAborted);
            }
            else
            {
                var csv = Spreadsheets.Access(matrix);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-entitlements-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
            }
        });

        app.MapGet("/api/v1/shadow/duplicates", async ctx =>
        {
            var query = new CopiesQuery(Ask(ctx, "search"), Ask(ctx, "connectorType"), AskFlag(ctx, "exposedOnly"), AskNumber(ctx, "offset", 0, 0, int.MaxValue), AskLimit(ctx));
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, engine.SearchCopies(query, ResolveWorkspace(ctx)), RiffleJsonContext.Default.CopiesListResponse);
        });

        app.MapGet("/api/v1/compliance", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var listed = AskLimit(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, $"compliance:{listed}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var summary = engine.GetComplianceSummary(ws);
            summary = summary with { Controls = summary.Controls.Select(c => c with { FindingIds = First(c.FindingIds, listed) }).ToList() };
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, summary, RiffleJsonContext.Default.ComplianceSummary);
        });

        app.MapGet("/api/v1/compliance/controls/{controlId}", async (HttpContext ctx, string controlId) =>
        {
            var ws = ResolveWorkspace(ctx);
            var listed = AskLimit(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, $"compliance-ctrl:{controlId.Trim().ToUpperInvariant()}:{listed}");
            if (TryRespondNotModified(ctx, etag)) return;
            var drilldown = engine.GetComplianceControlDrilldown(controlId, ws, listed);
            if (drilldown is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, $"There is no control '{controlId}'.");
                return;
            }
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, drilldown, RiffleJsonContext.Default.ComplianceControlDrilldownResponse);
        });

        app.MapGet("/api/v1/compliance/ndb-triage", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var orgName = ctx.Request.Query["org"].FirstOrDefault();
            var resolvedOrg = string.IsNullOrWhiteSpace(orgName) ? options.OrganisationName : orgName.Trim();
            var etag = ComputeWorkspaceETag(engine, ws, $"ndb-triage:{resolvedOrg}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var report = engine.GetNdbTriageReport(ws, resolvedOrg);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, report, RiffleJsonContext.Default.NdbTriageReport);
        });

        app.MapGet("/api/v1/compliance/labelling-audit", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var orgName = ctx.Request.Query["org"].FirstOrDefault();
            var resolvedOrg = string.IsNullOrWhiteSpace(orgName) ? options.OrganisationName : orgName.Trim();
            var connFilter = ctx.Request.Query["connectorType"].FirstOrDefault();
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            var listed = AskLimit(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, $"labelling-audit:{resolvedOrg}:{connFilter}:{format}:{listed}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var auditReport = engine.GetLabellingAudit(ws, resolvedOrg, connFilter);
            if (format == "csv")
            {
                var csv = Spreadsheets.Labels(auditReport);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-labelling-audit-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, auditReport with { MismatchedAssets = First(auditReport.MismatchedAssets, listed) }, RiffleJsonContext.Default.LabellingAuditResponse);
        });

        app.MapGet("/api/v1/compliance/residency-audit", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var orgName = ctx.Request.Query["org"].FirstOrDefault();
            var resolvedOrg = string.IsNullOrWhiteSpace(orgName) ? options.OrganisationName : orgName.Trim();
            var connFilter = ctx.Request.Query["connectorType"].FirstOrDefault();
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            var listed = AskLimit(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, $"residency-audit:{resolvedOrg}:{connFilter}:{format}:{listed}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var residency = engine.GetDataResidencyAudit(ws, resolvedOrg, connFilter);
            if (format == "csv")
            {
                var csv = Spreadsheets.HeldOverseas(residency);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-residency-audit-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, residency with { OffshoreAssets = First(residency.OffshoreAssets, listed) }, RiffleJsonContext.Default.DataResidencyAuditResponse);
        });

        app.MapGet("/api/v1/compliance/irap-readiness", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var orgName = ctx.Request.Query["org"].FirstOrDefault();
            var resolvedOrg = string.IsNullOrWhiteSpace(orgName) ? options.OrganisationName : orgName.Trim();
            var etag = ComputeWorkspaceETag(engine, ws, $"irap-readiness:{resolvedOrg}");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var irap = engine.GetIrapReadinessReport(ws, resolvedOrg);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, irap, RiffleJsonContext.Default.IrapReadinessReport);
        });

        app.MapGet("/api/v1/audit", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var limitRaw = ctx.Request.Query["limit"].FirstOrDefault();
            var limit = int.TryParse(limitRaw, out var parsed) ? Math.Clamp(parsed, 1, 500) : 100;
            var kind = ctx.Request.Query["kind"].FirstOrDefault();
            var audit = engine.GetAuditLog(ws, limit, string.IsNullOrWhiteSpace(kind) ? null : kind.Trim());
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, audit, RiffleJsonContext.Default.AuditLogResponse);
        });

        app.MapGet("/api/v1/audit/export", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "csv").ToLowerInvariant();
            var limitRaw = ctx.Request.Query["limit"].FirstOrDefault();
            var limit = int.TryParse(limitRaw, out var parsed) ? Math.Max(1, parsed) : int.MaxValue;

            if (format is not ("csv" or "json"))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use csv or json.");
                return;
            }

            engine.RecordAuditEvent("audit.exported", $"Exported the audit log as {format.ToUpperInvariant()}.", ws, actor, ws);
            var audit = engine.GetAuditLog(ws, limit);

            if (format == "json")
            {
                var json = JsonSerializer.Serialize(audit, RifflePrettyJsonContext.Default.AuditLogResponse);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json; charset=utf-8";
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-audit-{ws}.json\"";
                await ctx.Response.WriteAsync(json, Encoding.UTF8, ctx.RequestAborted);
            }
            else
            {
                var csv = Spreadsheets.AuditLog(audit);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-audit-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
            }
        });

        // 7b. Sovereign Prometheus / OpenMetrics Telemetry Endpoint (numeric counts only, zero PII/secrets)
        app.MapGet("/api/v1/metrics", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var dash = engine.GetDashboardSummary(ws);
            var compliance = engine.GetComplianceSummary(ws);
            var audit = engine.GetAuditLog(ws, 1);

            var sb = new StringBuilder(1024);
            sb.AppendLine("# HELP riffle_posture_score Posture score from 0 to 100. Higher is better.");
            sb.AppendLine("# TYPE riffle_posture_score gauge");
            sb.AppendLine($"riffle_posture_score{{workspace=\"{ws}\"}} {dash.PostureScore}");

            sb.AppendLine("# HELP riffle_compliance_readiness_percent Share of the chosen obligations with no issue found, from 0 to 100.");
            sb.AppendLine("# TYPE riffle_compliance_readiness_percent gauge");
            sb.AppendLine($"riffle_compliance_readiness_percent{{workspace=\"{ws}\"}} {compliance.OverallReadinessScore}");

            sb.AppendLine("# HELP riffle_sources_configured Sources that are set up.");
            sb.AppendLine("# TYPE riffle_sources_configured gauge");
            sb.AppendLine($"riffle_sources_configured{{workspace=\"{ws}\"}} {dash.SourcesConfigured}");

            sb.AppendLine("# HELP riffle_assets_scanned Items in the latest finished scan.");
            sb.AppendLine("# TYPE riffle_assets_scanned gauge");
            sb.AppendLine($"riffle_assets_scanned{{workspace=\"{ws}\"}} {dash.AssetsScanned}");

            sb.AppendLine("# HELP riffle_assets_sensitive Items that hold sensitive data.");
            sb.AppendLine("# TYPE riffle_assets_sensitive gauge");
            sb.AppendLine($"riffle_assets_sensitive{{workspace=\"{ws}\"}} {dash.SensitiveAssets}");

            sb.AppendLine("# HELP riffle_assets_shadow Copies and data out of place.");
            sb.AppendLine("# TYPE riffle_assets_shadow gauge");
            sb.AppendLine($"riffle_assets_shadow{{workspace=\"{ws}\"}} {dash.ShadowAssets}");

            sb.AppendLine("# HELP riffle_assets_exposed Sensitive items that too many people can reach, or that are held unsafely.");
            sb.AppendLine("# TYPE riffle_assets_exposed gauge");
            sb.AppendLine($"riffle_assets_exposed{{workspace=\"{ws}\"}} {dash.ExposedAssets}");

            sb.AppendLine("# HELP riffle_findings_open Findings that still need something done, by severity.");
            sb.AppendLine("# TYPE riffle_findings_open gauge");
            foreach (var sev in new[] { Severities.Critical, Severities.High, Severities.Medium, Severities.Low, Severities.Info })
            {
                var count = dash.FindingsBySeverity.GetValueOrDefault(sev);
                sb.AppendLine($"riffle_findings_open{{workspace=\"{ws}\",severity=\"{sev}\"}} {count}");
            }

            sb.AppendLine("# HELP riffle_findings_sla_breached Open findings that are past the date the policy sets.");
            sb.AppendLine("# TYPE riffle_findings_sla_breached gauge");
            sb.AppendLine($"riffle_findings_sla_breached{{workspace=\"{ws}\"}} {dash.SlaSummary?.BreachedCount ?? 0}");

            sb.AppendLine("# HELP riffle_audit_chain_verified 1 when the audit log is intact, and 0 when an entry was changed or removed.");
            sb.AppendLine("# TYPE riffle_audit_chain_verified gauge");
            sb.AppendLine($"riffle_audit_chain_verified{{workspace=\"{ws}\"}} {(audit.ChainVerified ? 1 : 0)}");

            sb.AppendLine("# HELP riffle_audit_events_total Entries in the audit log.");
            sb.AppendLine("# TYPE riffle_audit_events_total counter");
            sb.AppendLine($"riffle_audit_events_total{{workspace=\"{ws}\"}} {audit.TotalEvents}");

            ctx.Response.StatusCode = StatusCodes.Status200OK;
            ctx.Response.ContentType = "text/plain; version=0.0.4; charset=utf-8";
            await ctx.Response.WriteAsync(sb.ToString(), Encoding.UTF8, ctx.RequestAborted);
        });

        // 8. Try some text
        app.MapPost("/api/v1/classify/preview", async ctx =>
        {
            var req = await ReadJsonAsync(ctx, RiffleJsonContext.Default.ClassifyPreviewRequest);
            if (req is null || req.Content is null)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, "Give the text to check, in 'content'.");
                return;
            }

            if (req.Content.Length > 256 * 1024)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "Paste up to 256 KB of text.");
                return;
            }

            var filename = string.IsNullOrWhiteSpace(req.Filename) ? "sample.txt" : req.Filename.Trim();
            var policy = engine.GetPolicy(ResolveWorkspace(ctx));
            var result = RiffleEngine.Classify(Encoding.UTF8.GetBytes(req.Content), filename, policy with { CustomRules = [.. policy.CustomRules, .. req.CustomRules ?? []] });
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, result, RiffleJsonContext.Default.ClassificationResult);
        });

        // 9. Evidence Exports (matching ComplianceView.tsx ?format=json|csv|html AND direct routes)
        app.MapGet("/api/v1/reports/export", async ctx =>
        {
            var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").ToLowerInvariant();
            var inline = string.Equals(ctx.Request.Query["inline"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
            await HandleExportAsync(ctx, engine, options, format, inline);
        });

        app.MapGet("/api/v1/exports/evidence.json", ctx => HandleExportAsync(ctx, engine, options, "json", inline: false));
        app.MapGet("/api/v1/exports/findings.csv", ctx => HandleExportAsync(ctx, engine, options, "csv", inline: false));
        app.MapGet("/api/v1/exports/findings.sarif", ctx => HandleExportAsync(ctx, engine, options, "sarif", inline: false));
        app.MapGet("/api/v1/exports/executive-report.html", ctx => HandleExportAsync(ctx, engine, options, "html", inline: true));

        app.MapPost("/api/v1/reports/verify-signature", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var verification = EvidenceFile.Verify(await ReadBytesAsync(ctx), engine.Signer?.Fingerprint);
            engine.RecordAuditEvent(
                "report.signature_verified",
                $"Checked an evidence file. {(verification.Valid ? "It has not been changed" : "It has been changed or is damaged")}.",
                verification.ScanId ?? ws,
                actor,
                ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, verification, RiffleJsonContext.Default.EvidenceSignatureVerificationResult);
        });

        app.MapGet("/api/v1/evidence/key", async ctx =>
        {
            if (engine.Signer is not { } signer)
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, "This server has no key, so its evidence is not signed.");
                return;
            }

            await WriteJsonAsync(ctx, StatusCodes.Status200OK, new EvidenceKeyResponse(EvidenceSigner.Algorithm, signer.Fingerprint, signer.PublicKey), RiffleJsonContext.Default.EvidenceKeyResponse);
        });

        // 10. Endpoints for a compliance platform
        app.MapGet("/api/v1/alignr/checks", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, "alignr-checks");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var checks = alignr.BuildChecks(ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, checks, RiffleJsonContext.Default.AlignrChecksResponse);
        });

        app.MapGet("/api/v1/alignr/snapshot", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var etag = ComputeWorkspaceETag(engine, ws, "alignr-snapshot");
            if (TryRespondNotModified(ctx, etag)) return;
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers.CacheControl = "private, no-cache";
            var snapshot = alignr.BuildWorkspaceSnapshot(ws, options.OrganisationName, options.DataResidency);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, snapshot, RiffleJsonContext.Default.AlignrWorkspaceSnapshot);
        });

        app.MapGet("/api/v1/alignr/assessor-pack", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            engine.RecordAuditEvent("report.exported", "Exported an assessor pack.", ws, actor, ws);
            var zipBytes = alignr.BuildAssessorPackZip(ws, options.OrganisationName);
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            ctx.Response.ContentType = "application/zip";
            ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-assessor-pack-{ws}.zip\"";
            await ctx.Response.Body.WriteAsync(zipBytes, ctx.RequestAborted);
        });

        app.MapPost("/api/v1/alignr/assessor-pack/verify", async ctx =>
        {
            var ws = ResolveWorkspace(ctx);
            var actor = ResolveActor(ctx);
            var verification = AssessorPackVerifier.VerifyZip(await ReadBytesAsync(ctx), engine.Signer?.Fingerprint);
            engine.RecordAuditEvent(
                "export.assessor_pack_verified",
                $"Checked an assessor pack. {(verification.Valid ? $"All {Words.Count(verification.FilesVerified, "file")} intact" : $"{Words.Count(verification.Errors.Count, "problem")} found")}.",
                verification.ScanId ?? ws,
                actor,
                ws);
            await WriteJsonAsync(ctx, StatusCodes.Status200OK, verification, RiffleJsonContext.Default.AssessorPackVerificationResult);
        });

        // 11. Confined Static SPA Dashboard Hosting (frontend/dist)
        // The parameterless MapFallback only matches paths without a file extension, which would leave
        // every script and stylesheet unserved. The explicit pattern covers those as well.
        app.MapFallback("/{**path}", async ctx =>
        {
            var rawPath = ctx.Request.Path.Value ?? "/";
            if (rawPath.StartsWith("/api/", StringComparison.OrdinalIgnoreCase))
            {
                await WriteErrorAsync(ctx, StatusCodes.Status404NotFound, "There is nothing at this address. GET /api/v1/openapi.json lists what there is.");
                return;
            }

            var rawTarget = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget ?? rawPath;
            var decodedTarget = Uri.UnescapeDataString(rawTarget);
            if (decodedTarget.Contains("..", StringComparison.Ordinal) ||
                decodedTarget.Contains('\\') ||
                decodedTarget.Contains('\0'))
            {
                ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                await ctx.Response.WriteAsync("Invalid path.", ctx.RequestAborted);
                return;
            }

            if (webDistCanonical is null)
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/plain; charset=utf-8";
                await ctx.Response.WriteAsync("Riffle is running, but its console has not been built. Run npm run build in the frontend folder.", ctx.RequestAborted);
                return;
            }

            var decoded = Uri.UnescapeDataString(rawPath);
            if (decoded.Contains("..", StringComparison.Ordinal) || decoded.Contains('\0'))
            {
                ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                await ctx.Response.WriteAsync("Invalid path.", ctx.RequestAborted);
                return;
            }

            var rel = decoded.TrimStart('/');
            if (string.IsNullOrEmpty(rel)) rel = "index.html";

            var candidate = Path.GetFullPath(Path.Combine(webDistCanonical, rel));
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var confined = candidate.Equals(webDistCanonical, comparison) ||
                           candidate.StartsWith(webDistCanonical + Path.DirectorySeparatorChar, comparison);

            if (!confined)
            {
                ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                await ctx.Response.WriteAsync("Invalid path.", ctx.RequestAborted);
                return;
            }

            string targetFile;
            if (File.Exists(candidate))
            {
                targetFile = candidate;
            }
            else if (!Path.HasExtension(rel))
            {
                targetFile = Path.Combine(webDistCanonical, "index.html");
            }
            else
            {
                ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            if (!File.Exists(targetFile))
            {
                ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            ctx.Response.StatusCode = StatusCodes.Status200OK;
            ctx.Response.ContentType = InferStaticContentType(Path.GetExtension(targetFile));

            // Files under assets/ have a content hash in their name. The page that references them
            // must always be revalidated, or an upgrade leaves browsers asking for removed files.
            ctx.Response.Headers.CacheControl = rel.StartsWith("assets/", StringComparison.Ordinal)
                ? "public, max-age=31536000, immutable"
                : "no-cache";
            await ctx.Response.SendFileAsync(targetFile, ctx.RequestAborted);
        });

        return app;
    }

    /// <summary>Says in words what a report was limited to, or null when it covers the whole workspace.</summary>
    private static string? DescribeFilter(RiffleEngine engine, string workspaceId, string? severity, string? status, string? connectorType)
    {
        if (string.IsNullOrWhiteSpace(severity) && string.IsNullOrWhiteSpace(status) && string.IsNullOrWhiteSpace(connectorType)) return null;
        var kind = string.Join(", ", new[] { severity, status }.Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => Words.Sentence(s!).ToLowerInvariant()));
        var text = Words.Sentence($"{(kind.Length == 0 ? "all" : $"only {kind}")} findings");
        if (string.IsNullOrWhiteSpace(connectorType)) return text;
        var sources = engine.ListSources(workspaceId).Where(s => s.ConnectorType.Equals(connectorType, StringComparison.OrdinalIgnoreCase)).Select(static s => s.Name).ToList();
        return $"{text} from {(sources.Count == 0 ? connectorType : string.Join(", ", sources))}";
    }

    private static string? Ask(HttpContext ctx, string name) => ctx.Request.Query[name].FirstOrDefault()?.Trim() is { Length: > 0 } value ? value : null;

    private static bool AskFlag(HttpContext ctx, string name) => string.Equals(Ask(ctx, name), "true", StringComparison.OrdinalIgnoreCase);

    private static int AskNumber(HttpContext ctx, string name, int usual, int lowest, int highest) => int.TryParse(Ask(ctx, name), out var number) ? Math.Clamp(number, lowest, highest) : usual;

    /// <summary>How many of each thing to list. A large organisation has more than anyone could read, or a browser could hold.</summary>
    private static int AskLimit(HttpContext ctx) => AskNumber(ctx, "limit", ResultSearch.UsualPage, 1, ResultSearch.LargestPage);

    private static IReadOnlyList<T> First<T>(IReadOnlyList<T> all, int listed) => all.Count <= listed ? all : all.Take(listed).ToList();

    private static FindingQuery ReadFindingQuery(HttpContext ctx) => new(
        Ask(ctx, "search"), Ask(ctx, "severity"), Ask(ctx, "status"), Ask(ctx, "connectorType"), AskFlag(ctx, "shadowOnly"), AskFlag(ctx, "dueOnly"),
        Ask(ctx, "sortBy") ?? "riskScore", Ask(ctx, "sortDir") == "asc", AskNumber(ctx, "offset", 0, 0, int.MaxValue), AskLimit(ctx));

    /// <summary>The largest pack or evidence file that can be sent to be checked. The command line has no limit.</summary>
    private const long MaxEvidenceBytes = 256 * 1024 * 1024;

    /// <summary>Every report that can be exported, as the audit log names it.</summary>
    internal static readonly Dictionary<string, string> ReportNames = new(StringComparer.Ordinal)
    {
        ["html"] = "the executive report",
        ["board-brief-md"] = "the board brief",
        ["csv"] = "the findings as CSV",
        ["remediation-md"] = "the fix list",
        ["inventory-csv"] = "the asset register",
        ["json"] = "the signed evidence",
        ["sarif"] = "the findings as SARIF",
        ["ndjson"] = "the findings as security events",
        ["compliance-csv"] = "the controls",
        ["ndb-json"] = "the breach assessment",
        ["irap-json"] = "the IRAP checks",
        ["labelling-csv"] = "the labelling check",
        ["residency-csv"] = "where data is held",
    };

    private static async Task HandleExportAsync(
        HttpContext ctx,
        RiffleEngine engine,
        RiffleServerOptions options,
        string format,
        bool inline)
    {
        var ws = ResolveWorkspace(ctx);
        var actor = ResolveActor(ctx);
        var latestScan = engine.GetLatestScan(ws);
        IReadOnlyList<ScannedAssetRecord> assets = engine.Store.ListAssets(ws, latestScan?.Id);
        IReadOnlyList<FindingRecord> findings = engine.Store.ListFindings(ws);
        var compliance = engine.GetComplianceSummary(ws);
        var graph = engine.GetGraph(ws);

        var sevFilter = ctx.Request.Query["severity"].FirstOrDefault();
        var statusFilter = ctx.Request.Query["status"].FirstOrDefault();
        var connFilter = ctx.Request.Query["connectorType"].FirstOrDefault();
        var filterNotes = new List<string>();

        if (!string.IsNullOrWhiteSpace(sevFilter))
        {
            findings = findings.Where(f => f.Severity.Equals(sevFilter, StringComparison.OrdinalIgnoreCase)).ToList();
            filterNotes.Add($"{sevFilter} severity");
        }

        if (!string.IsNullOrWhiteSpace(statusFilter))
        {
            findings = findings.Where(f => f.Status.Equals(statusFilter, StringComparison.OrdinalIgnoreCase)).ToList();
            filterNotes.Add($"status {Words.Sentence(statusFilter).ToLowerInvariant()}");
        }

        if (!string.IsNullOrWhiteSpace(connFilter))
        {
            findings = findings.Where(f => f.ConnectorType.Equals(connFilter, StringComparison.OrdinalIgnoreCase)).ToList();
            assets = assets.Where(a => a.ConnectorType.Equals(connFilter, StringComparison.OrdinalIgnoreCase)).ToList();
            filterNotes.Add($"from {connFilter}");
        }

        if (ReportNames.TryGetValue(format, out var report))
        {
            var only = filterNotes.Count > 0 ? $", only {string.Join(", ", filterNotes)}" : string.Empty;
            engine.RecordAuditEvent("report.exported", $"Exported {report}{only}.", latestScan?.Id, actor, ws);
        }

        switch (format)
        {
            case "json":
            {
                var pack = EvidenceExporter.BuildSignedEvidencePack(options.OrganisationName, latestScan, assets, findings, compliance, graph, engine.Signer);
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-evidence-pack.json\"";
                await WriteJsonAsync(ctx, StatusCodes.Status200OK, pack, RifflePrettyJsonContext.Default.SignedEvidencePack);
                break;
            }
            case "csv":
            {
                var csv = Spreadsheets.Findings(findings, engine.GetPolicy(ws).SlaPolicy ?? FindingSlaPolicy.Default());
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-findings.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "html":
            {
                var audit = engine.GetAuditLog(ws, 1);
                var scanDiff = latestScan is not null ? engine.GetScanDiff(latestScan.Id, ws) : null;
                var duplicateClusters = engine.GetDuplicateClusters(ws);
                var entitlements = engine.GetEntitlementMatrix(ws, connectorType: connFilter);
                var policy = engine.GetPolicy(ws);
                var slaSummary = RiffleEngine.ComputeSlaSummary(findings, policy);
                var ndbTriage = NdbTriageEvaluator.Evaluate(ws, options.OrganisationName, latestScan?.Id, assets, findings, latestScan?.SourceOutcomes);
                var labellingAudit = engine.GetLabellingAudit(ws, options.OrganisationName, connFilter);
                var irapReadiness = engine.GetIrapReadinessReport(ws, options.OrganisationName);
                var residencyAudit = engine.GetDataResidencyAudit(ws, options.OrganisationName, connFilter);
                var html = ExecutiveReport.Build(options.OrganisationName, latestScan, assets, findings, compliance, graph, audit, scanDiff, duplicateClusters, entitlements, slaSummary, policy.Suppressions, ndbTriage, labellingAudit, irapReadiness, residencyAudit, DescribeFilter(engine, ws, sevFilter, statusFilter, connFilter));
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/html; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-executive-report.html\"";
                await ctx.Response.WriteAsync(html, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "sarif":
            {
                var sarif = SarifExporter.ExportFindingsSarif(findings, ProductVersion);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/sarif+json; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-findings.sarif\"";
                await ctx.Response.WriteAsync(sarif, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "ndjson":
            {
                var policy = engine.GetPolicy(ws);
                var ndjson = EvidenceExporter.ExportFindingsNdjson(findings, ws, policy.SlaPolicy);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/x-ndjson; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"riffle-findings-siem.ndjson\"";
                await ctx.Response.WriteAsync(ndjson, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "inventory-csv":
            {
                IEnumerable<ScannedAssetRecord> filteredAssets = assets;
                if (!string.IsNullOrWhiteSpace(connFilter))
                {
                    filteredAssets = filteredAssets.Where(a => a.ConnectorType.Equals(connFilter, StringComparison.OrdinalIgnoreCase));
                }
                if (!string.IsNullOrWhiteSpace(sevFilter))
                {
                    filteredAssets = filteredAssets.Where(a => a.RiskSeverity.Equals(sevFilter, StringComparison.OrdinalIgnoreCase));
                }

                var csv = Spreadsheets.Items(filteredAssets);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-asset-inventory-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "compliance-csv":
            {
                var csv = Spreadsheets.Controls(compliance);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-compliance-matrix-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "ndb-json":
            {
                var ndb = engine.GetNdbTriageReport(ws, options.OrganisationName);
                var json = JsonSerializer.Serialize(ndb, RifflePrettyJsonContext.Default.NdbTriageReport);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-oaic-ndb-triage-{ws}.json\"";
                await ctx.Response.WriteAsync(json, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "irap-json":
            {
                var irap = engine.GetIrapReadinessReport(ws, options.OrganisationName);
                var json = JsonSerializer.Serialize(irap, RifflePrettyJsonContext.Default.IrapReadinessReport);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-irap-readiness-{ws}.json\"";
                await ctx.Response.WriteAsync(json, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "labelling-csv":
            {
                var auditReport = engine.GetLabellingAudit(ws, options.OrganisationName, connFilter);
                var csv = Spreadsheets.Labels(auditReport);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-labelling-audit-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "residency-csv":
            {
                var residency = engine.GetDataResidencyAudit(ws, options.OrganisationName, connFilter);
                var csv = Spreadsheets.HeldOverseas(residency);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/csv; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-residency-audit-{ws}.csv\"";
                await ctx.Response.WriteAsync(csv, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "board-brief-md":
            {
                var policy = engine.GetPolicy(ws);
                var slaSummary = RiffleEngine.ComputeSlaSummary(findings, policy);
                var ndb = NdbTriageEvaluator.Evaluate(ws, options.OrganisationName, latestScan?.Id, assets, findings, latestScan?.SourceOutcomes);
                var audit = engine.GetAuditLog(ws, 1);
                var labellingAudit = engine.GetLabellingAudit(ws, options.OrganisationName, connFilter);
                var irapReadiness = engine.GetIrapReadinessReport(ws, options.OrganisationName);
                var residencyAudit = engine.GetDataResidencyAudit(ws, options.OrganisationName, connFilter);
                var md = BoardBrief.Build(
                    options.OrganisationName, latestScan, assets, findings, compliance, graph, slaSummary, ndb, audit, labellingAudit, irapReadiness, residencyAudit);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/markdown; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-board-brief-{ws}.md\"";
                await ctx.Response.WriteAsync(md, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            case "remediation-md":
            {
                var plan = engine.GetRemediationPlan(ws, options.OrganisationName, sevFilter, connFilter);
                var md = RemediationRunbook.RenderPlanMarkdown(plan);
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/markdown; charset=utf-8";
                if (!inline) ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"riffle-remediation-runbook-{ws}.md\"";
                await ctx.Response.WriteAsync(md, Encoding.UTF8, ctx.RequestAborted);
                break;
            }
            default:
                await WriteErrorAsync(ctx, StatusCodes.Status400BadRequest, $"There is no format '{format}'. Use json, csv, html, sarif, ndjson, inventory-csv, compliance-csv, labelling-csv, residency-csv, ndb-json, irap-json, board-brief-md or remediation-md.");
                break;
        }
    }

    /// <summary>The workspace a request names. Unusable names are refused before any endpoint runs.</summary>
    private static string ResolveWorkspace(HttpContext ctx) => RequestedWorkspace(ctx) ?? "default";

    private static string? RequestedWorkspace(HttpContext ctx)
    {
        var raw = ctx.Request.Headers["X-Riffle-Workspace"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(raw)) raw = ctx.Request.Query["workspace"].FirstOrDefault();
        return string.IsNullOrWhiteSpace(raw) ? null : raw.Trim();
    }

    private static string ResolveActor(HttpContext ctx)
    {
        var raw = ctx.Request.Headers["X-Riffle-Actor"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(raw)) return "operator";
        var clean = raw.Trim();
        return clean.Length > 96 ? clean[..96] : clean;
    }

    private static bool IsReadOnlyAllowedRequest(string method, string path)
    {
        if (HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method))
        {
            return true;
        }

        if (HttpMethods.IsPost(method))
        {
            return path.Equals("/api/v1/classify/preview", StringComparison.OrdinalIgnoreCase) ||
                   path.Equals("/api/v1/alignr/assessor-pack/verify", StringComparison.OrdinalIgnoreCase) ||
                   path.Equals("/api/v1/reports/verify-signature", StringComparison.OrdinalIgnoreCase) ||
                   path.Equals("/api/v1/policy/dry-run", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static string? ExtractApiKey(HttpRequest req)
    {
        var auth = req.Headers.Authorization.FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(auth) && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return auth["Bearer ".Length..].Trim();
        }

        var headerKey = req.Headers["X-API-Key"].FirstOrDefault();
        return string.IsNullOrWhiteSpace(headerKey) ? null : headerKey.Trim();
    }

    private static async Task<byte[]> ReadBytesAsync(HttpContext ctx)
    {
        using var kept = new MemoryStream((int)Math.Clamp(ctx.Request.ContentLength ?? 0, 0, MaxEvidenceBytes));
        await ctx.Request.Body.CopyToAsync(kept, ctx.RequestAborted);
        return kept.Length == kept.Capacity ? kept.GetBuffer() : kept.ToArray();
    }

    private static async Task<T?> ReadJsonAsync<T>(HttpContext ctx, JsonTypeInfo<T> typeInfo)
    {
        try
        {
            return await JsonSerializer.DeserializeAsync(ctx.Request.Body, typeInfo, ctx.RequestAborted);
        }
        catch (JsonException)
        {
            return default;
        }
    }

    private static string ComputeWorkspaceETag(RiffleEngine engine, string workspaceId, string scope)
    {
        var latestScan = engine.GetLatestScan(workspaceId);
        var findings = engine.Store.ListFindings(workspaceId);
        var policy = engine.GetPolicy(workspaceId);
        var latestAudit = engine.Store.ListAuditEvents(workspaceId, 1).FirstOrDefault();

        var sb = new StringBuilder(256);
        sb.Append(scope).Append('|').Append(workspaceId).Append('|')
          .Append(latestScan?.Id ?? "none").Append('|')
          .Append(latestScan?.CompletedAt ?? "none").Append('|')
          .Append(policy.UpdatedAt ?? "default").Append('|')
          .Append(latestAudit?.EntryHash ?? "genesis").Append('|')
          .Append(findings.Count);

        foreach (var f in findings.OrderBy(static x => x.Id, StringComparer.Ordinal))
        {
            sb.Append('|').Append(f.Id).Append(':').Append(f.Status).Append(':').Append(f.LastSeenAt);
        }

        return $"\"{SecurityHelpers.Sha256Hex(sb.ToString())[..24]}\"";
    }

    private static bool TryRespondNotModified(HttpContext ctx, string etag)
    {
        var inm = ctx.Request.Headers.IfNoneMatch.ToString();
        if (string.IsNullOrWhiteSpace(inm)) return false;

        foreach (var part in inm.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var cleaned = part.StartsWith("W/", StringComparison.OrdinalIgnoreCase) ? part[2..].Trim() : part;
            if (cleaned == "*" || string.Equals(cleaned, etag, StringComparison.Ordinal))
            {
                ctx.Response.StatusCode = StatusCodes.Status304NotModified;
                ctx.Response.Headers.ETag = etag;
                ctx.Response.Headers.CacheControl = "private, no-cache";
                return true;
            }
        }

        return false;
    }

    private static Task WriteJsonAsync<T>(HttpContext ctx, int statusCode, T value, JsonTypeInfo<T> typeInfo)
    {
        ctx.Response.StatusCode = statusCode;
        ctx.Response.ContentType = "application/json; charset=utf-8";
        return JsonSerializer.SerializeAsync(ctx.Response.Body, value, typeInfo, ctx.RequestAborted);
    }

    private static Task WriteErrorAsync(HttpContext ctx, int statusCode, string message) =>
        WriteJsonAsync(ctx, statusCode, new ErrorResponse(message), RiffleJsonContext.Default.ErrorResponse);

    private static string InferStaticContentType(string ext) => ext.ToLowerInvariant() switch
    {
        ".html" => "text/html; charset=utf-8",
        ".js" or ".mjs" => "application/javascript; charset=utf-8",
        ".css" => "text/css; charset=utf-8",
        ".svg" => "image/svg+xml",
        ".png" => "image/png",
        ".ico" => "image/x-icon",
        ".json" => "application/json; charset=utf-8",
        ".woff2" => "font/woff2",
        _ => "application/octet-stream",
    };

    private static bool IsRateLimitedPath(string path) =>
        path.Equals("/api/v1/classify/preview", StringComparison.OrdinalIgnoreCase) ||
        path.Equals("/api/v1/scans", StringComparison.OrdinalIgnoreCase) ||
        path.Equals("/api/v1/demo/bootstrap", StringComparison.OrdinalIgnoreCase) ||
        path.Equals("/api/v1/policy/webhook/test", StringComparison.OrdinalIgnoreCase);

    private sealed class FixedWindowRateLimiter(int maxRequests, TimeSpan window)
    {
        private sealed class Bucket
        {
            public readonly Lock Sync = new();
            public long WindowStartTicks;
            public int Count;
        }

        private readonly ConcurrentDictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);
        private readonly long _windowTicks = window.Ticks;

        public bool TryAcquire(string clientKey, out int retryAfterSeconds)
        {
            if (_buckets.Count > 2048 && !_buckets.ContainsKey(clientKey))
            {
                _buckets.Clear();
            }

            var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
            var bucket = _buckets.GetOrAdd(clientKey, _ => new Bucket { WindowStartTicks = nowTicks, Count = 0 });
            lock (bucket.Sync)
            {
                var elapsedTicks = nowTicks - bucket.WindowStartTicks;
                if (elapsedTicks >= _windowTicks)
                {
                    bucket.WindowStartTicks = nowTicks;
                    bucket.Count = 0;
                    elapsedTicks = 0;
                }

                if (bucket.Count >= maxRequests)
                {
                    var remaining = TimeSpan.FromTicks(Math.Max(0, _windowTicks - elapsedTicks));
                    retryAfterSeconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
                    return false;
                }

                bucket.Count++;
                retryAfterSeconds = 0;
                return true;
            }
        }
    }

    [GeneratedRegex(@"^[a-zA-Z0-9_\-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex WorkspaceIdRegex();
}
