using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Routing;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Core.Serialization;
using Riffle.Engine;
using Riffle.Engine.Store;
using Riffle.Server;
using Xunit;

namespace Riffle.Tests;

public sealed class ServerApiTests
{
    [Fact]
    public async Task TheApiDescriptionCoversEveryRouteAndNothingElse()
    {
        using var store = new InMemoryRiffleStore();
        await using var app = RiffleApiHost.BuildApp(new RiffleEngine(store), new RiffleServerOptions());
        var routes = ((IEndpointRouteBuilder)app).DataSources.SelectMany(static d => d.Endpoints).OfType<RouteEndpoint>()
            .Where(static e => e.RoutePattern.RawText!.StartsWith("/api/v1/", StringComparison.Ordinal) && !e.RoutePattern.RawText.StartsWith("/api/v1/exports/", StringComparison.Ordinal))
            .SelectMany(static e => e.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods, static (e, method) => $"{method.ToLowerInvariant()} {e.RoutePattern.RawText!.Replace("**", string.Empty, StringComparison.Ordinal)}")
            .Order(StringComparer.Ordinal).ToList();
        Assert.Equal(routes, OpenApiSpecBuilder.Operations.Select(static o => $"{o.Method} {o.Path}").Order(StringComparer.Ordinal));

        using var spec = JsonDocument.Parse(OpenApiSpecBuilder.BuildJson("1.2.3"));
        var schemas = spec.RootElement.GetProperty("components").GetProperty("schemas");
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var operation in spec.RootElement.GetProperty("paths").EnumerateObject().SelectMany(static p => p.Value.EnumerateObject().Select(o => (Path: p.Name, Operation: o.Value))))
        {
            Assert.True(names.Add(operation.Operation.GetProperty("operationId").GetString()!), $"two operations are called {operation.Operation.GetProperty("operationId")}");
            var inPath = operation.Operation.GetProperty("parameters").EnumerateArray().Where(static p => p.TryGetProperty("in", out var place) && place.GetString() == "path").Select(static p => $"{{{p.GetProperty("name")}}}").ToList();
            Assert.Equal(operation.Path.Split('/').Where(static w => w.StartsWith('{')), inPath);
        }

        // Every reference leads somewhere, and what a request takes is spelled out.
        foreach (System.Text.RegularExpressions.Match reference in System.Text.RegularExpressions.Regex.Matches(spec.RootElement.GetRawText(), "\"#/components/schemas/(\\w+)\""))
        {
            Assert.True(schemas.TryGetProperty(reference.Groups[1].Value, out _), $"{reference.Groups[1].Value} is not described");
        }

        var finding = schemas.GetProperty("FindingRecord").GetProperty("properties");
        Assert.Equal("integer", finding.GetProperty("riskScore").GetProperty("type").GetString());
        Assert.Equal("#/components/schemas/MaskedSampleRef", finding.GetProperty("maskedSamples").GetProperty("items").GetProperty("$ref").GetString());
        Assert.Equal(["name", "connectorType", "settings"], schemas.GetProperty("CreateSourceRequest").GetProperty("required").EnumerateArray().Select(static r => r.GetString()));
        Assert.Contains("rootPath", schemas.GetProperty("SourceSettings").GetProperty("properties").EnumerateObject().Select(static p => p.Name));
    }

    [Fact]
    public void ServerOptions_RefusesNonLoopbackWithoutApiKey()
    {
        var insecure = new RiffleServerOptions(Host: "0.0.0.0", Port: 8787, ApiKey: null, AllowUnauthenticatedNonLoopback: false);
        Assert.Throws<InvalidOperationException>(() => insecure.ValidateSecurityGuard());

        var secured = insecure with { ApiKey = "strong-test-key" };
        secured.ValidateSecurityGuard();

        var loopback = new RiffleServerOptions(Host: "127.0.0.1", Port: 8787, ApiKey: null);
        loopback.ValidateSecurityGuard();
    }

    [Fact]
    public async Task Dashboard_ServesThePageAndEveryAssetItReferences()
    {
        var dist = Directory.CreateTempSubdirectory("riffle-dist-");
        try
        {
            Directory.CreateDirectory(Path.Combine(dist.FullName, "assets"));
            await File.WriteAllTextAsync(Path.Combine(dist.FullName, "index.html"), "<script type=\"module\" src=\"/assets/index-abc123.js\"></script>");
            await File.WriteAllTextAsync(Path.Combine(dist.FullName, "assets", "index-abc123.js"), "export {};");
            await File.WriteAllTextAsync(Path.Combine(dist.FullName, "assets", "index-abc123.css"), "body{}");

            using var store = new InMemoryRiffleStore();
            await using var app = RiffleApiHost.BuildApp(
                new RiffleEngine(store),
                new RiffleServerOptions(Host: "127.0.0.1", Port: 0, WebDistPath: dist.FullName));
            await app.StartAsync();
            using var client = LocalClient.For(app.Urls.Single());

            foreach (var (path, contentType, cache) in new[]
            {
                ("/", "text/html", "no-cache"),
                ("/findings", "text/html", "no-cache"),
                ("/assets/index-abc123.js", "application/javascript", "public, max-age=31536000, immutable"),
                ("/assets/index-abc123.css", "text/css", "public, max-age=31536000, immutable"),
            })
            {
                var response = await client.GetAsync(path);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                Assert.Equal(contentType, response.Content.Headers.ContentType!.MediaType);
                Assert.Equal(cache, string.Join(", ", response.Headers.GetValues("Cache-Control")));
            }

            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/assets/missing.js")).StatusCode);
            await app.StopAsync();
        }
        finally
        {
            dist.Delete(recursive: true);
        }
    }

    private static async Task WithServerAsync(RiffleServerOptions options, Func<HttpClient, RiffleEngine, Task> test)
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await using var app = RiffleApiHost.BuildApp(engine, options with { Host = "127.0.0.1", Port = 0 });
        await app.StartAsync();
        using var client = LocalClient.For(app.Urls.Single());
        await test(client, engine);
        await app.StopAsync();
    }

    private static StringContent Json(string body) => new(body, Encoding.UTF8, "application/json");

    [Theory]
    [InlineData("admin-key", "admin", HttpStatusCode.OK)]
    [InlineData("auditor-key", "read-only", HttpStatusCode.Forbidden)]
    public Task ConsoleSignIn_GivesABrowserTheRoleOfItsKey(string key, string role, HttpStatusCode savingPolicy) =>
        WithServerAsync(new RiffleServerOptions(ApiKey: "admin-key", ReadOnlyApiKey: "auditor-key"), async (client, engine) =>
        {
            Assert.Contains("\"signInRequired\":true", await client.GetStringAsync("/api/v1/session"), StringComparison.Ordinal);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/dashboard")).StatusCode);

            var signIn = await client.PostAsync("/api/v1/session", Json($$"""{"apiKey":"{{key}}"}"""));
            Assert.Contains($"\"role\":\"{role}\"", await signIn.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            var cookie = signIn.Headers.GetValues("Set-Cookie").Single();
            Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(key, cookie, StringComparison.Ordinal);

            // HttpClient keeps the cookie, as a browser would. Exports are plain links and need it too.
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/dashboard")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/reports/export?format=csv")).StatusCode);
            Assert.Equal(savingPolicy, (await client.PostAsync("/api/v1/scans/prune", Json("{}"))).StatusCode);

            await client.DeleteAsync("/api/v1/session");
            client.DefaultRequestHeaders.Add("Cookie", cookie.Split(';')[0]);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/dashboard")).StatusCode);
        });

    [Fact]
    public Task BackgroundScan_ReturnsAtOnceAndFinishesOnItsOwn() =>
        WithServerAsync(new RiffleServerOptions(), async (client, engine) =>
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/scans?wait=false", null)).StatusCode);
            engine.CreateSource(new CreateSourceRequest("S3", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "fixture")));

            Assert.Equal(HttpStatusCode.Accepted, (await client.PostAsync("/api/v1/scans?wait=false", null)).StatusCode);
            for (var i = 0; i < 100 && engine.Store.GetLatestScan() is null; i++) await Task.Delay(50);

            Assert.NotNull(engine.Store.GetLatestScan());
            Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsync("/api/v1/scans/cancel", null)).StatusCode);
        });

    [Fact]
    public Task ConsoleSignIn_LimitsGuessingAndRecordsFailures() =>
        WithServerAsync(new RiffleServerOptions(ApiKey: "admin-key"), async (client, engine) =>
        {
            for (var i = 0; i < 10; i++) Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/v1/session", Json("""{"apiKey":"guess"}"""))).StatusCode);

            Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostAsync("/api/v1/session", Json("""{"apiKey":"admin-key"}"""))).StatusCode);
            Assert.Equal(10, engine.Store.ListAuditEvents().Count(static e => e.Action == "auth.sign_in_failed"));
        });

    [Theory]
    [InlineData("http://evil.example", null, null, HttpStatusCode.Forbidden)]
    [InlineData("null", null, null, HttpStatusCode.Forbidden)]
    [InlineData(null, "cross-site", null, HttpStatusCode.Forbidden)]
    [InlineData(null, null, "rebind.example", HttpStatusCode.Forbidden)]
    [InlineData(null, null, "riffle.agency.gov.au", HttpStatusCode.OK)]
    [InlineData(null, "same-origin", null, HttpStatusCode.OK)]
    [InlineData("self", null, null, HttpStatusCode.OK)]
    public Task OtherWebsites_CannotUseTheBrowserToReachRiffle(string? origin, string? fetchSite, string? host, HttpStatusCode expected) =>
        WithServerAsync(new RiffleServerOptions(AllowedHosts: ["riffle.agency.gov.au"]), async (client, _) =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans/prune") { Content = Json("{}") };
            if (origin is not null) request.Headers.TryAddWithoutValidation("Origin", origin == "self" ? client.BaseAddress!.GetLeftPart(UriPartial.Authority) : origin);
            if (fetchSite is not null) request.Headers.TryAddWithoutValidation("Sec-Fetch-Site", fetchSite);
            if (host is not null) request.Headers.Host = host;

            Assert.Equal(expected, (await client.SendAsync(request)).StatusCode);
        });

    [Fact]
    public async Task LiveKestrelServer_EnforcesAuthServesFullApiExportsAlignrAndBlocksTraversal()
    {
        const string apiKey = "riffle-test-bearer-secret-98765";
        var demoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "fixtures", "demo-tenancy"));
        var webDist = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "frontend", "dist"));

        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var options = new RiffleServerOptions(
            Host: "127.0.0.1",
            Port: 0,
            ApiKey: apiKey,
            OrganisationName: "Commonwealth Sovereign Agency",
            WebDistPath: Directory.Exists(webDist) ? webDist : null,
            DemoFixturesPath: demoRoot);

        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. Health endpoint is publicly reachable and emits security headers
            var healthResp = await client.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
            Assert.Equal("nosniff", healthResp.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.Equal("DENY", healthResp.Headers.GetValues("X-Frame-Options").Single());

            var health = JsonSerializer.Deserialize(
                await healthResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.HealthResponse);
            Assert.NotNull(health);
            Assert.Equal("ok", health!.Status);
            Assert.True(health.AuthEnabled);

            // 2. Unauthenticated API calls are rejected with 401
            var unauth = await client.GetAsync("/api/v1/dashboard");
            Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

            // 3. Authenticated requests succeed
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);

            var bootResp = await client.PostAsync("/api/v1/demo/bootstrap", null);
            Assert.Equal(HttpStatusCode.OK, bootResp.StatusCode);
            var boot = JsonSerializer.Deserialize(
                await bootResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.BootstrapResponse);
            Assert.NotNull(boot);
            Assert.Equal(4, boot!.SourcesConfigured);
            Assert.True(boot.FindingsCount >= 6);

            // 4. Dashboard, findings, bulk triage, graph, compliance
            var dashJson = await client.GetStringAsync("/api/v1/dashboard");
            var dash = JsonSerializer.Deserialize(dashJson, RiffleJsonContext.Default.DashboardSummary);
            Assert.NotNull(dash);
            Assert.True(dash!.AssetsScanned >= 10);
            Assert.NotNull(dash.ConnectorBreakdown);
            Assert.Contains(dash.ConnectorBreakdown!, c => c.ConnectorType == ConnectorTypes.AwsS3 && c.AssetCount > 0);
            Assert.Contains(dash.ConnectorBreakdown!, c => c.ConnectorType == ConnectorTypes.M365SharePoint && c.AssetCount > 0);

            var fndResp = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/findings"),
                RiffleJsonContext.Default.FindingsListResponse);
            Assert.NotNull(fndResp);
            Assert.NotEmpty(fndResp!.Findings);

            var targetId = fndResp.Findings[0].Id;
            var bulkBody = JsonSerializer.Serialize(
                new BulkTriageRequest([targetId], FindingStatuses.InReview, "analyst@agency.gov.au", "Investigating"),
                RiffleJsonContext.Default.BulkTriageRequest);
            var bulkHttp = await client.PostAsync(
                "/api/v1/findings/bulk-triage",
                new StringContent(bulkBody, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, bulkHttp.StatusCode);

            var graph = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/graph"),
                RiffleJsonContext.Default.BlastRadiusGraph);
            Assert.NotNull(graph);
            Assert.NotEmpty(graph!.TopIdentities);

            var compliance = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/compliance"),
                RiffleJsonContext.Default.ComplianceSummary);
            Assert.NotNull(compliance);
            Assert.Equal(ComplianceCatalogue.Controls.Count, compliance!.Controls.Count);
            Assert.True(compliance.ByFramework.ContainsKey("APRA_CPS_234"));
            Assert.True(compliance.ByFramework.ContainsKey("APRA_CPS_230"));
            Assert.True(compliance.ByFramework.ContainsKey("DIGITAL_ID"));
            Assert.True(compliance.ByFramework.ContainsKey("SOCI_CIRMP"));
            Assert.True(compliance.ByFramework.ContainsKey("ESSENTIAL_EIGHT"));
            Assert.True(compliance.ByFramework.ContainsKey("STATE_CYBER_AU"));
            Assert.True(compliance.ByFramework.ContainsKey("HEALTH_RECORDS_AU"));
            Assert.True(compliance.ByFramework.ContainsKey("DEFENCE_DISP"));
            Assert.True(compliance.ByFramework.ContainsKey("CDR_OPEN_BANKING"));

            // 4b. Workspace scan policy GET/PUT, scan diff, and remediation playbook endpoints
            var policyGet = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/policy"),
                RiffleJsonContext.Default.WorkspaceScanPolicy);
            Assert.NotNull(policyGet);
            Assert.Equal(180, policyGet!.StaleThresholdDays);

            var putPolicyBody = JsonSerializer.Serialize(
                policyGet with
                {
                    StaleThresholdDays = 90,
                    PurviewLabelPspfMap = new Dictionary<string, string>
                    {
                        ["d9a4c1e2-5555-4444-8888-111122223333"] = PspfLevels.Protected,
                    },
                },
                RiffleJsonContext.Default.WorkspaceScanPolicy);
            var putPolicyResp = await client.PutAsync(
                "/api/v1/policy",
                new StringContent(putPolicyBody, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, putPolicyResp.StatusCode);

            // Invalid PSPF tier in PurviewLabelPspfMap must be rejected with 400
            var badPolicyBody = JsonSerializer.Serialize(
                policyGet with
                {
                    PurviewLabelPspfMap = new Dictionary<string, string> { ["bad-guid"] = "ULTRA-SECRET" },
                },
                RiffleJsonContext.Default.WorkspaceScanPolicy);
            var badPolicyResp = await client.PutAsync(
                "/api/v1/policy",
                new StringContent(badPolicyBody, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.BadRequest, badPolicyResp.StatusCode);

            var diffResp = JsonSerializer.Deserialize(
                await client.GetStringAsync($"/api/v1/scans/{boot.Scan.Id}/diff"),
                RiffleJsonContext.Default.ScanDiffReport);
            Assert.NotNull(diffResp);
            Assert.Equal(boot.Scan.Id, diffResp!.CurrentScanId);

            var playbookResp = JsonSerializer.Deserialize(
                await client.GetStringAsync($"/api/v1/findings/{targetId}/remediation"),
                RiffleJsonContext.Default.RemediationPlaybook);
            Assert.NotNull(playbookResp);
            Assert.Equal(targetId, playbookResp!.FindingId);
            Assert.NotEmpty(playbookResp.ChecklistSteps);

            // 5. Classifier sandbox preview with custom organisational rule
            var previewBody = JsonSerializer.Serialize(
                new ClassifyPreviewRequest(
                    "brief.txt",
                    "TFN: 123 456 782 and codename PROJECT-SOUTHERN-CROSS",
                    [new CustomClassifierRule("custom-1", "Project Codename", "PROJECT-SOUTHERN-CROSS", Severities.High, true)]),
                RiffleJsonContext.Default.ClassifyPreviewRequest);
            var previewHttp = await client.PostAsync(
                "/api/v1/classify/preview",
                new StringContent(previewBody, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, previewHttp.StatusCode);
            var preview = JsonSerializer.Deserialize(
                await previewHttp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.ClassificationResult);
            Assert.NotNull(preview);
            Assert.Contains(ClassifierRuleIds.AuTfn, preview!.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.CustomRule, preview.UniqueRuleIds);

            // 6. Exports (JSON, CSV, HTML) matching ComplianceView.tsx URLs
            var jsonExport = await client.GetStringAsync("/api/v1/reports/export?format=json");
            Assert.Contains("manifestSha256", jsonExport, StringComparison.Ordinal);

            var csvExport = await client.GetStringAsync("/api/v1/reports/export?format=csv");
            Assert.StartsWith("Severity,Risk,Status,What was found,", csvExport, StringComparison.Ordinal);

            var htmlExport = await client.GetStringAsync("/api/v1/reports/export?format=html&inline=true");
            Assert.Contains("<h1>Data security report</h1>", htmlExport, StringComparison.Ordinal);
            Assert.Contains("The audit log is intact.", htmlExport, StringComparison.Ordinal);
            Assert.Contains("How to fix the most urgent findings", htmlExport, StringComparison.Ordinal);
            Assert.Contains("Copies of sensitive files", htmlExport, StringComparison.Ordinal);

            var sarifExport = await client.GetStringAsync("/api/v1/reports/export?format=sarif");
            Assert.Contains("\"version\": \"2.1.0\"", sarifExport, StringComparison.Ordinal);

            // Filtered exports narrow findings by connectorType and severity
            var s3OnlyCsv = await client.GetStringAsync("/api/v1/reports/export?format=csv&connectorType=aws-s3");
            Assert.Contains("Amazon S3", s3OnlyCsv, StringComparison.Ordinal);
            Assert.DoesNotContain("Azure Blob Storage", s3OnlyCsv, StringComparison.Ordinal);
            Assert.DoesNotContain("SharePoint and OneDrive", s3OnlyCsv, StringComparison.Ordinal);

            var critSarif = await client.GetStringAsync("/api/v1/reports/export?format=sarif&severity=critical");
            Assert.Contains("\"severity\": \"critical\"", critSarif, StringComparison.Ordinal);
            Assert.DoesNotContain("\"severity\": \"low\"", critSarif, StringComparison.Ordinal);

            // 6b. Sovereign Prometheus / OpenMetrics endpoint (numeric counts only, zero PII/secrets)
            var metrics = await client.GetStringAsync("/api/v1/metrics");
            Assert.Contains("riffle_posture_score{workspace=\"default\"}", metrics, StringComparison.Ordinal);
            Assert.Contains("riffle_findings_open{workspace=\"default\",severity=\"critical\"}", metrics, StringComparison.Ordinal);
            Assert.Contains("riffle_audit_chain_verified{workspace=\"default\"} 1", metrics, StringComparison.Ordinal);
            Assert.DoesNotContain("123 456 782", metrics, StringComparison.Ordinal);
            Assert.DoesNotContain("AKIA", metrics, StringComparison.Ordinal);

            // 7. Compliance platform checks & Assessor Pack ZIP
            var checks = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/alignr/checks"),
                RiffleJsonContext.Default.AlignrChecksResponse);
            Assert.NotNull(checks);
            Assert.True(checks!.TotalChecks > 0);

            var zipBytes = await client.GetByteArrayAsync("/api/v1/alignr/assessor-pack");
            using (var ms = new MemoryStream(zipBytes))
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Read))
            {
                Assert.NotNull(zip.GetEntry("manifest.json"));
                Assert.NotNull(zip.GetEntry("alignr-checks.json"));
                Assert.NotNull(zip.GetEntry("duplicate-clusters.json"));
                Assert.NotNull(zip.GetEntry("audit-log.json"));
            }

            // 7b. Cross-store duplicate shadow-copy clusters endpoint
            var duplicates = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/shadow/duplicates"),
                RiffleJsonContext.Default.CopiesListResponse);
            Assert.NotNull(duplicates);
            Assert.True(duplicates!.Total >= 1);
            Assert.Contains(duplicates.Clusters, c => c.CopyCount >= 2 && c.ConnectorsInvolved.Count >= 2);

            // 7b(ii). Long lists are cut short, and the counts still cover everything.
            var labels = JsonSerializer.Deserialize(await client.GetStringAsync("/api/v1/compliance/labelling-audit?limit=1"), RiffleJsonContext.Default.LabellingAuditResponse)!;
            Assert.Single(labels.MismatchedAssets);
            Assert.True(labels.ActionRequiredCount > 1);
            Assert.Equal(
                (await client.GetStringAsync("/api/v1/compliance/labelling-audit?format=csv")).Split('\n').Length,
                (await client.GetStringAsync("/api/v1/compliance/labelling-audit?format=csv&limit=1")).Split('\n').Length);
            var plan = JsonSerializer.Deserialize(await client.GetStringAsync("/api/v1/remediation/plan?limit=1"), RiffleJsonContext.Default.RemediationPlanResponse)!;
            Assert.Single(plan.Actions);
            Assert.True(plan.UniqueActionsCount > 1);
            var controls = JsonSerializer.Deserialize(await client.GetStringAsync("/api/v1/compliance?limit=1"), RiffleJsonContext.Default.ComplianceSummary)!.Controls;
            var busiest = controls.MaxBy(static c => c.FindingCount)!;
            Assert.True(busiest.FindingCount > 1);
            Assert.Single(busiest.FindingIds);
            var control = JsonSerializer.Deserialize(await client.GetStringAsync($"/api/v1/compliance/controls/{busiest.ControlId}?limit=1"), RiffleJsonContext.Default.ComplianceControlDrilldownResponse)!;
            Assert.Equal((1, busiest.FindingCount), (control.Findings.Count, control.OpenFindingCount));

            var auditResp = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/audit"),
                RiffleJsonContext.Default.AuditLogResponse);
            Assert.NotNull(auditResp);
            Assert.True(auditResp!.ChainVerified);
            Assert.Contains(auditResp.Events, e => e.Action == "report.exported");

            // 7c. Sovereign ISM-1815 Audit Trail CSV & JSON Export
            var auditCsv = await client.GetStringAsync("/api/v1/audit/export?format=csv");
            Assert.StartsWith("When (UTC),Who,What,Details,Workspace,Log intact,Exact time,", auditCsv, StringComparison.Ordinal);
            Assert.Contains("audit.exported", auditCsv, StringComparison.Ordinal);
            Assert.Contains(",Audit log exported,", auditCsv, StringComparison.Ordinal);

            var auditJsonExport = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/audit/export?format=json"),
                RiffleJsonContext.Default.AuditLogResponse);
            Assert.NotNull(auditJsonExport);
            Assert.True(auditJsonExport!.ChainVerified);
            Assert.Contains(auditJsonExport.Events, e => e.Action == "audit.exported");

            // 8. Multi-tenant workspace header, query-string isolation & workspace discovery API
            using var wsReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/findings");
            wsReq.Headers.Add("X-Riffle-Workspace", "other-tenant-ws");
            var wsResp = await client.SendAsync(wsReq);
            var otherFindings = JsonSerializer.Deserialize(
                await wsResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.FindingsListResponse);
            Assert.NotNull(otherFindings);
            Assert.Empty(otherFindings!.Findings);

            var otherJsonExport = await client.GetStringAsync("/api/v1/reports/export?format=json&workspace=other-tenant-ws");
            Assert.Contains("\"findingsTotal\": 0", otherJsonExport, StringComparison.Ordinal);

            var workspacesResp = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/workspaces"),
                RiffleJsonContext.Default.WorkspacesListResponse);
            Assert.NotNull(workspacesResp);
            Assert.Contains(workspacesResp!.Workspaces, w => w.WorkspaceId == "default" && w.SourcesConfigured == 4 && w.OpenFindings > 0);
            Assert.Contains(workspacesResp.Workspaces, w => w.WorkspaceId == "other-tenant-ws" && w.OpenFindings == 0);

            // An unusable name is refused. It must never fall back to another workspace.
            var sourcesBefore = engine.Store.ListSources().Count;
            using var badName = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/sources/{engine.Store.ListSources()[0].Id}");
            badName.Headers.Add("X-Riffle-Workspace", "other tenant");
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(badName)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/findings?workspace=..%2Fdefault")).StatusCode);
            Assert.Equal(sourcesBefore, engine.Store.ListSources().Count);

            // 9. Static SPA & path traversal protection (encoded slash prevents client-side Uri collapse)
            var traversal = await client.GetAsync("/assets/%2e%2e%2f%2e%2e%2fetc%2fpasswd");
            Assert.True(traversal.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.NotFound);
            var traversalBody = await traversal.Content.ReadAsStringAsync();
            Assert.DoesNotContain("root:", traversalBody, StringComparison.Ordinal);

            if (Directory.Exists(webDist))
            {
                var spaHtml = await client.GetStringAsync("/");
                Assert.Contains("<div id=\"root\"", spaHtml, StringComparison.Ordinal);
            }
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task LiveKestrelServer_EnforcesBodySizeLimitsAndRateLimitingOnExpensiveEndpoints()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var options = new RiffleServerOptions(
            Host: "127.0.0.1",
            Port: 0,
            RateLimitRequestsPerMinute: 3,
            MaxRequestBodyBytes: 8 * 1024);

        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. Oversized body (> 8 KiB) must be rejected cleanly with HTTP 413
            var oversizedJson = JsonSerializer.Serialize(
                new ClassifyPreviewRequest("big.txt", new string('A', 12 * 1024)),
                RiffleJsonContext.Default.ClassifyPreviewRequest);
            var tooLargeResp = await client.PostAsync(
                "/api/v1/classify/preview",
                new StringContent(oversizedJson, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooLargeResp.StatusCode);

            // An assessor pack is far bigger than anything else, so the limit for the rest does not apply to it.
            using var bigPack = new ByteArrayContent(new byte[200 * 1024]);
            using var bigPackResp = await client.PostAsync("/api/v1/alignr/assessor-pack/verify", bigPack);
            Assert.Equal(HttpStatusCode.OK, bigPackResp.StatusCode);

            // 2. Three valid preview requests succeed; the fourth triggers HTTP 429 + Retry-After
            var smallJson = JsonSerializer.Serialize(
                new ClassifyPreviewRequest("small.txt", "TFN: 123 456 782"),
                RiffleJsonContext.Default.ClassifyPreviewRequest);

            for (var i = 0; i < 3; i++)
            {
                var okResp = await client.PostAsync(
                    "/api/v1/classify/preview",
                    new StringContent(smallJson, Encoding.UTF8, "application/json"));
                Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
            }

            var throttled = await client.PostAsync(
                "/api/v1/classify/preview",
                new StringContent(smallJson, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.TooManyRequests, throttled.StatusCode);
            Assert.True(throttled.Headers.Contains("Retry-After"));

            // 3. Health endpoint remains unaffected by compute rate limiting
            var health = await client.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task ScanScheduler_ScansAllConfiguredTenantWorkspacesIndependently()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-sched-{Guid.NewGuid():N}");
        var dirA = Path.Combine(tempDir, "tenant-a");
        var dirB = Path.Combine(tempDir, "tenant-b");
        Directory.CreateDirectory(dirA);
        Directory.CreateDirectory(dirB);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(dirA, "a.txt"), "Employee TFN: 123 456 782");
            await File.WriteAllTextAsync(Path.Combine(dirB, "b.txt"), "Citizen Medicare: 2428 77910 1");

            using var store = new SqliteRiffleStore(Path.Combine(tempDir, "sched.db"));
            var engine = new RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Tenant A", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: dirA)), "tenant-a");
            engine.CreateSource(new CreateSourceRequest("Tenant B", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: dirB)), "tenant-b");

            using var scheduler = new RiffleScanScheduler(engine, TimeSpan.FromMinutes(10), Microsoft.Extensions.Logging.Abstractions.NullLogger<RiffleScanScheduler>.Instance);
            var scannedWorkspaces = await scheduler.RunScheduledPassAsync();
            Assert.Equal(2, scannedWorkspaces);

            var overviews = engine.ListWorkspaceOverviews();
            Assert.Contains(overviews.Workspaces, w => w.WorkspaceId == "tenant-a" && w.OpenFindings == 1);
            Assert.Contains(overviews.Workspaces, w => w.WorkspaceId == "tenant-b" && w.OpenFindings == 1);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task EntitlementExportAndAssetDetailApi_ReturnsFilteredEntitlementsAndAssetDrilldown()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        var options = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. Entitlement matrix JSON & anonymous scope filter
            var allEntJson = await client.GetStringAsync("/api/v1/graph/export?format=json");
            var allEnt = JsonSerializer.Deserialize(allEntJson, RiffleJsonContext.Default.EntitlementMatrixExport)!;
            Assert.True(allEnt.TotalEntitlements > 0);
            Assert.Equal(allEnt.TotalEntitlements, allEnt.Entitlements.Count);

            var anonEntJson = await client.GetStringAsync("/api/v1/graph/export?format=json&scope=anonymous");
            var anonEnt = JsonSerializer.Deserialize(anonEntJson, RiffleJsonContext.Default.EntitlementMatrixExport)!;
            Assert.True(anonEnt.TotalEntitlements > 0);
            Assert.All(anonEnt.Entitlements, r => Assert.True(r.Anonymous));

            // 2. Entitlement matrix CSV & invalid format rejection
            var csv = await client.GetStringAsync("/api/v1/graph/export?format=csv");
            Assert.Contains("Who,What they are,Anyone,Outside the organisation,How,Route", csv, StringComparison.Ordinal);
            Assert.True(csv.Split('\n').Length > 2);

            var badFmt = await client.GetAsync("/api/v1/graph/export?format=xml");
            Assert.Equal(HttpStatusCode.BadRequest, badFmt.StatusCode);

            // 3. Single-asset drilldown API returns Asset, Findings, AccessPaths, and DuplicateSiblings
            var assetsList = engine.Store.ListAssets("default");
            var sensitiveAsset = assetsList.First(a => a.IsSensitive && a.ReachablePrincipalCount > 0);

            var detailJson = await client.GetStringAsync($"/api/v1/assets/{Uri.EscapeDataString(sensitiveAsset.Id)}");
            var detail = JsonSerializer.Deserialize(detailJson, RiffleJsonContext.Default.AssetDetailResponse)!;
            Assert.Equal(sensitiveAsset.Id, detail.Asset.Id);
            Assert.NotEmpty(detail.Findings);
            Assert.NotEmpty(detail.AccessPaths);

            var missing = await client.GetAsync("/api/v1/assets/asset-does-not-exist");
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);

            // 4. OpenAPI 3.1.0 specification and System Diagnostics endpoints
            var openApiRaw = await client.GetStringAsync("/api/v1/openapi.json");
            using var openApiDoc = JsonDocument.Parse(openApiRaw);
            Assert.Equal("3.1.0", openApiDoc.RootElement.GetProperty("openapi").GetString());
            var pathsEl = openApiDoc.RootElement.GetProperty("paths");
            Assert.True(pathsEl.TryGetProperty("/api/v1/alignr/assessor-pack", out _));
            Assert.True(pathsEl.TryGetProperty("/api/v1/graph/export", out _));
            Assert.True(pathsEl.TryGetProperty("/api/v1/system/diagnostics", out _));

            var diagRaw = await client.GetStringAsync("/api/v1/system/diagnostics");
            var diag = JsonSerializer.Deserialize(diagRaw, RiffleJsonContext.Default.SystemDiagnosticsResponse)!;
            Assert.Equal(ComplianceCatalogue.Controls.Count, diag.ComplianceControlsCount);
            Assert.Equal(74, diag.RegisteredConnectors.Count);
            Assert.Contains(ConnectorTypes.AwsSsmParams, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AzureAppConfig, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AwsSecretsMgr, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AzureKeyVaultPosture, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GcpSecretMgr, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.Neo4jGraph, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AwsDynamoDb, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AzureCosmosDb, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GcpFirestore, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AwsRdsPosture, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AzureSqlPosture, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AwsKmsPosture, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GitRepo, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GcsBucket, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.WebDavStore, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ConfluenceDc, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GitLabRepo, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.BitbucketDc, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.JiraDc, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.OpenSearchIndex, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GitHubEnterprise, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.MattermostChat, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.OciRegistry, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ArtifactRepo, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ConsulKv, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.M365TeamsMail, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.K8sCluster, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ServiceNowItsm, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GiteaRepo, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.SchemaRegistry, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.SlackWorkspace, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AzureDevOps, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.AirflowVars, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GoogleDrive, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.DatabricksWs, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.JenkinsCi, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ZendeskSupport, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.GrafanaDashboards, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.BoxEnterprise, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.CouchDbStore, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.NomadJobs, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.RedmineItsm, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.SonarQubeCode, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.PrometheusRules, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.DropboxBusiness, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.NotionWorkspace, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ClickHouseDb, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.VaultPosture, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.MetabaseBi, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.SupersetBi, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.SentryEvents, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.EtcdKv, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.TrinoLakehouse, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.KafkaConnect, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.ArgoCdGitOps, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.LokiLogs, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.SnowflakeWarehouse, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.BigQueryWarehouse, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.TerraformCloud, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.RabbitMqBroker, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.PostgRestApi, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.OctopusDeploy, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.BuildkiteCi, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.HasuraGraphql, diag.RegisteredConnectors);
            Assert.Contains(ConnectorTypes.CassandraStargate, diag.RegisteredConnectors);
            Assert.False(diag.Sovereignty.OutboundTelemetryEnabled);
            Assert.True(diag.WorkingSetMiB > 0);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task WorkspaceConfigBundle_ExportsAndImportsAcrossIsolatedWorkspacesCleanly()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        engine.SavePolicy(WorkspaceScanPolicy.Default() with
        {
            StaleThresholdDays = 90,
            RetainLastNScans = 20,
            CustomRules = [new CustomClassifierRule("OP-CANBERRA", "Operation Codename", @"OP-CBR-\d{4}", Severities.High)],
            PurviewLabelPspfMap = new Dictionary<string, string> { ["guid-agency-secret"] = PspfLevels.Protected },
            Suppressions = [new SuppressionRule("sup-payroll", "*payroll*", ClassifierRuleIds.AuTfn, "Approved HR Vault", "ciso", "2028-01-01T00:00:00Z")],
        }, "staging-env");

        engine.CreateSource(new CreateSourceRequest("Staging GCS", ConnectorTypes.GcsBucket, true, new SourceSettings(Mode: "fixture", Region: "australia-southeast1")), "staging-env");
        engine.CreateSource(new CreateSourceRequest("Staging Git", ConnectorTypes.GitRepo, true, new SourceSettings(Mode: "fixture", PublicAccess: false)), "staging-env");

        var options = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. Export portable config bundle from staging-env
            using var exportReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/workspace/config-bundle");
            exportReq.Headers.Add("X-Riffle-Workspace", "staging-env");
            var exportResp = await client.SendAsync(exportReq);
            Assert.Equal(HttpStatusCode.OK, exportResp.StatusCode);
            var bundleJson = await exportResp.Content.ReadAsStringAsync();
            var bundle = JsonSerializer.Deserialize(bundleJson, RiffleJsonContext.Default.WorkspaceConfigBundle)!;
            Assert.Equal("riffle.workspace-config.v1", bundle.SchemaVersion);
            Assert.Equal(2, bundle.Sources.Count);

            // 2. Import into fresh protected-prod workspace
            using var importReq1 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/workspace/config-bundle")
            {
                Content = new StringContent(bundleJson, Encoding.UTF8, "application/json"),
            };
            importReq1.Headers.Add("X-Riffle-Workspace", "protected-prod");
            var importResp1 = await client.SendAsync(importReq1);
            Assert.Equal(HttpStatusCode.OK, importResp1.StatusCode);
            var res1 = JsonSerializer.Deserialize(await importResp1.Content.ReadAsStringAsync(), RiffleJsonContext.Default.WorkspaceConfigImportResult)!;
            Assert.True(res1.PolicyUpdated);
            Assert.Equal(2, res1.SourcesAdded);
            Assert.Equal(0, res1.SourcesUpdated);

            var prodPolicy = engine.GetPolicy("protected-prod");
            Assert.Equal(90, prodPolicy.StaleThresholdDays);
            Assert.Single(prodPolicy.CustomRules);
            Assert.Single(prodPolicy.Suppressions!);
            Assert.Equal(PspfLevels.Protected, prodPolicy.PurviewLabelPspfMap!["guid-agency-secret"]);

            // 3. Re-importing updates existing sources without duplicating them
            using var importReq2 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/workspace/config-bundle")
            {
                Content = new StringContent(bundleJson, Encoding.UTF8, "application/json"),
            };
            importReq2.Headers.Add("X-Riffle-Workspace", "protected-prod");
            var importResp2 = await client.SendAsync(importReq2);
            var res2 = JsonSerializer.Deserialize(await importResp2.Content.ReadAsStringAsync(), RiffleJsonContext.Default.WorkspaceConfigImportResult)!;
            Assert.Equal(0, res2.SourcesAdded);
            Assert.Equal(2, res2.SourcesUpdated);
            Assert.Equal(2, engine.ListSources("protected-prod").Count);

            // 4. Verify ISM-1815 audit events on both workspaces
            Assert.Contains(engine.GetAuditLog("staging-env", 20).Events, e => e.Action == "workspace.config_exported");
            Assert.Contains(engine.GetAuditLog("protected-prod", 20).Events, e => e.Action == "workspace.config_imported");
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task FindingSlaBreachesAndPerFindingAuditHistory_TrackRemediationAgeingAndChainOfCustody()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        // Backdate one open critical finding by 12 days (exceeding default 7-day critical SLA)
        var findings = store.ListFindings("default");
        var crit = findings.First(f => f.Severity == Severities.Critical);
        store.UpsertFinding(crit with { FirstSeenAt = DateTimeOffset.UtcNow.AddDays(-12).ToString("O") }, "default");

        var options = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. Dashboard SLA summary + Prometheus gauge report the breached critical finding
            var dashJson = await client.GetStringAsync("/api/v1/dashboard");
            var dash = JsonSerializer.Deserialize(dashJson, RiffleJsonContext.Default.DashboardSummary)!;
            Assert.NotNull(dash.SlaSummary);
            Assert.True(dash.SlaSummary!.BreachedCount >= 1);
            Assert.True(dash.SlaSummary.BreachedCriticalCount >= 1);
            Assert.True(dash.SlaSummary.OldestOpenDays >= 11);

            var metrics = await client.GetStringAsync("/api/v1/metrics");
            Assert.Contains("riffle_findings_sla_breached{workspace=\"default\"} 1", metrics, StringComparison.Ordinal);

            // 2. Triage the finding twice and verify /api/v1/findings/{id}/history returns the exact audit trail
            var triage1 = await client.PatchAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(crit.Id)}",
                new StringContent("""{"status":"in_review","assignee":"secops@agency.gov.au","notes":"Assigned for urgent remediation"}""", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, triage1.StatusCode);

            var triage2 = await client.PatchAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(crit.Id)}",
                new StringContent("""{"status":"remediated","assignee":"secops@agency.gov.au","notes":"Bucket policy locked down"}""", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, triage2.StatusCode);

            var histJson = await client.GetStringAsync($"/api/v1/findings/{Uri.EscapeDataString(crit.Id)}/history");
            var hist = JsonSerializer.Deserialize(histJson, RiffleJsonContext.Default.FindingHistoryResponse)!;
            Assert.Equal(crit.Id, hist.FindingId);
            Assert.Equal(2, hist.TotalEvents);
            Assert.All(hist.Events, e => Assert.Equal("finding.triaged", e.Action));

            // 3. Once remediated, SLA breach count drops cleanly to 0
            var afterMetrics = await client.GetStringAsync("/api/v1/metrics");
            Assert.Contains("riffle_findings_sla_breached{workspace=\"default\"} 0", afterMetrics, StringComparison.Ordinal);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task SiemNdjsonExportAssessorPackVerifyApiAndFindingSuppression_WorkEndToEnd()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        var options = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. SIEM NDJSON export produces valid newline-delimited JSON with zero raw secrets
            var ndjsonResp = await client.GetAsync("/api/v1/reports/export?format=ndjson");
            Assert.Equal(HttpStatusCode.OK, ndjsonResp.StatusCode);
            Assert.Equal("application/x-ndjson", ndjsonResp.Content.Headers.ContentType?.MediaType);
            var ndjson = await ndjsonResp.Content.ReadAsStringAsync();
            var lines = ndjson.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.NotEmpty(lines);
            foreach (var line in lines)
            {
                using var doc = JsonDocument.Parse(line);
                Assert.Equal("riffle.siem-finding.v1", doc.RootElement.GetProperty("schemaVersion").GetString());
                Assert.Equal(JsonValueKind.Object, doc.RootElement.GetProperty("dataCounts").ValueKind);
                Assert.False(doc.RootElement.GetProperty("rawSecretsStored").GetBoolean());
                Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("slaStatus").GetString()));
            }

            // 2. Download Assessor Pack ZIP and verify it via POST /api/v1/alignr/assessor-pack/verify
            var zipBytes = await client.GetByteArrayAsync("/api/v1/alignr/assessor-pack");
            using (var validContent = new ByteArrayContent(zipBytes))
            {
                validContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/zip");
                var verifyHttp = await client.PostAsync("/api/v1/alignr/assessor-pack/verify", validContent);
                Assert.Equal(HttpStatusCode.OK, verifyHttp.StatusCode);
                var verified = JsonSerializer.Deserialize(
                    await verifyHttp.Content.ReadAsStringAsync(),
                    RiffleJsonContext.Default.AssessorPackVerificationResult)!;
                Assert.True(verified.Valid, string.Join("; ", verified.Errors));
                Assert.Equal(17, verified.FilesVerified);
                Assert.True(verified.EvidenceSignatureValid);
                Assert.True(verified.AuditChainValid);
            }

            // Tampered ZIP (mutating findings.csv without updating manifest.json) must fail cryptographic verification cleanly
            byte[] tampered;
            using (var ms = new MemoryStream())
            {
                ms.Write(zipBytes);
                ms.Position = 0;
                using (var z = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Update, leaveOpen: true))
                {
                    var csvEntry = z.GetEntry("findings.csv")!;
                    using var sw = new StreamWriter(csvEntry.Open());
                    sw.WriteLine("TAMPERED");
                }
                tampered = ms.ToArray();
            }
            using (var badContent = new ByteArrayContent(tampered))
            {
                badContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/zip");
                var badVerifyHttp = await client.PostAsync("/api/v1/alignr/assessor-pack/verify", badContent);
                Assert.Equal(HttpStatusCode.OK, badVerifyHttp.StatusCode);
                var badResult = JsonSerializer.Deserialize(
                    await badVerifyHttp.Content.ReadAsStringAsync(),
                    RiffleJsonContext.Default.AssessorPackVerificationResult)!;
                Assert.False(badResult.Valid);
                Assert.NotEmpty(badResult.Errors);
            }

            // 3. Promote a finding directly into a time-bound SuppressionRule
            var findingsList = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/findings"),
                RiffleJsonContext.Default.FindingsListResponse)!;
            var target = findingsList.Findings[0];

            // Past expiry date must be rejected with HTTP 400
            var pastReq = new SuppressFindingRequest("Invalid past suppression", DateTimeOffset.UtcNow.AddDays(-2).ToString("O"));
            var pastHttp = await client.PostAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(target.Id)}/suppress",
                new StringContent(JsonSerializer.Serialize(pastReq, RiffleJsonContext.Default.SuppressFindingRequest), Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.BadRequest, pastHttp.StatusCode);

            // Valid future suppression succeeds, hides the finding, persists policy rule, and logs ISM-1815 history
            var futureExpiry = DateTimeOffset.UtcNow.AddDays(45).ToString("O");
            var goodReq = new SuppressFindingRequest("Synthetic agency training fixture approved by ASA", futureExpiry);
            var goodHttp = await client.PostAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(target.Id)}/suppress",
                new StringContent(JsonSerializer.Serialize(goodReq, RiffleJsonContext.Default.SuppressFindingRequest), Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, goodHttp.StatusCode);
            var supResp = JsonSerializer.Deserialize(
                await goodHttp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.SuppressFindingResponse)!;

            Assert.Equal(FindingStatuses.Ignored, supResp.Finding.Status);
            Assert.Equal(target.AssetId, supResp.Rule.AssetId);
            Assert.Equal(target.AssetPath, supResp.Rule.PathPattern);
            Assert.Equal(1, supResp.TotalPolicySuppressions);

            var hist = JsonSerializer.Deserialize(
                await client.GetStringAsync($"/api/v1/findings/{Uri.EscapeDataString(target.Id)}/history"),
                RiffleJsonContext.Default.FindingHistoryResponse)!;
            Assert.Contains(hist.Events, e => e.Action == "policy.suppression_created_from_finding");
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task AlignrWorkspaceSnapshotAndConditionalETagCaching_Serve304AndInvalidateOnMutation()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        var options = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var client = LocalClient.For(baseUrl);

            // 1. First fetch returns 200 OK + ETag + full 5-framework alignr snapshot
            var firstResp = await client.GetAsync("/api/v1/alignr/snapshot");
            Assert.Equal(HttpStatusCode.OK, firstResp.StatusCode);
            var etag = firstResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(etag));

            var snap = JsonSerializer.Deserialize(
                await firstResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.AlignrWorkspaceSnapshot)!;
            Assert.Equal("riffle.alignr-snapshot.v1", snap.SchemaVersion);
            Assert.Equal(12, snap.FrameworkReadiness.Count);
            Assert.True(snap.FrameworkReadiness.ContainsKey("SOCI_CIRMP"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("ESSENTIAL_EIGHT"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("STATE_CYBER_AU"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("HEALTH_RECORDS_AU"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("DEFENCE_DISP"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("CDR_OPEN_BANKING"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("APRA_CPS_230"));
            Assert.True(snap.FrameworkReadiness.ContainsKey("DIGITAL_ID"));
            Assert.True(snap.AuditChainVerified);
            Assert.NotEmpty(snap.Checks);
            Assert.NotEmpty(snap.TopBlastRadiusIdentities);
            Assert.False(snap.Sovereignty.RawSecretsStored);

            // 2. Conditional poll with If-None-Match returns 304 Not Modified with zero body bytes
            using (var condReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/alignr/snapshot"))
            {
                condReq.Headers.TryAddWithoutValidation("If-None-Match", etag);
                var condResp = await client.SendAsync(condReq);
                Assert.Equal(HttpStatusCode.NotModified, condResp.StatusCode);
            }

            // 3. OpenAPI 3.1 also supports ETag / 304 Not Modified
            var specResp = await client.GetAsync("/api/v1/openapi.json");
            var specEtag = specResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(specEtag));
            using (var specCond = new HttpRequestMessage(HttpMethod.Get, "/api/v1/openapi.json"))
            {
                specCond.Headers.TryAddWithoutValidation("If-None-Match", specEtag);
                var spec304 = await client.SendAsync(specCond);
                Assert.Equal(HttpStatusCode.NotModified, spec304.StatusCode);
            }

            // 4. Mutate a finding -> ETag must change and return 200 OK with updated snapshot
            var findingId = store.ListFindings("default")[0].Id;
            var triageResp = await client.PatchAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(findingId)}",
                new StringContent("""{"status":"remediated","assignee":"secops@agency.gov.au"}""", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, triageResp.StatusCode);

            using (var staleReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/alignr/snapshot"))
            {
                staleReq.Headers.TryAddWithoutValidation("If-None-Match", etag);
                var freshResp = await client.SendAsync(staleReq);
                Assert.Equal(HttpStatusCode.OK, freshResp.StatusCode);
                Assert.NotEqual(etag, freshResp.Headers.ETag?.Tag);
            }

            // 5. Single-identity blast-radius drilldown API (including ARN/colon-containing IDs)
            var topIdentityId = snap.TopBlastRadiusIdentities[0].IdentityId;
            var idDetailJson = await client.GetStringAsync($"/api/v1/graph/identities/{Uri.EscapeDataString(topIdentityId)}");
            var idDetail = JsonSerializer.Deserialize(idDetailJson, RiffleJsonContext.Default.IdentityDetailResponse)!;
            Assert.Equal(topIdentityId, idDetail.Identity.IdentityId);
            Assert.True(idDetail.TotalReachablePaths > 0);
            Assert.NotEmpty(idDetail.Paths);
            Assert.NotEmpty(idDetail.LinkedFindings);
            Assert.NotEmpty(idDetail.ByConnector);

            var missingId = await client.GetAsync("/api/v1/graph/identities/nonexistent-principal-id");
            Assert.Equal(HttpStatusCode.NotFound, missingId.StatusCode);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task DualKeyRbac_AllowsAuditorReadOnlyEndpointsBlocksMutationsWith403AndLogsAudit()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        var adminKey = "synthetic-admin-operator-key-9911";
        var auditorKey = "synthetic-auditor-readonly-key-4422";

        var options = new RiffleServerOptions(
            Host: "127.0.0.1",
            Port: 0,
            DbPath: ":memory:",
            ApiKey: adminKey,
            ReadOnlyApiKey: auditorKey);
        await using var app = RiffleApiHost.BuildApp(engine, options);
        await app.StartAsync();

        try
        {
            var baseUrl = app.Urls.Single();
            using var anonClient = LocalClient.For(baseUrl);
            using var auditorClient = LocalClient.For(baseUrl);
            auditorClient.DefaultRequestHeaders.Add("X-API-Key", auditorKey);
            using var adminClient = LocalClient.For(baseUrl);
            adminClient.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminKey);

            // 1. Unauthenticated fails with 401
            Assert.Equal(HttpStatusCode.Unauthorized, (await anonClient.GetAsync("/api/v1/dashboard")).StatusCode);

            // 2. Read-only auditor key succeeds on GET + read-only POST (preview)
            Assert.Equal(HttpStatusCode.OK, (await auditorClient.GetAsync("/api/v1/dashboard")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await auditorClient.GetAsync("/api/v1/alignr/snapshot")).StatusCode);
            var previewResp = await auditorClient.PostAsync(
                "/api/v1/classify/preview",
                new StringContent("""{"filename":"test.txt","content":"TFN: 123 456 782"}""", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, previewResp.StatusCode);

            var diag = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/system/diagnostics"),
                RiffleJsonContext.Default.SystemDiagnosticsResponse)!;
            Assert.True(diag.AuthEnabled);
            Assert.True(diag.ReadOnlyKeyEnabled);

            // 3. Read-only auditor key is blocked with 403 Forbidden on mutating endpoints
            var findingId = store.ListFindings("default")[0].Id;
            var blockedPatch = await auditorClient.PatchAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(findingId)}",
                new StringContent("""{"status":"remediated"}""", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.Forbidden, blockedPatch.StatusCode);

            var blockedPost = await auditorClient.PostAsync(
                "/api/v1/scans",
                new StringContent("{}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.Forbidden, blockedPost.StatusCode);

            // 4. ISM-1815 audit trail logged auth.forbidden_readonly_key
            var audit = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/audit"),
                RiffleJsonContext.Default.AuditLogResponse)!;
            Assert.True(audit.ChainVerified);
            Assert.Contains(audit.Events, e => e.Action == "auth.forbidden_readonly_key");

            // 5. Operator admin key succeeds on mutation
            var okPatch = await adminClient.PatchAsync(
                $"/api/v1/findings/{Uri.EscapeDataString(findingId)}",
                new StringContent("""{"status":"in_review","assignee":"secops@agency.gov.au"}""", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, okPatch.StatusCode);

            // 6. Quantitative posture analytics + ETag 304 + Sensitive Asset Inventory Register CSV export
            var analyticsResp = await auditorClient.GetAsync("/api/v1/analytics/posture");
            Assert.Equal(HttpStatusCode.OK, analyticsResp.StatusCode);
            var analyticsEtag = analyticsResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(analyticsEtag));
            var analytics = JsonSerializer.Deserialize(
                await analyticsResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.PostureAnalyticsResponse)!;
            Assert.NotEmpty(analytics.ByDataClass);
            Assert.NotEmpty(analytics.TopRiskRepositories);
            Assert.NotEmpty(analytics.ByExposureType);

            using (var condAnalytics = new HttpRequestMessage(HttpMethod.Get, "/api/v1/analytics/posture"))
            {
                condAnalytics.Headers.TryAddWithoutValidation("If-None-Match", analyticsEtag);
                Assert.Equal(HttpStatusCode.NotModified, (await auditorClient.SendAsync(condAnalytics)).StatusCode);
            }

            // 6b. Historical posture trends + ETag 304
            var trendsResp = await auditorClient.GetAsync("/api/v1/analytics/trends");
            Assert.Equal(HttpStatusCode.OK, trendsResp.StatusCode);
            var trendsEtag = trendsResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(trendsEtag));
            var trends = JsonSerializer.Deserialize(
                await trendsResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.PostureTrendsResponse)!;
            Assert.True(trends.TotalCompletedScans >= 1);
            Assert.NotEmpty(trends.Points);
            Assert.Equal(trends.Points[^1].PostureScore, trends.LatestPostureScore);

            using (var condTrends = new HttpRequestMessage(HttpMethod.Get, "/api/v1/analytics/trends"))
            {
                condTrends.Headers.TryAddWithoutValidation("If-None-Match", trendsEtag);
                Assert.Equal(HttpStatusCode.NotModified, (await auditorClient.SendAsync(condTrends)).StatusCode);
            }

            var invCsv = await auditorClient.GetStringAsync("/api/v1/reports/export?format=inventory-csv");
            Assert.Contains("Item,Where,Source,Path,Sensitive,Read", invCsv, StringComparison.Ordinal);
            Assert.True(invCsv.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length >= 4);

            // 7. OAIC Notifiable Data Breaches (Part IIIC) triage helper + ETag 304 + export format=ndb-json
            var ndbResp = await auditorClient.GetAsync("/api/v1/compliance/ndb-triage");
            Assert.Equal(HttpStatusCode.OK, ndbResp.StatusCode);
            var ndbEtag = ndbResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(ndbEtag));
            var ndb = JsonSerializer.Deserialize(
                await ndbResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.NdbTriageReport)!;
            Assert.Equal("riffle.oaic-ndb-triage.v1", ndb.SchemaVersion);
            Assert.Equal("likely-eligible", ndb.RiskTier);
            Assert.True(ndb.LikelyEligibleDataBreach);
            Assert.Equal(30, ndb.StatutoryAssessmentWindowDays);
            Assert.True(ndb.ExposedPersonalInfoAssets > 0);
            Assert.NotEmpty(ndb.ExposedIdentifiers);
            Assert.NotEmpty(ndb.AffectedRepositories);
            Assert.Equal(5, ndb.StatutoryChecklist.Count);

            using (var condNdb = new HttpRequestMessage(HttpMethod.Get, "/api/v1/compliance/ndb-triage"))
            {
                condNdb.Headers.TryAddWithoutValidation("If-None-Match", ndbEtag);
                Assert.Equal(HttpStatusCode.NotModified, (await auditorClient.SendAsync(condNdb)).StatusCode);
            }

            var ndbExportRaw = await auditorClient.GetStringAsync("/api/v1/reports/export?format=ndb-json");
            Assert.Contains("\"likelyEligibleDataBreach\": true", ndbExportRaw, StringComparison.Ordinal);

            // 7a. Consolidated Deduplicated Remediation Plan API (JSON + ETag 304 + Markdown)
            var remResp = await auditorClient.GetAsync("/api/v1/remediation/plan?format=json");
            Assert.Equal(HttpStatusCode.OK, remResp.StatusCode);
            var remEtag = remResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(remEtag));
            var remPlan = JsonSerializer.Deserialize(
                await remResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.RemediationPlanResponse)!;
            Assert.Equal("riffle.remediation-plan.v1", remPlan.SchemaVersion);
            Assert.True(remPlan.UniqueActionsCount > 0);
            Assert.NotEmpty(remPlan.Actions);

            using (var condRem = new HttpRequestMessage(HttpMethod.Get, "/api/v1/remediation/plan?format=json"))
            {
                condRem.Headers.TryAddWithoutValidation("If-None-Match", remEtag);
                Assert.Equal(HttpStatusCode.NotModified, (await auditorClient.SendAsync(condRem)).StatusCode);
            }

            var remMd = await auditorClient.GetStringAsync("/api/v1/remediation/plan?format=markdown&inline=true");
            Assert.Contains("# Fix list", remMd, StringComparison.Ordinal);
            Assert.Contains("## 1. ", remMd, StringComparison.Ordinal);

            // 7b. Findings & Assets server-side sorting + pagination + Executive HTML Section 8 (OAIC NDB)
            var pagedFindings = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/findings?sortBy=assetName&sortDir=asc&offset=1&limit=2"),
                RiffleJsonContext.Default.FindingsListResponse)!;
            Assert.True(pagedFindings.Total >= 4);
            Assert.Equal(2, pagedFindings.Findings.Count);
            Assert.Equal(2, pagedFindings.Findings.Count);
            Assert.Equal(1, pagedFindings.Offset);
            Assert.Equal(2, pagedFindings.Limit);
            Assert.True(string.Compare(pagedFindings.Findings[0].AssetName, pagedFindings.Findings[1].AssetName, StringComparison.OrdinalIgnoreCase) <= 0);

            var pagedAssets = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/assets?sortBy=sizeBytes&sortDir=desc&limit=3"),
                RiffleJsonContext.Default.AssetsListResponse)!;
            Assert.Equal(3, pagedAssets.Assets.Count);
            Assert.True(pagedAssets.Assets[0].SizeBytes >= pagedAssets.Assets[1].SizeBytes);

            var execHtml = await auditorClient.GetStringAsync("/api/v1/reports/export?format=html&inline=true");
            Assert.Contains("Could this be a notifiable data breach?", execHtml, StringComparison.Ordinal);
            Assert.Contains("Indicators of an eligible data breach", execHtml, StringComparison.Ordinal);

            // 7c. Policy Dry-Run Simulator (auditor-permitted read-only simulation, zero persisted mutation) + NDB fields in alignr snapshot
            var snapDto = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/alignr/snapshot"),
                RiffleJsonContext.Default.AlignrWorkspaceSnapshot)!;
            Assert.Equal("likely-eligible", snapDto.NdbRiskTier);
            Assert.True(snapDto.LikelyEligibleDataBreach);

            var dryRunPayload = JsonSerializer.Serialize(
                WorkspaceScanPolicy.Default() with
                {
                    ExcludePathPatterns = ["*.csv"],
                    MinFindingRiskScore = 80,
                    AllowedRegions = ["australiacentral"],
                },
                RiffleJsonContext.Default.WorkspaceScanPolicy);
            var dryRunResp = await auditorClient.PostAsync(
                "/api/v1/policy/dry-run",
                new StringContent(dryRunPayload, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, dryRunResp.StatusCode);
            var dryRun = JsonSerializer.Deserialize(
                await dryRunResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.PolicyDryRunResult)!;
            Assert.True(dryRun.CurrentOpenFindings > dryRun.ProjectedOpenFindings);
            Assert.True(dryRun.SuppressedByPathExclusions > 0);
            Assert.NotEmpty(dryRun.SampleImpactedFindings);
            Assert.True(dryRun.ProjectedOffshoreRegionFindings > 0); // ap-southeast-2 now outside Canberra-only AllowedRegions!

            // Confirm persisted policy was untouched by dry-run
            var persistedPolicy = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/policy"),
                RiffleJsonContext.Default.WorkspaceScanPolicy)!;
            Assert.Empty(persistedPolicy.ExcludePathPatterns);

            // 8. Workspace purge RBAC (403 auditor, 400 default, 404 missing, 200 isolated pilot purge)
            using (var pilotBoot = new HttpRequestMessage(HttpMethod.Post, "/api/v1/demo/bootstrap"))
            {
                pilotBoot.Headers.TryAddWithoutValidation("X-Riffle-Workspace", "pilot-delete-test");
                Assert.Equal(HttpStatusCode.OK, (await adminClient.SendAsync(pilotBoot)).StatusCode);
            }

            Assert.Equal(HttpStatusCode.Forbidden, (await auditorClient.DeleteAsync("/api/v1/workspaces/pilot-delete-test")).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await adminClient.DeleteAsync("/api/v1/workspaces/default")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await adminClient.DeleteAsync("/api/v1/workspaces/nonexistent-ws")).StatusCode);

            var purgeResp = await adminClient.DeleteAsync("/api/v1/workspaces/pilot-delete-test");
            Assert.Equal(HttpStatusCode.OK, purgeResp.StatusCode);
            var purgeDto = JsonSerializer.Deserialize(
                await purgeResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.WorkspacePurgeResponse)!;
            Assert.True(purgeDto.Purged);
            Assert.Equal("pilot-delete-test", purgeDto.WorkspaceId);

            var workspacesAfter = await auditorClient.GetStringAsync("/api/v1/workspaces");
            Assert.DoesNotContain("pilot-delete-test", workspacesAfter, StringComparison.Ordinal);

            // 9. ITSM Ticket Draft payloads (Jira, ServiceNow, Generic + zero raw PII + 400 invalid format)
            var firstFindingId = pagedFindings.Findings[0].Id;
            var jiraDraft = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync($"/api/v1/findings/{firstFindingId}/ticket-draft?format=jira"),
                RiffleJsonContext.Default.FindingTicketDraftResponse)!;
            Assert.Equal("riffle.itsm-ticket-draft.v1", jiraDraft.SchemaVersion);
            Assert.Equal("jira", jiraDraft.Format);
            Assert.Equal("Security Finding", jiraDraft.PlatformFields["issuetype"]);
            Assert.NotNull(jiraDraft.SlaDueDate);
            Assert.DoesNotContain("123 456 782", jiraDraft.Description, StringComparison.Ordinal);

            var snowDraft = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync($"/api/v1/findings/{firstFindingId}/ticket-draft?format=servicenow"),
                RiffleJsonContext.Default.FindingTicketDraftResponse)!;
            Assert.Equal("incident", snowDraft.PlatformFields["table"]);
            Assert.Equal(HttpStatusCode.BadRequest, (await auditorClient.GetAsync($"/api/v1/findings/{firstFindingId}/ticket-draft?format=invalid")).StatusCode);

            // 10. Scheduler status + Manual Scan History Prune (403 auditor, 200 admin pruning extra scan + ISM-1815 audit)
            var schedStatus = JsonSerializer.Deserialize(
                await auditorClient.GetStringAsync("/api/v1/scheduler/status"),
                RiffleJsonContext.Default.SchedulerStatusResponse)!;
            Assert.False(schedStatus.Enabled);
            Assert.Contains(schedStatus.Workspaces, w => w.WorkspaceId == "default" && w.EnabledSources > 0);

            Assert.Equal(HttpStatusCode.Forbidden, (await auditorClient.PostAsync("/api/v1/scans/prune", new StringContent("{\"retainLastN\":1}", Encoding.UTF8, "application/json"))).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await adminClient.PostAsync("/api/v1/scans", new StringContent("{}", Encoding.UTF8, "application/json"))).StatusCode);
            var pruneResp = await adminClient.PostAsync("/api/v1/scans/prune", new StringContent("{\"retainLastN\":1}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, pruneResp.StatusCode);
            var pruneDto = JsonSerializer.Deserialize(
                await pruneResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.PruneScansResponse)!;
            Assert.Equal(1, pruneDto.RetainedLimit);
            Assert.True(pruneDto.PrunedCount >= 1);
            Assert.Equal(1, pruneDto.RemainingScans);

            var auditAfterPrune = await auditorClient.GetStringAsync("/api/v1/audit?limit=10");
            Assert.Contains("retention.manual_prune", auditAfterPrune, StringComparison.Ordinal);

            // 11. Multi-workspace Fleet Executive Summary API + conditional ETag/304
            var fleetResp = await auditorClient.GetAsync("/api/v1/fleet/summary");
            Assert.Equal(HttpStatusCode.OK, fleetResp.StatusCode);
            var fleetEtag = fleetResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(fleetEtag));
            var fleetDto = JsonSerializer.Deserialize(
                await fleetResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.FleetExecutiveSummaryResponse)!;
            Assert.Equal("riffle.fleet-summary.v1", fleetDto.SchemaVersion);
            Assert.True(fleetDto.TotalWorkspaces >= 1);
            Assert.Equal(12, fleetDto.FrameworkAverageReadiness.Count);
            Assert.True(fleetDto.AllAuditChainsVerified);

            using var fleet304Req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/fleet/summary");
            fleet304Req.Headers.TryAddWithoutValidation("If-None-Match", fleetEtag);
            Assert.Equal(HttpStatusCode.NotModified, (await auditorClient.SendAsync(fleet304Req)).StatusCode);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task ConcurrentScanOnSameWorkspace_ReturnsHttp409Conflict()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var slowHandler = new BlockingHttpHandler(entered, release);
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store, httpHandler: slowHandler);

        engine.CreateSource(new CreateSourceRequest(
            "Slow Live GitLab",
            ConnectorTypes.GitLabRepo,
            true,
            new SourceSettings(Mode: "live", EndpointUrl: "https://gitlab.sovereign.gov.au")));

        var opts = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, opts);
        await app.StartAsync();

        try
        {
            using var client = LocalClient.For(app.Urls.Single());

            var firstScanTask = client.PostAsync("/api/v1/scans", new StringContent("{}", Encoding.UTF8, "application/json"));
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.True(engine.IsScanRunning("default"));
            var conflictResp = await client.PostAsync("/api/v1/scans", new StringContent("{}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.Conflict, conflictResp.StatusCode);

            release.SetResult();
            var firstResp = await firstScanTask;
            Assert.Equal(HttpStatusCode.OK, firstResp.StatusCode);
            Assert.False(engine.IsScanRunning("default"));
        }
        finally
        {
            release.TrySetResult();
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task ComplianceMatrixCsvAndStandaloneSignatureVerifier_Exports22ControlsAndDetectsTampering()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        var adminKey = "synthetic-admin-key-2026";
        var auditorKey = "synthetic-auditor-key-2026";
        var opts = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:", ApiKey: adminKey, ReadOnlyApiKey: auditorKey);
        await using var app = RiffleApiHost.BuildApp(engine, opts);
        await app.StartAsync();

        try
        {
            using var auditorClient = LocalClient.For(app.Urls.Single());
            auditorClient.DefaultRequestHeaders.Add("X-API-Key", auditorKey);

            // 1. Export 37-control Regulatory Compliance Matrix CSV
            var csv = await auditorClient.GetStringAsync("/api/v1/reports/export?format=compliance-csv");
            var lines = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(ComplianceCatalogue.Controls.Count + 1, lines.Length);
            Assert.StartsWith("Framework,Control,Section,Title,Result,", lines[0], StringComparison.Ordinal);
            Assert.All(ComplianceCatalogue.FrameworkLabels.Values, label => Assert.Contains(label, csv, StringComparison.Ordinal));
            Assert.Contains("DIGITAL-ID-4.21", csv, StringComparison.Ordinal);
            Assert.Contains("CPS-230-28", csv, StringComparison.Ordinal);
            Assert.Contains("CDR-PS-12", csv, StringComparison.Ordinal);
            Assert.Contains("DSPF-10.1", csv, StringComparison.Ordinal);
            Assert.Contains("HI-ACT-27", csv, StringComparison.Ordinal);
            Assert.Contains("NSW-CSP-1.8", csv, StringComparison.Ordinal);

            // 2. Download SignedEvidencePack JSON and verify intact signature via read-only auditor key
            var signedJson = await auditorClient.GetStringAsync("/api/v1/reports/export?format=json");
            var okResp = await auditorClient.PostAsync(
                "/api/v1/reports/verify-signature",
                new StringContent(signedJson, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
            var okResult = JsonSerializer.Deserialize(
                await okResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.EvidenceSignatureVerificationResult)!;
            Assert.True(okResult.Valid);
            Assert.Equal(okResult.ExpectedSha256, okResult.ActualSha256);
            Assert.Null(okResult.Error);
            Assert.True(okResult.FindingsCount > 0);

            // 3. Tamper with organisationName -> must detect SHA-256 mismatch
            var tamperedJson = signedJson.Replace("Your organisation", "Tampered Org Name", StringComparison.Ordinal);
            Assert.NotEqual(signedJson, tamperedJson);
            var badResp = await auditorClient.PostAsync(
                "/api/v1/reports/verify-signature",
                new StringContent(tamperedJson, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, badResp.StatusCode);
            var badResult = JsonSerializer.Deserialize(
                await badResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.EvidenceSignatureVerificationResult)!;
            Assert.False(badResult.Valid);
            Assert.NotEqual(badResult.ExpectedSha256, badResult.ActualSha256);
            Assert.NotNull(badResult.Error);

            // 4. Malformed JSON must fail cleanly with valid=false (no HTTP 500)
            var malformedResp = await auditorClient.PostAsync(
                "/api/v1/reports/verify-signature",
                new StringContent("{broken-json", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, malformedResp.StatusCode);
            var malformedResult = JsonSerializer.Deserialize(
                await malformedResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.EvidenceSignatureVerificationResult)!;
            Assert.False(malformedResult.Valid);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task AssetLabelRecommendationApiAndOfflineEvidencePackDiff_DetectMismatchesAndNewFindings()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        await engine.BootstrapDemoTenancyAsync();

        var opts = new RiffleServerOptions(Host: "127.0.0.1", Port: 0, DbPath: ":memory:");
        await using var app = RiffleApiHost.BuildApp(engine, opts);
        await app.StartAsync();

        try
        {
            using var client = LocalClient.For(app.Urls.Single());

            // 1. Under-labelled PROTECTED brief (declared OFFICIAL, content PROTECTED) -> actionRequired=true, alignmentStatus=under-labelled
            var assets = store.ListAssets("default");
            var protectedBrief = assets.First(a => a.Name == "PROTECTED-Hosting-Transition-Brief.txt");
            var recJson = await client.GetStringAsync($"/api/v1/assets/{Uri.EscapeDataString(protectedBrief.Id)}/label-recommendation");
            var rec = JsonSerializer.Deserialize(recJson, RiffleJsonContext.Default.AssetLabelRecommendation)!;
            Assert.Equal("riffle.label-recommendation.v1", rec.SchemaVersion);
            Assert.Equal(PspfLevels.Protected, rec.RecommendedPspfLevel);
            Assert.Equal("under-labelled", rec.AlignmentStatus);
            Assert.True(rec.ActionRequired);
            Assert.Contains("Set-FileLabel", rec.RemediationCommand, StringComparison.Ordinal);

            // Clean public FAQ -> compliant, actionRequired=false
            var publicFaq = assets.First(a => a.Name == "Agency-FAQ.txt");
            var cleanRec = JsonSerializer.Deserialize(
                await client.GetStringAsync($"/api/v1/assets/{Uri.EscapeDataString(publicFaq.Id)}/label-recommendation"),
                RiffleJsonContext.Default.AssetLabelRecommendation)!;
            Assert.Equal(PspfLevels.Official, cleanRec.RecommendedPspfLevel);
            Assert.Equal("compliant", cleanRec.AlignmentStatus);
            Assert.False(cleanRec.ActionRequired);

            // Missing asset returns 404
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/assets/nonexistent-asset/label-recommendation")).StatusCode);

            // 2. Offline SignedEvidencePack diff computes new, resolved, and unchanged findings cleanly
            var baselinePack = EvidenceExporter.BuildSignedEvidencePack(
                "Agency",
                store.GetLatestScan("default"),
                assets,
                store.ListFindings("default"),
                engine.GetComplianceSummary("default"),
                engine.GetGraph("default"));

            // Add a new ServiceNow fixture source + rescan to produce new findings, and remediate 1 baseline finding
            var firstFinding = store.ListFindings("default")[0];
            engine.UpdateFinding(firstFinding.Id, new UpdateFindingRequest(Status: FindingStatuses.Remediated));
            var snowSrc = engine.CreateSource(new CreateSourceRequest("Snow", ConnectorTypes.ServiceNowItsm, true, new SourceSettings(Mode: "fixture")));
            await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [snowSrc.Id], Incremental: false));

            var currentPack = EvidenceExporter.BuildSignedEvidencePack(
                "Agency",
                store.GetLatestScan("default"),
                store.ListAssets("default"),
                store.ListFindings("default"),
                engine.GetComplianceSummary("default"),
                engine.GetGraph("default"));

            var diff = EvidenceExporter.DiffSignedEvidencePacks(baselinePack, currentPack);
            Assert.Equal("riffle.evidence-diff.v1", diff.SchemaVersion);
            Assert.True(diff.NewFindingsCount >= 2);
            Assert.Equal(1, diff.ResolvedFindingsCount);
            Assert.True(diff.UnchangedFindingsCount >= 1);
            Assert.Contains(diff.NewFindings, f => f.ConnectorType == ConnectorTypes.ServiceNowItsm);
            Assert.Contains(diff.ResolvedFindings, f => f.Id == firstFinding.Id);

            // 3. Executive Board / CISO Brief Markdown export includes all 6 frameworks & zero raw secrets
            var briefMd = await client.GetStringAsync("/api/v1/reports/export?format=board-brief-md");
            Assert.StartsWith("# Data security brief: ", briefMd, StringComparison.Ordinal);
            foreach (var part in new[] { "## In short", "## What to do first", "## Who can reach the most", "## Australian obligations", "## How far to rely on this" })
            {
                Assert.Contains(part, briefMd, StringComparison.Ordinal);
            }

            foreach (var framework in ComplianceCatalogue.Frameworks) Assert.Contains($"| {framework.Label} |", briefMd, StringComparison.Ordinal);
            Assert.DoesNotContain("(s)", briefMd, StringComparison.Ordinal);
            Assert.Matches(@"- Exposed personal information: an estimated \*\*\d+ records?\*\* in \d+ items?\. The most common: [A-Z][A-Za-z ]+ \(\d+\)", briefMd);
            Assert.DoesNotContain("123 456 782", briefMd, StringComparison.Ordinal);
            Assert.DoesNotContain("865 414 088", briefMd, StringComparison.Ordinal);

            // 4. Workspace-Wide PSPF & Purview Sensitivity Labelling Audit API + ETag/304 + HTML Section 9
            var auditResp = await client.GetAsync("/api/v1/compliance/labelling-audit");
            Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
            var auditEtag = auditResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(auditEtag));
            var labellingAudit = JsonSerializer.Deserialize(
                await auditResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.LabellingAuditResponse)!;
            Assert.Equal("riffle.labelling-audit.v1", labellingAudit.SchemaVersion);
            Assert.True(labellingAudit.TotalAssets >= 3);
            Assert.True(labellingAudit.ActionRequiredCount >= 1);
            Assert.True(labellingAudit.AlignmentPercent is >= 0 and <= 100);
            Assert.NotEmpty(labellingAudit.MismatchedAssets);
            Assert.All(labellingAudit.MismatchedAssets, m => Assert.False(string.IsNullOrWhiteSpace(m.RecommendedPurviewLabel)));

            using var condReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/compliance/labelling-audit");
            condReq.Headers.IfNoneMatch.ParseAdd(auditEtag);
            var notMod = await client.SendAsync(condReq);
            Assert.Equal(HttpStatusCode.NotModified, notMod.StatusCode);

            var filteredAudit = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/compliance/labelling-audit?connectorType=servicenow-itsm"),
                RiffleJsonContext.Default.LabellingAuditResponse)!;
            Assert.All(filteredAudit.MismatchedAssets, m => Assert.Equal(ConnectorTypes.ServiceNowItsm, m.ConnectorType));

            var htmlReport = await client.GetStringAsync("/api/v1/reports/export?format=html");
            Assert.Contains("Protective markings and sensitivity labels", htmlReport, StringComparison.Ordinal);
            Assert.Contains("Preparing for an IRAP assessment", htmlReport, StringComparison.Ordinal);

            // 5. Cross-Workspace Fleet CSV Export + ETag/304
            var fleetCsvResp = await client.GetAsync("/api/v1/fleet/summary?format=csv");
            Assert.Equal(HttpStatusCode.OK, fleetCsvResp.StatusCode);
            Assert.Equal("text/csv", fleetCsvResp.Content.Headers.ContentType?.MediaType);
            var fleetEtag = fleetCsvResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(fleetEtag));
            var fleetCsv = await fleetCsvResp.Content.ReadAsStringAsync();
            Assert.Contains("Workspace,Posture score", fleetCsv, StringComparison.Ordinal);
            Assert.Contains("default,", fleetCsv, StringComparison.Ordinal);

            using var fleetCond = new HttpRequestMessage(HttpMethod.Get, "/api/v1/fleet/summary?format=csv");
            fleetCond.Headers.IfNoneMatch.ParseAdd(fleetEtag);
            Assert.Equal(HttpStatusCode.NotModified, (await client.SendAsync(fleetCond)).StatusCode);

            // 6. Actionable Finding SLA Escalation Digest API + deterministic overdue & due-soon tiers + ETag/304
            var slaDigestFuture = engine.GetSlaEscalationDigest("default", dueWithinDays: 5, nowOverride: DateTimeOffset.UtcNow.AddDays(45));
            Assert.Equal("riffle.sla-escalation-digest.v1", slaDigestFuture.SchemaVersion);
            Assert.True(slaDigestFuture.BreachedCount >= 1);
            Assert.Contains(slaDigestFuture.BreachedFindings, b => b.EscalationTier == "executive" && b.DaysOverdue >= 14);

            var slaResp = await client.GetAsync("/api/v1/findings/sla-breaches?dueWithinDays=10");
            Assert.Equal(HttpStatusCode.OK, slaResp.StatusCode);
            var slaEtag = slaResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(slaEtag));
            var slaHttpDigest = JsonSerializer.Deserialize(
                await slaResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.FindingSlaEscalationDigestResponse)!;
            Assert.Equal("riffle.sla-escalation-digest.v1", slaHttpDigest.SchemaVersion);
            Assert.True(slaHttpDigest.TotalActiveFindings >= 1);
            Assert.True(slaHttpDigest.DueSoonCount >= 1);

            using var slaCond = new HttpRequestMessage(HttpMethod.Get, "/api/v1/findings/sla-breaches?dueWithinDays=10");
            slaCond.Headers.IfNoneMatch.ParseAdd(slaEtag);
            Assert.Equal(HttpStatusCode.NotModified, (await client.SendAsync(slaCond)).StatusCode);

            // 7. Australian Government IRAP Cloud & Sovereign Hosting Readiness API + ETag/304
            var irapResp = await client.GetAsync("/api/v1/compliance/irap-readiness");
            Assert.Equal(HttpStatusCode.OK, irapResp.StatusCode);
            var irapEtag = irapResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(irapEtag));
            var irap = JsonSerializer.Deserialize(
                await irapResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.IrapReadinessReport)!;
            Assert.Equal("riffle.irap-readiness.v1", irap.SchemaVersion);
            Assert.Equal(10, irap.Checks.Count);
            Assert.Equal(10, irap.PassedCount + irap.WarningCount + irap.FailedCount);
            Assert.Contains(irap.Checks, c => c.CheckId == "IRAP-01" && c.Status == "pass");
            Assert.Contains(irap.Checks, c => c.CheckId == "IRAP-03" && c.Status == "pass");
            Assert.True(irap.OverallScore is >= 0 and <= 100);

            using var irapCond = new HttpRequestMessage(HttpMethod.Get, "/api/v1/compliance/irap-readiness");
            irapCond.Headers.IfNoneMatch.ParseAdd(irapEtag);
            Assert.Equal(HttpStatusCode.NotModified, (await client.SendAsync(irapCond)).StatusCode);

            // 8. Sovereign Australian Policy Presets API + ETag/304 + Merge Preservation + Audit Trail
            var presetsResp = await client.GetAsync("/api/v1/policy/presets");
            Assert.Equal(HttpStatusCode.OK, presetsResp.StatusCode);
            var presetsEtag = presetsResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(presetsEtag));
            var presets = JsonSerializer.Deserialize(
                await presetsResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.PolicyPresetsResponse)!;
            Assert.Equal("riffle.policy-presets.v1", presets.SchemaVersion);
            Assert.Equal(8, presets.Presets.Count);
            Assert.Contains(presets.Presets, static p => p.Id == "au-defence-disp");
            Assert.Contains(presets.Presets, static p => p.Id == "au-cdr-open-banking");
            Assert.Contains(presets.Presets, static p => p.Id == "au-apra-cps230");
            Assert.Contains(presets.Presets, static p => p.Id == "au-digital-id");
            Assert.Contains(presets.Presets, p => p.Id == "au-federal-pspf-protected");
            Assert.Contains(presets.Presets, p => p.Id == "apra-cps234-financial");

            using var presetsCond = new HttpRequestMessage(HttpMethod.Get, "/api/v1/policy/presets");
            presetsCond.Headers.IfNoneMatch.ParseAdd(presetsEtag);
            Assert.Equal(HttpStatusCode.NotModified, (await client.SendAsync(presetsCond)).StatusCode);

            // Seed a custom rule first so we verify apply-preset preserves it by default
            var customSeed = new WorkspaceScanPolicy(
                CustomRules: [new CustomClassifierRule("au-matter-id", "AU Matter ID", "MATTER-[0-9]{6}", Severities.High)],
                DisabledRuleIds: [],
                ExcludePathPatterns: []);
            var seedPut = await client.PutAsync(
                "/api/v1/policy",
                new StringContent(JsonSerializer.Serialize(customSeed, RiffleJsonContext.Default.WorkspaceScanPolicy), Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, seedPut.StatusCode);

            var badPresetResp = await client.PostAsync(
                "/api/v1/policy/apply-preset",
                new StringContent("{\"presetId\":\"non-existent-preset\"}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.BadRequest, badPresetResp.StatusCode);

            var applyResp = await client.PostAsync(
                "/api/v1/policy/apply-preset",
                new StringContent("{\"presetId\":\"au-federal-pspf-protected\"}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, applyResp.StatusCode);
            var applied = JsonSerializer.Deserialize(
                await applyResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.ApplyPolicyPresetResponse)!;
            Assert.Equal("au-federal-pspf-protected", applied.AppliedPresetId);
            Assert.Equal(90, applied.Policy.StaleThresholdDays);
            Assert.Equal(3, applied.Policy.SlaPolicy?.CriticalDays);
            Assert.Contains("ap-southeast-2", applied.Policy.AllowedRegions ?? []);
            Assert.Contains(applied.Policy.CustomRules, r => r.Id == "au-matter-id");

            var auditAfterPreset = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/audit?limit=20"),
                RiffleJsonContext.Default.AuditLogResponse)!;
            Assert.True(auditAfterPreset.ChainVerified);
            Assert.Contains(auditAfterPreset.Events, e => e.Action == "policy.preset_applied");

            // 9. PSPF Labelling Remediation CSV Export (both endpoints) & Board Brief Section 6 IRAP Summary
            var lblCsvDirect = await client.GetStringAsync("/api/v1/compliance/labelling-audit?format=csv");
            Assert.StartsWith("Item,Where,Source,Path,Severity,Risk,Problem,Label now,Label it needs,Marking it needs,Command to review and run,Item ID", lblCsvDirect, StringComparison.Ordinal);

            var lblCsvExport = await client.GetStringAsync("/api/v1/reports/export?format=labelling-csv");
            Assert.Equal(lblCsvDirect, lblCsvExport);

            var boardBriefMd = await client.GetStringAsync("/api/v1/reports/export?format=board-brief-md");
            Assert.Contains("- Protective labels that match the content: ", boardBriefMd, StringComparison.Ordinal);
            Assert.Contains("- Preparing for an IRAP assessment: ", boardBriefMd, StringComparison.Ordinal);

            // 10. Standalone IRAP Readiness JSON Export & SQLite WAL Checkpoint Maintenance API
            var irapExportJson = await client.GetStringAsync("/api/v1/reports/export?format=irap-json");
            var irapExported = JsonSerializer.Deserialize(irapExportJson, RiffleJsonContext.Default.IrapReadinessReport)!;
            Assert.Equal("riffle.irap-readiness.v1", irapExported.SchemaVersion);
            Assert.Equal(10, irapExported.Checks.Count);

            var diagCheck = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/system/diagnostics"),
                RiffleJsonContext.Default.SystemDiagnosticsResponse)!;
            Assert.True(diagCheck.SqliteIntegrityOk);

            var walResp = await client.PostAsync("/api/v1/system/wal-checkpoint", null);
            Assert.Equal(HttpStatusCode.OK, walResp.StatusCode);
            var walResult = JsonSerializer.Deserialize(
                await walResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.WalCheckpointResponse)!;
            Assert.True(walResult.Ok);
            Assert.True(walResult.IntegrityOk);

            var auditAfterWal = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/audit?limit=20"),
                RiffleJsonContext.Default.AuditLogResponse)!;
            Assert.True(auditAfterWal.ChainVerified);
            Assert.Contains(auditAfterWal.Events, e => e.Action == "system.wal_checkpoint");

            // 11. Cross-Workspace Fleet IRAP Readiness Rollup API (JSON, ETag/304, CSV, 400 validation)
            using (var wsReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/sources")
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(new CreateSourceRequest("Tenant B ClickHouse", ConnectorTypes.ClickHouseDb, true, new SourceSettings(Mode: "fixture")), RiffleJsonContext.Default.CreateSourceRequest),
                    Encoding.UTF8, "application/json"),
            })
            {
                wsReq.Headers.Add("X-Riffle-Workspace", "tenant-b");
                var wsResp = await client.SendAsync(wsReq);
                Assert.Equal(HttpStatusCode.Created, wsResp.StatusCode);
            }

            using (var scanReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json"),
            })
            {
                scanReq.Headers.Add("X-Riffle-Workspace", "tenant-b");
                var scanResp = await client.SendAsync(scanReq);
                Assert.Equal(HttpStatusCode.OK, scanResp.StatusCode);
            }

            var fleetIrapResp = await client.GetAsync("/api/v1/fleet/irap-summary");
            Assert.Equal(HttpStatusCode.OK, fleetIrapResp.StatusCode);
            var fleetIrapEtag = fleetIrapResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(fleetIrapEtag));
            var fleetIrap = JsonSerializer.Deserialize(
                await fleetIrapResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.FleetIrapSummaryResponse)!;
            Assert.Equal("riffle.fleet-irap-summary.v1", fleetIrap.SchemaVersion);
            Assert.True(fleetIrap.TotalWorkspaces >= 2);
            Assert.Contains(fleetIrap.Workspaces, static w => w.WorkspaceId == "default");
            Assert.Contains(fleetIrap.Workspaces, static w => w.WorkspaceId == "tenant-b");
            Assert.Equal(fleetIrap.Workspaces[0].WorkspaceId, fleetIrap.LowestScoringWorkspaceId);

            using (var cachedReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/fleet/irap-summary"))
            {
                cachedReq.Headers.TryAddWithoutValidation("If-None-Match", fleetIrapEtag!);
                var cachedResp = await client.SendAsync(cachedReq);
                Assert.Equal(HttpStatusCode.NotModified, cachedResp.StatusCode);
            }

            var fleetIrapCsv = await client.GetStringAsync("/api/v1/fleet/irap-summary?format=csv");
            Assert.StartsWith("Workspace,IRAP score (%),Overall,Passed,Warnings,Failed,", fleetIrapCsv, StringComparison.Ordinal);
            Assert.Contains("tenant-b", fleetIrapCsv, StringComparison.Ordinal);

            var badFleetIrap = await client.GetAsync("/api/v1/fleet/irap-summary?format=xml");
            Assert.Equal(HttpStatusCode.BadRequest, badFleetIrap.StatusCode);

            // 12. Compliance Control Deep Evidence Drilldown API (APP-11.1, DISP-GOV-01, ETag/304, 404 unknown)
            var ctrlResp = await client.GetAsync("/api/v1/compliance/controls/APP-11.1");
            Assert.Equal(HttpStatusCode.OK, ctrlResp.StatusCode);
            var ctrlEtag = ctrlResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(ctrlEtag));
            var ctrlDrill = JsonSerializer.Deserialize(
                await ctrlResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.ComplianceControlDrilldownResponse)!;
            Assert.Equal("riffle.compliance-control-drilldown.v1", ctrlDrill.SchemaVersion);
            Assert.Equal("PRIVACY_ACT_1988", ctrlDrill.Framework);
            Assert.Equal("APP-11.1", ctrlDrill.ControlId);
            Assert.True(ctrlDrill.OpenFindingCount > 0);
            Assert.NotEmpty(ctrlDrill.Findings);
            Assert.NotEmpty(ctrlDrill.PriorityRemediationCommands);

            using (var ctrlCond = new HttpRequestMessage(HttpMethod.Get, "/api/v1/compliance/controls/APP-11.1"))
            {
                ctrlCond.Headers.TryAddWithoutValidation("If-None-Match", ctrlEtag!);
                var ctrl304 = await client.SendAsync(ctrlCond);
                Assert.Equal(HttpStatusCode.NotModified, ctrl304.StatusCode);
            }

            var dispDrill = JsonSerializer.Deserialize(
                await client.GetStringAsync("/api/v1/compliance/controls/DSPF-10.1"),
                RiffleJsonContext.Default.ComplianceControlDrilldownResponse)!;
            Assert.Equal("DEFENCE_DISP", dispDrill.Framework);
            Assert.Equal("DSPF-10.1", dispDrill.ControlId);

            var missingCtrl = await client.GetAsync("/api/v1/compliance/controls/UNKNOWN-999");
            Assert.Equal(HttpStatusCode.NotFound, missingCtrl.StatusCode);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public void SqliteStore_DirectIntegrityWalCheckpointAndMultiWorkspaceTamperDetection()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"riffle-sqlite-int-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var dbPath = Path.Combine(tmpDir, "sovereign.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                engine.CreateSource(new CreateSourceRequest("WS A Local", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "fixture")), "ws-alpha");
                engine.CreateSource(new CreateSourceRequest("WS B Local", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "fixture")), "ws-beta");

                Assert.True(store.CheckIntegrity());
                var (busy, log, ckpt) = store.CheckpointWal();
                Assert.Equal(0, busy);
                Assert.True(log >= 0 && ckpt >= 0);

                Assert.True(engine.GetAuditLog("ws-alpha", 50).ChainVerified);
                Assert.True(engine.GetAuditLog("ws-beta", 50).ChainVerified);
            }

            // Simulate direct out-of-band tampering of one workspace's audit row while leaving another intact
            using (var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={dbPath}"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "UPDATE audit_events SET payload_json = replace(payload_json, 'WS B Local', 'TAMPERED_ENTRY') WHERE workspace_id = 'ws-beta'";
                Assert.True(cmd.ExecuteNonQuery() > 0);
            }

            using (var verifyStore = new SqliteRiffleStore(dbPath))
            {
                var verifyEngine = new RiffleEngine(verifyStore);
                Assert.True(verifyStore.CheckIntegrity());
                Assert.True(verifyEngine.GetAuditLog("ws-alpha", 50).ChainVerified);
                Assert.False(verifyEngine.GetAuditLog("ws-beta", 50).ChainVerified);
            }
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task DataResidencyAuditApi_DetectsOffshoreAssetsReturnsETag304AndFormulaSafeCsv()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        // Offshore AWS S3 fixture (us-east-1) + Onshore sovereign Kafka Connect fixture
        var s3Offshore = engine.CreateSource(new CreateSourceRequest(
            Name: "Offshore US S3 Bucket",
            ConnectorType: ConnectorTypes.AwsS3,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "us-east-1")),
            workspaceId: "residency-ws");
        var kcOnshore = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Sydney Kafka Connect",
            ConnectorType: ConnectorTypes.KafkaConnect,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")),
            workspaceId: "residency-ws");

        await engine.RunScanAsync(new TriggerScanRequest([s3Offshore.Id, kcOnshore.Id], Incremental: false), workspaceId: "residency-ws");

        // Also seed a 100% onshore workspace
        var kcPure = engine.CreateSource(new CreateSourceRequest(
            Name: "Pure Onshore ArgoCD",
            ConnectorType: ConnectorTypes.ArgoCdGitOps,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")),
            workspaceId: "onshore-ws");
        await engine.RunScanAsync(new TriggerScanRequest([kcPure.Id], Incremental: false), workspaceId: "onshore-ws");

        var app = RiffleApiHost.BuildApp(engine, new RiffleServerOptions(Host: "127.0.0.1", Port: 0));
        await app.StartAsync();
        try
        {
            var address = app.Urls.First();
            using var client = LocalClient.For(address);

            using var resp1 = await client.GetAsync("/api/v1/compliance/residency-audit?workspace=residency-ws");
            Assert.Equal(HttpStatusCode.OK, resp1.StatusCode);
            var etag = resp1.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(etag));

            var audit = JsonSerializer.Deserialize(
                await resp1.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.DataResidencyAuditResponse)!;
            Assert.Equal("riffle.residency-audit.v1", audit.SchemaVersion);
            Assert.Equal("non-compliant", audit.ComplianceStatus);
            Assert.True(audit.OffshoreSensitiveAssets > 0);
            Assert.True(audit.SovereignSensitiveAssets > 0);
            Assert.InRange(audit.SovereignResidencyPercent, 1, 99);
            Assert.Contains(audit.Regions, static r => !r.IsSovereignAllowed && r.SensitiveAssets > 0);
            Assert.Contains(audit.Regions, static r => r.IsSovereignAllowed && r.Region == "ap-southeast-2");
            Assert.All(audit.OffshoreAssets, static a => Assert.False(string.IsNullOrWhiteSpace(a.MigrationGuidance)));

            // Conditional ETag 304 check
            using var condReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/compliance/residency-audit?workspace=residency-ws");
            condReq.Headers.TryAddWithoutValidation("If-None-Match", etag);
            using var condResp = await client.SendAsync(condReq);
            Assert.Equal(HttpStatusCode.NotModified, condResp.StatusCode);

            // Formula-safe CSV export via both direct endpoint and /api/v1/reports/export?format=residency-csv
            var csv1 = await client.GetStringAsync("/api/v1/compliance/residency-audit?format=csv&workspace=residency-ws");
            Assert.StartsWith("Item,Where,Source,Path,Held in", csv1, StringComparison.Ordinal);
            var csv2 = await client.GetStringAsync("/api/v1/reports/export?format=residency-csv&workspace=residency-ws");
            Assert.Equal(csv1, csv2);

            // Executive HTML Report Section 11 check
            var html = await client.GetStringAsync("/api/v1/reports/export?format=html&workspace=residency-ws");
            Assert.Contains("Where sensitive data is held", html, StringComparison.Ordinal);
            Assert.Contains("Outside the approved regions", html, StringComparison.Ordinal);

            // 100% onshore workspace check
            var onshoreRaw = await client.GetStringAsync("/api/v1/compliance/residency-audit?workspace=onshore-ws");
            var onshore = JsonSerializer.Deserialize(onshoreRaw, RiffleJsonContext.Default.DataResidencyAuditResponse)!;
            Assert.Equal("compliant", onshore.ComplianceStatus);
            Assert.Equal(100, onshore.SovereignResidencyPercent);
            Assert.Equal(0, onshore.OffshoreSensitiveAssets);

            // Board Brief Markdown APP 8.1 residency inclusion check
            var briefMd = await client.GetStringAsync("/api/v1/reports/export?format=board-brief-md&workspace=residency-ws");
            Assert.Contains("in approved regions", briefMd, StringComparison.Ordinal);

            // Cross-workspace Fleet APP 8.1 Data Residency Rollup (JSON + ETag 304 + CSV)
            using var fleetResp = await client.GetAsync("/api/v1/fleet/residency-summary");
            Assert.Equal(HttpStatusCode.OK, fleetResp.StatusCode);
            var fleetEtag = fleetResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(fleetEtag));

            var fleetRes = JsonSerializer.Deserialize(
                await fleetResp.Content.ReadAsStringAsync(),
                RiffleJsonContext.Default.FleetResidencySummaryResponse)!;
            Assert.Equal("riffle.fleet-residency-summary.v1", fleetRes.SchemaVersion);
            Assert.True(fleetRes.TotalWorkspaces >= 3);
            Assert.Equal("residency-ws", fleetRes.HighestOffshoreWorkspaceId);
            Assert.True(fleetRes.NonCompliantWorkspaces >= 1);
            Assert.True(fleetRes.CompliantWorkspaces >= 1);
            Assert.True(fleetRes.TotalOffshoreSensitiveAssets > 0);
            Assert.NotEmpty(fleetRes.OffshoreRegionsObserved);

            using var fleetCondReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/fleet/residency-summary");
            fleetCondReq.Headers.TryAddWithoutValidation("If-None-Match", fleetEtag);
            using var fleetCondResp = await client.SendAsync(fleetCondReq);
            Assert.Equal(HttpStatusCode.NotModified, fleetCondResp.StatusCode);

            var fleetCsv = await client.GetStringAsync("/api/v1/fleet/residency-summary?format=csv");
            Assert.StartsWith("Workspace,Result,Sensitive items in approved regions (%)", fleetCsv, StringComparison.Ordinal);
            Assert.Contains("residency-ws,Issues found,", fleetCsv, StringComparison.Ordinal);
            Assert.Contains("onshore-ws,No issues found,100,", fleetCsv, StringComparison.Ordinal);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task OfflineResidencyCheck_PersistedSqliteWorkspacesDetectOffshoreAndOnshoreCleanly()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"riffle-res-cli-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var dbPath = Path.Combine(tmpDir, "residency.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                var bqOff = engine.CreateSource(new CreateSourceRequest(
                    Name: "BigQuery US Fixture",
                    ConnectorType: ConnectorTypes.BigQueryWarehouse,
                    Enabled: true,
                    Settings: new SourceSettings(Mode: "fixture")),
                    workspaceId: "ws-offshore");
                await engine.RunScanAsync(new TriggerScanRequest([bqOff.Id], Incremental: false), workspaceId: "ws-offshore");

                var octoOn = engine.CreateSource(new CreateSourceRequest(
                    Name: "Octopus Sovereign On-Prem",
                    ConnectorType: ConnectorTypes.OctopusDeploy,
                    Enabled: true,
                    Settings: new SourceSettings(Mode: "fixture")),
                    workspaceId: "ws-onshore");
                await engine.RunScanAsync(new TriggerScanRequest([octoOn.Id], Incremental: false), workspaceId: "ws-onshore");
            }

            // Re-open cold SQLite database as offline CLI `residency-check` does
            using var verifyStore = new SqliteRiffleStore(dbPath);
            var verifyEngine = new RiffleEngine(verifyStore);

            var onshoreAudit = verifyEngine.GetDataResidencyAudit("ws-onshore");
            Assert.Equal("compliant", onshoreAudit.ComplianceStatus);
            Assert.Equal(0, onshoreAudit.OffshoreSensitiveAssets);
            Assert.Equal(100, onshoreAudit.SovereignResidencyPercent);

            var offshoreAudit = verifyEngine.GetDataResidencyAudit("ws-offshore");
            Assert.Equal("non-compliant", offshoreAudit.ComplianceStatus);
            Assert.True(offshoreAudit.OffshoreSensitiveAssets > 0);

            var fleet = verifyEngine.GetFleetResidencySummary();
            Assert.Equal("ws-offshore", fleet.HighestOffshoreWorkspaceId);
            Assert.True(fleet.TotalOffshoreSensitiveAssets > 0);
            Assert.Contains("us-multi-region", fleet.OffshoreRegionsObserved);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task OfflineIrapScore_EvaluatesPersistedSqliteWorkspacesAndExportsSingleAndFleetCsv()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"riffle-irap-cli-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var dbPath = Path.Combine(tmpDir, "irap.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                var hasuraSrc = engine.CreateSource(new CreateSourceRequest(
                    Name: "Hasura GraphQL Sovereign",
                    ConnectorType: ConnectorTypes.HasuraGraphql,
                    Enabled: true,
                    Settings: new SourceSettings(Mode: "fixture")),
                    workspaceId: "ws-irap-a");
                await engine.RunScanAsync(new TriggerScanRequest([hasuraSrc.Id], Incremental: false), workspaceId: "ws-irap-a");

                var bqSrc = engine.CreateSource(new CreateSourceRequest(
                    Name: "BigQuery US Fixture",
                    ConnectorType: ConnectorTypes.BigQueryWarehouse,
                    Enabled: true,
                    Settings: new SourceSettings(Mode: "fixture")),
                    workspaceId: "ws-irap-b");
                await engine.RunScanAsync(new TriggerScanRequest([bqSrc.Id], Incremental: false), workspaceId: "ws-irap-b");
            }

            // Re-open cold SQLite database just as offline CLI `irap-score` does
            using var verifyStore = new SqliteRiffleStore(dbPath);
            var verifyEngine = new RiffleEngine(verifyStore);

            var reportA = verifyEngine.GetIrapReadinessReport("ws-irap-a", "Agency AU");
            Assert.Equal("ws-irap-a", reportA.WorkspaceId);
            Assert.Equal(10, reportA.Checks.Count);
            Assert.InRange(reportA.OverallScore, 0, 100);

            var singleCsv = Spreadsheets.IrapChecks(reportA);
            Assert.Contains("Overall score (%)", singleCsv, StringComparison.Ordinal);
            Assert.Contains("ws-irap-a", singleCsv, StringComparison.Ordinal);

            var fleet = verifyEngine.GetFleetIrapSummary("Agency AU");
            Assert.True(fleet.TotalWorkspaces >= 2);
            Assert.Contains(fleet.Workspaces, static w => w.WorkspaceId == "ws-irap-a");
            Assert.Contains(fleet.Workspaces, static w => w.WorkspaceId == "ws-irap-b");
            var fleetCsv = Spreadsheets.WorkspacesIrap(fleet);
            Assert.Contains("ws-irap-a", fleetCsv, StringComparison.Ordinal);
            Assert.Contains("ws-irap-b", fleetCsv, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task OfflineNdbCheck_EvaluatesPersistedSqliteWorkspaceAndExportsCsv()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"riffle-ndb-cli-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var dbPath = Path.Combine(tmpDir, "ndb.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                var bqSrc = engine.CreateSource(new CreateSourceRequest(
                    Name: "BigQuery Public US Fixture",
                    ConnectorType: ConnectorTypes.BigQueryWarehouse,
                    Enabled: true,
                    Settings: new SourceSettings(Mode: "fixture")),
                    workspaceId: "ws-ndb-breach");
                await engine.RunScanAsync(new TriggerScanRequest([bqSrc.Id], Incremental: false), workspaceId: "ws-ndb-breach");
            }

            // Re-open cold SQLite database just as offline CLI `ndb-check` does
            using var verifyStore = new SqliteRiffleStore(dbPath);
            var verifyEngine = new RiffleEngine(verifyStore);
            var report = verifyEngine.GetNdbTriageReport("ws-ndb-breach", "Agency AU");

            Assert.Equal("ws-ndb-breach", report.WorkspaceId);
            Assert.True(report.LikelyEligibleDataBreach);
            Assert.Equal("likely-eligible", report.RiskTier);
            Assert.NotEmpty(report.ExposedIdentifiers);

            var csv = Spreadsheets.BreachAssessment(report);
            Assert.Contains("Kind of data,Exposed items", csv, StringComparison.Ordinal);
            Assert.Contains("Tax file number", csv, StringComparison.Ordinal);
            Assert.Contains("Medicare number", csv, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task OfflineComplianceCheck_FiltersFrameworkEvaluatesPersistedSqliteAndExportsCsv()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"riffle-comp-cli-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var dbPath = Path.Combine(tmpDir, "compliance.db");
        try
        {
            using (var store = new SqliteRiffleStore(dbPath))
            {
                var engine = new RiffleEngine(store);
                var akvSrc = engine.CreateSource(new CreateSourceRequest(
                    Name: "Azure Key Vault Posture Fixture",
                    ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                    Enabled: true,
                    Settings: new SourceSettings(Mode: "fixture")),
                    workspaceId: "ws-comp-cps230");
                await engine.RunScanAsync(new TriggerScanRequest([akvSrc.Id], Incremental: false), workspaceId: "ws-comp-cps230");
            }

            using var verifyStore = new SqliteRiffleStore(dbPath);
            var verifyEngine = new RiffleEngine(verifyStore);
            var allSummary = verifyEngine.GetComplianceSummary("ws-comp-cps230");
            Assert.Equal(ComplianceCatalogue.Controls.Count, allSummary.Controls.Count);

            var cps230 = ComplianceEvaluator.FilterByFramework(allSummary, "apra_cps_230");
            Assert.Single(cps230.ByFramework);
            Assert.Equal(2, cps230.Controls.Count);
            Assert.All(cps230.Controls, static c => Assert.Equal("APRA_CPS_230", c.Framework));
            Assert.Contains(cps230.Controls, static c => c.Status == "non-compliant");

            var csv = Spreadsheets.Controls(cps230);
            var lines = csv.Trim().Split('\n');
            Assert.Equal(3, lines.Length); // header + 2 APRA CPS 230 controls
            Assert.Contains("CPS-230-28", csv, StringComparison.Ordinal);

            Assert.Throws<ArgumentException>(() => ComplianceEvaluator.FilterByFramework(allSummary, "UNKNOWN_FRAMEWORK"));
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* ignore */ }
        }
    }

    private sealed class BlockingHttpHandler(TaskCompletionSource entered, TaskCompletionSource release) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("[]", Encoding.UTF8, "application/json"),
            };
        }
    }
}
