using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class SupersetBiConnectorTests
{
    [Fact]
    public async Task SupersetBiFixture_EndToEndScan_DetectsPublicRoleSqlLabAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Agency Apache Superset BI (Fixture)",
            ConnectorType: ConnectorTypes.SupersetBi,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var pubDash = Assert.Single(scan.Assets, static a => a.Name == "dashboard-public-grants-portal.md");
        Assert.Contains(pubDash.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(pubDash.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, pubDash.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "saved-query-payroll-export.md");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var suppliers = Assert.Single(scan.Assets, static a => a.Name == "saved-query-supplier-spend.md");
        Assert.Contains(ClassifierRuleIds.AuAbn, suppliers.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, suppliers.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "dashboard-secops-draft.md");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "dashboard-public-grants-portal.md");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task SupersetBiLiveMode_OnlyCallsReadOnlyGetEndpointsDetectsPublicRoleAndBlocksSsrf()
    {
        var seen = new List<(string Method, string Path)>();
        var handler = new StubSupersetHandler(seen);
        var envVar = "RIFFLE_TEST_SUPERSET_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "eyJ_synthetic_superset_jwt");

        try
        {
            var connector = new SupersetBiConnector();
            var source = new DataSourceConfig(
                Id: "src-sup-live",
                Name: "Live Mock Superset",
                ConnectorType: ConnectorTypes.SupersetBi,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://superset.internal.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "sovereign-onprem"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(source, HttpHandler: handler);

            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.Equal("live", test.Mode);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal("live", inv.Mode);
            Assert.Equal(3, inv.Assets.Count); // 2 dashboards + 1 saved query

            var pubDash = Assert.Single(inv.Assets, static a => a.Name.StartsWith("dashboard-12-", StringComparison.Ordinal));
            Assert.Contains(pubDash.Grants, static g => g.Anonymous && g.LinkScope == "anonymous");

            var draftDash = Assert.Single(inv.Assets, static a => a.Name.StartsWith("dashboard-15-", StringComparison.Ordinal));
            Assert.DoesNotContain(draftDash.Grants, static g => g.Anonymous || g.LinkScope == "anonymous");

            var savedQ = Assert.Single(inv.Assets, static a => a.Name.StartsWith("saved-query-44-", StringComparison.Ordinal));
            var sample = await connector.ReadAssetSampleAsync(ctx, savedQ, 32 * 1024);
            var cls = AustralianClassifierEngine.ClassifyBuffer(sample, savedQ.Name, savedQ.MimeType);
            Assert.Contains(ClassifierRuleIds.PspfMarking, cls.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, cls.UniqueRuleIds);

            Assert.NotEmpty(seen);
            Assert.All(seen, static r =>
            {
                Assert.Equal("GET", r.Method);
                Assert.StartsWith("/api/v1/", r.Path, StringComparison.Ordinal);
                Assert.DoesNotContain("execute", r.Path, StringComparison.OrdinalIgnoreCase);
            });

            Assert.Throws<ArgumentException>(() => SupersetBiConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
            Assert.Throws<ArgumentException>(() => SupersetBiConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@superset.internal.gov.au/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubSupersetHandler(List<(string Method, string Path)> seen) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            seen.Add((request.Method.Method, path));

            if (path == "/api/v1/me/")
            {
                return Task.FromResult(JsonOk("{\"result\":{\"id\":1,\"email\":\"auditor@agency.gov.au\"}}"));
            }

            if (path == "/api/v1/dashboard/")
            {
                const string dashes = """
                    {
                      "result": [
                        { "id": 12, "dashboard_title": "Public Grants Portal", "published": true, "roles": [{ "name": "Public" }] },
                        { "id": 15, "dashboard_title": "SecOps Draft", "published": false, "roles": [{ "name": "SecOps" }] }
                      ]
                    }
                    """;
                return Task.FromResult(JsonOk(request.Headers.Authorization is null ? "{\"count\":1,\"result\":[{\"id\":12}]}" : dashes.Replace("\"result\"", "\"count\":2,\"result\"", StringComparison.Ordinal)));
            }

            if (path == "/api/v1/saved_query/")
            {
                return Task.FromResult(request.Headers.Authorization is null ? new HttpResponseMessage(HttpStatusCode.Unauthorized) : JsonOk("{\"count\":1,\"result\":[{\"id\":44,\"label\":\"Payroll Reconciliation\"}]}"));
            }

            if (path == "/api/v1/saved_query/44")
            {
                const string qJson = """
                    {
                      "result": {
                        "id": 44,
                        "label": "Payroll Reconciliation",
                        "description": "PROTECTED // PERSONAL PRIVACY",
                        "sql": "-- DSN postgresql://svc_bi:S3cur3Sup99!@pg-syd.internal:5432/payroll\nSELECT count(*) FROM employees;"
                      }
                    }
                    """;
                return Task.FromResult(JsonOk(qJson));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
