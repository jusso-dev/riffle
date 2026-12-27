using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class MetabaseBiConnectorTests
{
    [Fact]
    public async Task MetabaseBiFixture_EndToEndScan_DetectsPublicLinkRootCollectionAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Agency Metabase BI (Fixture)",
            ConnectorType: ConnectorTypes.MetabaseBi,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var pubCard = Assert.Single(scan.Assets, static a => a.Name == "card-public-grants-export.md");
        Assert.Contains(pubCard.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(pubCard.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, pubCard.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "card-root-payroll-sql.md");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var suppliers = Assert.Single(scan.Assets, static a => a.Name == "card-root-supplier-audit.md");
        Assert.Contains(ClassifierRuleIds.AuAbn, suppliers.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, suppliers.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "card-secops-kpi-rollup.md");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "card-public-grants-export.md");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task MetabaseBiLiveMode_OnlyCallsReadOnlyGetEndpointsDetectsPublicUuidAndBlocksSsrf()
    {
        var seen = new List<(string Method, string Path)>();
        var handler = new StubMetabaseHandler(seen);
        var envVar = "RIFFLE_TEST_MB_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "mb_synthetic_readonly_api_key");

        try
        {
            var connector = new MetabaseBiConnector();
            var source = new DataSourceConfig(
                Id: "src-mb-live",
                Name: "Live Mock Metabase",
                ConnectorType: ConnectorTypes.MetabaseBi,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://bi.internal.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "sovereign-onprem"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(source, HttpHandler: handler);

            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.Equal("live", test.Mode);
            Assert.StartsWith("Connected to Metabase", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal("live", inv.Mode);
            Assert.Equal(3, inv.Assets.Count); // An archived question can still be read.

            var pubCard = Assert.Single(inv.Assets, static a => a.Name.StartsWith("card-10-", StringComparison.Ordinal));
            Assert.Contains(pubCard.Grants, static g => g.Anonymous && g.LinkScope == "anonymous");

            var privCard = Assert.Single(inv.Assets, static a => a.Name.StartsWith("card-20-", StringComparison.Ordinal));
            Assert.DoesNotContain(privCard.Grants, static g => g.Anonymous || g.LinkScope == "anonymous");

            var sample = await connector.ReadAssetSampleAsync(ctx, pubCard, 32 * 1024);
            var cls = AustralianClassifierEngine.ClassifyBuffer(sample, pubCard.Name, pubCard.MimeType);
            Assert.Contains(ClassifierRuleIds.PspfMarking, cls.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, cls.UniqueRuleIds);

            Assert.NotEmpty(seen);
            Assert.All(seen, static r =>
            {
                Assert.Equal("GET", r.Method);
                Assert.DoesNotContain("query", r.Path, StringComparison.Ordinal); // Questions are read, never run.
            });

            Assert.Throws<ArgumentException>(() => MetabaseBiConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
            Assert.Throws<ArgumentException>(() => MetabaseBiConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@bi.internal.gov.au/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubMetabaseHandler(List<(string Method, string Path)> seen) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            seen.Add((request.Method.Method, path));

            if (path == "/api/collection")
            {
                return Task.FromResult(JsonOk("[]"));
            }

            if (path == "/api/public/card/8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031" && !request.Headers.Contains("x-api-key"))
            {
                return Task.FromResult(JsonOk("{}"));
            }

            if (path == "/api/card")
            {
                const string cards = """
                    [
                      { "id": 10, "name": "Public Grants Export", "archived": false, "public_uuid": "8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031", "collection_id": null, "updated_at": "2026-12-25T10:00:00Z" },
                      { "id": 20, "name": "Private SecOps Rollup", "archived": false, "public_uuid": null, "collection_id": 7, "updated_at": "2026-12-25T10:05:00Z" },
                      { "id": 30, "name": "Archived Old Card", "archived": true, "public_uuid": null, "collection_id": null }
                    ]
                    """;
                return Task.FromResult(JsonOk(cards));
            }

            if (path == "/api/card/10")
            {
                const string cardDetail = """
                    {
                      "id": 10,
                      "name": "Public Grants Export",
                      "description": "PROTECTED // PERSONAL PRIVACY",
                      "dataset_query": {
                        "type": "native",
                        "native": {
                          "query": "-- DSN postgresql://svc_bi:S3cur3MbPwd99!@pg-syd.internal:5432/grants\nSELECT * FROM grants_summary;"
                        }
                      }
                    }
                    """;
                return Task.FromResult(JsonOk(cardDetail));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
