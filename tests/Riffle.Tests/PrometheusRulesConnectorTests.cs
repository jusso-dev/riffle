using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class PrometheusRulesConnectorTests
{
    [Fact]
    public async Task PrometheusRulesFixture_EndToEndScan_DetectsUnauthConfigIsolatesOrderIdAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Prometheus Fixture",
            ConnectorType: ConnectorTypes.PrometheusRules,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var testResult = await engine.TestSourceAsync(source.Id);
        Assert.True(testResult.Ok);
        Assert.Equal("fixture", testResult.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(3, scan.Assets.Count);
        Assert.Equal(2, scan.Scan.SensitiveAssetsFound);

        var cfgAsset = Assert.Single(scan.Assets, static a => a.Name == "prometheus-config.yml");
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, cfgAsset.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, cfgAsset.Classification.UniqueRuleIds);
        Assert.Contains(cfgAsset.Exposures, static e => e.Type == "anonymous-link");

        var rulesAsset = Assert.Single(scan.Assets, static a => a.Name == "citizen-alerts-rules.yml");
        Assert.Equal(PspfLevels.Protected, rulesAsset.Classification.Pspf.HighestLevel);
        Assert.Single(rulesAsset.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, rulesAsset.Classification.UniqueRuleIds);
        Assert.Contains(rulesAsset.Exposures, static e => e.Type == "overly-broad-group");

        var cleanAsset = Assert.Single(scan.Assets, static a => a.Name == "secops-uptime-rules.yml");
        Assert.False(cleanAsset.IsSensitive);

        var cfgFinding = Assert.Single(scan.Findings, static f => f.AssetName == "prometheus-config.yml");
        var playbook = engine.GetRemediationPlaybook(cfgFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task PrometheusRulesLiveMode_UsesStrictGetVerbsExtractsConfigAndRulesAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubPrometheusHandler(seenMethods);
        var connector = new PrometheusRulesConnector();
        var source = new DataSourceConfig(
            Id: "src-prom-live",
            Name: "Live Prometheus",
            ConnectorType: ConnectorTypes.PrometheusRules,
            Enabled: true,
            Settings: new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://prom.agency.gov.au/",
                Region: "sovereign-onprem"),
            CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
            UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

        var ctx = new ConnectorContext(source, HttpHandler: handler);
        var test = await connector.TestConnectionAsync(ctx);
        Assert.True(test.Ok);
        Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.Equal(2, inv.Assets.Count);
        Assert.True(Assert.Single(inv.Repositories).PublicAccessEnabled); // unauthenticated

        var cfgAsset = Assert.Single(inv.Assets, static a => a.Name == "prometheus-config.yml");
        var cfgBytes = await connector.ReadAssetSampleAsync(ctx, cfgAsset, 64 * 1024);
        var cfgClass = AustralianClassifierEngine.ClassifyBuffer(cfgBytes, cfgAsset.Name, cfgAsset.MimeType);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, cfgClass.UniqueRuleIds);

        var ruleAsset = Assert.Single(inv.Assets, static a => a.Name == "grants-alerts.yml");
        var ruleBytes = await connector.ReadAssetSampleAsync(ctx, ruleAsset, 64 * 1024);
        var ruleClass = AustralianClassifierEngine.ClassifyBuffer(ruleBytes, ruleAsset.Name, ruleAsset.MimeType);
        Assert.Single(ruleClass.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);

        Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
        Assert.Throws<ArgumentException>(() => PrometheusRulesConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254:9090/"));
        Assert.Throws<ArgumentException>(() => PrometheusRulesConnector.ValidateAndNormaliseEndpoint("https://admin:pass@prom.agency.gov.au/"));
    }

    private sealed class StubPrometheusHandler(List<HttpMethod> seenMethods) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seenMethods.Add(request.Method);
            var path = request.RequestUri?.AbsolutePath ?? "/";

            string json = path switch
            {
                "/api/v1/status/buildinfo" => "{\"status\":\"success\",\"data\":{\"version\":\"2.55.1\"}}",
                "/api/v1/status/config" => "{\"status\":\"success\",\"data\":{\"yaml\":\"scrape_configs:\\n  - job_name: db\\n    dsn: postgresql://prom:S3cur3Pr99!@db.internal:5432/app\\n\"}}",
                "/api/v1/rules" => "{\"status\":\"success\",\"data\":{\"groups\":[{\"name\":\"grants-alerts\",\"rules\":[{\"name\":\"BadTransfer\",\"query\":\"rate(err[5m])>0\",\"annotations\":{\"order_id\":\"865 414 088\",\"employee_tfn\":\"123 456 782\"}}]}]}}",
                _ => "{\"status\":\"success\",\"data\":{}}",
            };

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });
        }
    }
}
