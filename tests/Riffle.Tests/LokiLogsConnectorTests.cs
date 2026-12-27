using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class LokiLogsConnectorTests
{
    [Fact]
    public async Task LokiLogsFixture_EndToEndScan_DetectsUnauthPlaintextLogPiiAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Grafana Loki Fixture",
            ConnectorType: ConnectorTypes.LokiLogs,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "stream-grants-api.log");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly via logfmt
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "stream-payroll-worker.log");
        Assert.Contains(payroll.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var billing = Assert.Single(scan.Assets, static a => a.Name == "stream-billing-webhook.log");
        Assert.Contains(ClassifierRuleIds.AuAbn, billing.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, billing.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "stream-secops-scrubbed.log");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "stream-grants-api.log");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task LokiLogsLiveMode_StrictlyUsesHttpGetGuardsLogQlInjectionAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var path = req.RequestUri!.AbsolutePath;

            if (path == "/loki/api/v1/labels")
            {
                return Task.FromResult(JsonOk("{\"status\":\"success\",\"data\":[\"job\",\"namespace\"]}"));
            }

            if (path == "/loki/api/v1/series")
            {
                var question = Uri.UnescapeDataString(req.RequestUri.Query);
                return Task.FromResult(JsonOk(question.Contains("{job=~\".+\"}", StringComparison.Ordinal)
                    ? "{\"data\":[{\"job\":\"grants-api\",\"namespace\":\"a\"},{\"job\":\"grants-api\",\"namespace\":\"b\"},{\"job\":\"bad\\\"} |= \\\"x\"}]}"
                    : question.Contains("{namespace=~\".+\", job=\"\"}", StringComparison.Ordinal) ? "{\"data\":[{\"namespace\":\"kube-system\"}]}" : "{\"data\":[]}"));
            }

            if (path == "/loki/api/v1/query_range")
            {
                return Task.FromResult(JsonOk(
                    """
                    {
                      "status": "success",
                      "data": {
                        "resultType": "streams",
                        "result": [
                          {
                            "stream": { "job": "grants-api" },
                            "values": [
                              ["1735121701000000000", "order_id=865414088 applicant_tfn=\"123 456 782\""]
                            ]
                          }
                        ]
                      }
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var connector = new LokiLogsConnector();
        var ctx = new ConnectorContext(
            Source: new DataSourceConfig(
                Id: "src-loki-live",
                Name: "Live Loki",
                ConnectorType: ConnectorTypes.LokiLogs,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "http://127.0.0.1:3100/"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
            HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(ctx);
        Assert.True(testRes.Ok);
        Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.Equal(["{job=\"grants-api\"}", "{namespace=\"kube-system\", job=\"\"}"], inv.Assets.Select(static a => a.Metadata!["query"])); // The unsafe name is never put in a question.
        Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));

        var asset = inv.Assets[0];
        Assert.Equal("stream-grants-api.log", asset.Name);
        var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, asset, 64 * 1024));
        Assert.Contains("applicant_tfn=\"123 456 782\"", sample, StringComparison.Ordinal);

        Assert.False(LokiLogsConnector.IsSafeLogQlLabelValue("evil\"} |= \"secret"));
        Assert.Throws<ArgumentException>(() => LokiLogsConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:3100/")));
        Assert.Throws<ArgumentException>(() => LokiLogsConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@loki.internal.gov.au/")));
    }

    private static HttpResponseMessage JsonOk(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request);
    }
}
