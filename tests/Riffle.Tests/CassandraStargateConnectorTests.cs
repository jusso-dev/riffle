using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class CassandraStargateConnectorTests
{
    [Fact]
    public async Task CassandraStargateFixture_EndToEndScan_DetectsUnauthPlaintextAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Cassandra Stargate Fixture",
            ConnectorType: ConnectorTypes.CassandraStargate,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "grants_ks-applicants.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "payroll_ks-disbursements.jsonl");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "secops_ks-audit_metrics.jsonl");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "grants_ks-applicants.jsonl");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task CassandraStargateLiveMode_StrictlyUsesHttpGetSkipsSystemKeyspacesAndBlocksSsrf()
    {
        Assert.True(CassandraStargateConnector.IsSystemKeyspace("system_auth"));
        Assert.False(CassandraStargateConnector.IsSystemKeyspace("grants_ks"));

        var seenMethods = new List<HttpMethod>();
        var seenPaths = new List<string>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            seenPaths.Add(req.RequestUri!.AbsolutePath);

            if (req.RequestUri.AbsolutePath == "/v2/schemas/keyspaces")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "data": [
                        { "name": "system_auth" },
                        { "name": "grants_ks" }
                      ]
                    }
                    """));
            }

            if (req.RequestUri.AbsolutePath == "/v2/schemas/keyspaces/grants_ks/tables")
            {
                return Task.FromResult(JsonOk("{\"data\":[{\"name\":\"applicants\"}]}"));
            }

            if (req.RequestUri.AbsolutePath == "/v2/keyspaces/grants_ks/applicants/rows")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "count": 1,
                      "data": [
                        { "order_id": "865 414 088", "tfn": "123 456 782" }
                      ]
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var connector = new CassandraStargateConnector();
        var liveSource = new DataSourceConfig(
            Id: "src-cass-live",
            Name: "Live Cassandra Stargate Stub",
            ConnectorType: ConnectorTypes.CassandraStargate,
            Enabled: true,
            Settings: new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://stargate.agency.internal:8443/",
                MaxSampleRows: 25),
            CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
            UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

        var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
        var testRes = await connector.TestConnectionAsync(ctx);
        Assert.True(testRes.Ok);
        Assert.Contains("without signing in", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
        Assert.DoesNotContain(seenPaths, static p => p.Contains("system_auth", StringComparison.Ordinal));
        Assert.Single(inv.Assets);
        Assert.True(inv.Repositories[0].PublicAccessEnabled);

        Assert.Throws<ArgumentException>(() => CassandraStargateConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:8082/")));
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
