using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class EtcdKvConnectorTests
{
    [Fact]
    public async Task EtcdKvFixture_EndToEndScan_DetectsUnauthPlaintextBroadPrefixesAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign etcd v3 Cluster (Fixture)",
            ConnectorType: ConnectorTypes.EtcdKv,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "prefix-grants-config.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "prefix-payroll-secrets.env");
        Assert.Contains(payroll.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payroll.Classification.UniqueRuleIds);

        var billing = Assert.Single(scan.Assets, static a => a.Name == "prefix-billing-endpoints.env");
        Assert.Contains(ClassifierRuleIds.AuAbn, billing.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, billing.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "prefix-secops-flags.env");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "prefix-grants-config.env");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task EtcdKvLiveMode_OnlyCallsReadOnlyV3RpcsDecodesBase64DetectsAuthDisabledAndBlocksSsrf()
    {
        var seen = new List<string>();
        var handler = new StubEtcdHandler(seen);

        var connector = new EtcdKvConnector();
        var source = new DataSourceConfig(
            Id: "src-etcd-live",
            Name: "Live Mock etcd",
            ConnectorType: ConnectorTypes.EtcdKv,
            Enabled: true,
            Settings: new SourceSettings(
                Mode: "live",
                EndpointUrl: "http://127.0.0.1:2379/",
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
        Assert.Single(inv.Assets);
        Assert.True(inv.Repositories[0].PublicAccessEnabled);
        Assert.False(inv.Repositories[0].Encrypted);

        var prefixAsset = inv.Assets[0];
        Assert.Equal("prefix-grants.env", prefixAsset.Name);
        Assert.Contains(prefixAsset.Grants, static g => g.Anonymous);

        var sample = await connector.ReadAssetSampleAsync(ctx, prefixAsset, 32 * 1024);
        var cls = AustralianClassifierEngine.ClassifyBuffer(sample, prefixAsset.Name, prefixAsset.MimeType);
        Assert.Single(cls.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, cls.UniqueRuleIds);

        Assert.NotEmpty(seen);
        Assert.All(seen, static p => Assert.True(
            p is "/v3/maintenance/status" or "/v3/auth/status" or "/v3/kv/range",
            $"Unexpected etcd RPC: {p}"));

        Assert.Throws<ArgumentException>(() => EtcdKvConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:2379/")));
        Assert.Throws<ArgumentException>(() => EtcdKvConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@etcd.internal.gov.au:2379/")));
    }

    private sealed class StubEtcdHandler(List<string> seen) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            seen.Add(path);

            if (path == "/v3/maintenance/status")
            {
                return Task.FromResult(JsonOk("{\"version\":\"3.5.16\",\"dbSize\":\"409600\"}"));
            }

            if (path == "/v3/auth/status")
            {
                return Task.FromResult(JsonOk("{\"enabled\":false}"));
            }

            if (path == "/v3/kv/range")
            {
                var kOrder = Convert.ToBase64String(Encoding.UTF8.GetBytes("/grants/order_id"));
                var vOrder = Convert.ToBase64String(Encoding.UTF8.GetBytes("865 414 088"));
                var kTfn = Convert.ToBase64String(Encoding.UTF8.GetBytes("/grants/applicant_tfn"));
                var vTfn = Convert.ToBase64String(Encoding.UTF8.GetBytes("123 456 782"));
                var kMed = Convert.ToBase64String(Encoding.UTF8.GetBytes("/grants/medicare_number"));
                var vMed = Convert.ToBase64String(Encoding.UTF8.GetBytes("2428 77910 1"));

                var json = $"{{\"kvs\":[{{\"key\":\"{kOrder}\",\"value\":\"{vOrder}\"}},{{\"key\":\"{kTfn}\",\"value\":\"{vTfn}\"}},{{\"key\":\"{kMed}\",\"value\":\"{vMed}\"}}]}}";
                return Task.FromResult(JsonOk(json));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
