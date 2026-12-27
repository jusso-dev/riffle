using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class ClickHouseDbConnectorTests
{
    [Fact]
    public async Task ClickHouseFixture_EndToEndScan_DetectsUnauthPlaintextBroadRbacAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign ClickHouse Analytics Warehouse (Fixture)",
            ConnectorType: ConnectorTypes.ClickHouseDb,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var payments = Assert.Single(scan.Assets, static a => a.Name == "citizen_grants.payments_export.jsonl");
        Assert.Contains(payments.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(payments.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(payments.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, payments.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payments.Classification.UniqueRuleIds);

        var etl = Assert.Single(scan.Assets, static a => a.Name == "telemetry.etl_connectors.jsonl");
        Assert.Contains(etl.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, etl.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, etl.Classification.UniqueRuleIds);

        var suppliers = Assert.Single(scan.Assets, static a => a.Name == "finance.supplier_ledger.jsonl");
        Assert.Contains(ClassifierRuleIds.AuAbn, suppliers.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, suppliers.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "governance.metric_rollups.jsonl");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "citizen_grants.payments_export.jsonl");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task ClickHouseLiveMode_EnforcesReadOnly1ValidatesIdentifiersDetectsUnauthAndBlocksSsrf()
    {
        var seenQueries = new List<(string Method, string Query)>();
        var handler = new StubClickHouseHandler(seenQueries);

        var connector = new ClickHouseDbConnector();
        var source = new DataSourceConfig(
            Id: "src-ch-live",
            Name: "Live Mock ClickHouse",
            ConnectorType: ConnectorTypes.ClickHouseDb,
            Enabled: true,
            Settings: new SourceSettings(
                Mode: "live",
                EndpointUrl: "http://127.0.0.1:8123/",
                Region: "ap-southeast-2"),
            CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
            UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));
        var ctx = new ConnectorContext(source, HttpHandler: handler);

        var test = await connector.TestConnectionAsync(ctx);
        Assert.True(test.Ok);
        Assert.Equal("live", test.Mode);
        Assert.Contains("without signing in", test.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.Equal("live", inv.Mode);
        Assert.Single(inv.Assets); // Malicious SQL-injection table name rejected cleanly!
        Assert.True(inv.Repositories[0].PublicAccessEnabled);
        Assert.False(inv.Repositories[0].Encrypted);

        var tbl = inv.Assets[0];
        Assert.Equal("grants.applicants.jsonl", tbl.Name);
        Assert.Contains(tbl.Grants, static g => g.Anonymous);

        var sampleBytes = await connector.ReadAssetSampleAsync(ctx, tbl, 32 * 1024);
        var cls = AustralianClassifierEngine.ClassifyBuffer(sampleBytes, tbl.Name, tbl.MimeType);
        Assert.Single(cls.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, cls.UniqueRuleIds);

        Assert.NotEmpty(seenQueries);
        Assert.All(seenQueries, static q =>
        {
            Assert.Equal("GET", q.Method);
            Assert.Contains("readonly=1", q.Query, StringComparison.Ordinal);
        });


        Assert.Throws<ArgumentException>(() => ClickHouseDbConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:8123/")));
        Assert.Throws<ArgumentException>(() => ClickHouseDbConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://ch-remote.internal.gov.au:8123/")));
        Assert.Throws<ArgumentException>(() => ClickHouseDbConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@ch.internal.gov.au:8443/")));
    }

    private sealed class StubClickHouseHandler(List<(string Method, string Query)> seenQueries) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var rawQuery = request.RequestUri?.Query ?? "";
            seenQueries.Add((request.Method.Method, rawQuery));

            var decoded = Uri.UnescapeDataString(rawQuery);
            if (decoded.Contains("SELECT version()", StringComparison.Ordinal))
            {
                return Task.FromResult(TextOk("24.8.3.59\n"));
            }

            if (decoded.Contains("FROM system.tables", StringComparison.Ordinal))
            {
                const string tables = """{"data":[{"database":"grants","name":"applicants","total_bytes":"120","changed":1767225600},{"database":"grants","name":"bad;DROP TABLE x"}]}""";
                return Task.FromResult(TextOk(tables));
            }

            if (decoded.Contains("FROM `grants`.`applicants`", StringComparison.Ordinal))
            {
                const string sample =
                    "{\"order_id\":\"865 414 088\",\"tfn\":\"123 456 782\",\"medicare\":\"2428 77910 1\"}\n";
                return Task.FromResult(TextOk(sample));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage TextOk(string text) =>
            new(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8, "text/plain") };
    }
}
