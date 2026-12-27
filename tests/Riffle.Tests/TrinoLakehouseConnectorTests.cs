using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class TrinoLakehouseConnectorTests
{
    [Fact]
    public async Task TrinoLakehouseFixture_EndToEndScan_DetectsUnauthPlaintextBroadCatalogsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Trino SQL Lakehouse (Fixture)",
            ConnectorType: ConnectorTypes.TrinoLakehouse,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "iceberg.citizen_grants.applications.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "delta.hr_warehouse.payroll_summary.jsonl");
        Assert.Contains(payroll.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuNdis, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payroll.Classification.UniqueRuleIds);

        var vendors = Assert.Single(scan.Assets, static a => a.Name == "postgres.procurement.vendor_master.jsonl");
        Assert.Contains(ClassifierRuleIds.AuAbn, vendors.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, vendors.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "iceberg.secops.posture_aggregates.jsonl");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "iceberg.citizen_grants.applications.jsonl");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task TrinoLakehouseLiveMode_EnforcesReadOnlySqlPollsNextUriAndBlocksSsrf()
    {
        var seenSql = new List<string>();
        var handler = new StubTrinoHandler(seenSql);

        var connector = new TrinoLakehouseConnector();
        var source = new DataSourceConfig(
            Id: "src-trino-live",
            Name: "Live Mock Trino",
            ConnectorType: ConnectorTypes.TrinoLakehouse,
            Enabled: true,
            Settings: new SourceSettings(
                Mode: "live",
                EndpointUrl: "http://127.0.0.1:8080/",
                Region: "ap-southeast-2"),
            CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
            UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));
        var ctx = new ConnectorContext(source, HttpHandler: handler);

        var test = await connector.TestConnectionAsync(ctx);
        Assert.True(test.Ok);
        Assert.Equal("live", test.Mode);
        Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.Equal("live", inv.Mode);
        Assert.Single(inv.Assets); // Malicious SQL-injection table name skipped!
        Assert.True(inv.Repositories[0].PublicAccessEnabled);
        Assert.False(inv.Repositories[0].Encrypted);

        var tbl = inv.Assets[0];
        Assert.Equal("iceberg.grants.applicants.jsonl", tbl.Name);

        var sample = await connector.ReadAssetSampleAsync(ctx, tbl, 32 * 1024);
        var cls = AustralianClassifierEngine.ClassifyBuffer(sample, tbl.Name, tbl.MimeType);
        Assert.Single(cls.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, cls.UniqueRuleIds);

        Assert.NotEmpty(seenSql);
        Assert.All(seenSql, static s => Assert.True(
            s.StartsWith("SHOW ", StringComparison.OrdinalIgnoreCase) || s.StartsWith("SELECT ", StringComparison.OrdinalIgnoreCase)));

        Assert.Throws<InvalidOperationException>(() => TrinoLakehouseConnector.EnsureReadOnlySql("DROP TABLE iceberg.grants.applicants"));
        Assert.Throws<InvalidOperationException>(() => TrinoLakehouseConnector.EnsureReadOnlySql("SELECT 1; DELETE FROM x"));
        Assert.Throws<ArgumentException>(() => TrinoLakehouseConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:8080/")));
        Assert.Throws<ArgumentException>(() => TrinoLakehouseConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@trino.internal.gov.au:8443/")));
    }

    private sealed class StubTrinoHandler(List<string> seenSql) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";

            if (path == "/v1/info")
            {
                return JsonOk("{\"nodeVersion\":{\"version\":\"462\"},\"starting\":false}");
            }

            if (path == "/v1/statement")
            {
                var sql = request.Content is not null ? await request.Content.ReadAsStringAsync(cancellationToken) : "";
                seenSql.Add(sql);

                if (sql == "SELECT 1") return JsonOk("{\"columns\":[{\"name\":\"_col0\"}],\"data\":[[1]]}");
                if (sql.Equals("SHOW CATALOGS", StringComparison.OrdinalIgnoreCase))
                {
                    return JsonOk("{\"columns\":[{\"name\":\"Catalog\"}],\"data\":[[\"system\"],[\"iceberg\"]]}");
                }

                if (sql.Contains("information_schema.tables", StringComparison.Ordinal))
                {
                    return JsonOk("{\"columns\":[{\"name\":\"table_schema\"},{\"name\":\"table_name\"}],\"data\":[[\"grants\",\"applicants\"],[\"grants\",\"bad;DROP TABLE x\"]]}");
                }

                if (sql.Contains("\"iceberg\".\"grants\".\"applicants\"", StringComparison.Ordinal))
                {
                    return JsonOk("{\"nextUri\":\"http://127.0.0.1:8080/v1/statement/executing/1\",\"columns\":[{\"name\":\"order_id\"},{\"name\":\"applicant_tfn\"},{\"name\":\"medicare_number\"}]}");
                }
            }

            if (path == "/v1/statement/executing/1")
            {
                return JsonOk("{\"columns\":[{\"name\":\"order_id\"},{\"name\":\"applicant_tfn\"},{\"name\":\"medicare_number\"}],\"data\":[[\"865 414 088\",\"123 456 782\",\"2428 77910 1\"]]}");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
