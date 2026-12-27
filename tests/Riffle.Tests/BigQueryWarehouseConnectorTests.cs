using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class BigQueryWarehouseConnectorTests
{
    [Fact]
    public async Task BigQueryFixture_EndToEndScan_DetectsOffshoreUsAllUsersDomainAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign BigQuery Warehouse Fixture",
            ConnectorType: ConnectorTypes.BigQueryWarehouse,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "public_grants_us-applicants.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "syd_hr-payroll_banking.jsonl");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "syd_secops-masked_metrics.jsonl");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "public_grants_us-applicants.jsonl");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task BigQueryLiveMode_StrictlyUsesHttpGetZeroSqlScanAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path.EndsWith(":getIamPolicy", StringComparison.Ordinal)) return Task.FromResult(JsonOk("{}")); // Google asks this question by POST.
            seenMethods.Add(req.Method);

            if (path == "/bigquery/v2/projects/agency-au/datasets")
            {
                return Task.FromResult(JsonOk("{\"datasets\":[{\"datasetReference\":{\"datasetId\":\"grants_syd\"}}]}"));
            }

            if (path == "/bigquery/v2/projects/agency-au/datasets/grants_syd")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "location": "australia-southeast1",
                      "access": [
                        { "role": "READER", "specialGroup": "allUsers" }
                      ]
                    }
                    """));
            }

            if (path == "/bigquery/v2/projects/agency-au/datasets/grants_syd/tables")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "tables": [
                        { "type": "VIEW", "tableReference": { "tableId": "summary_view" } },
                        { "type": "TABLE", "tableReference": { "tableId": "applicants" } }
                      ]
                    }
                    """));
            }

            if (path == "/bigquery/v2/projects/agency-au/datasets/grants_syd/tables/applicants")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "schema": { "fields": [{ "name": "order_id" }, { "name": "applicant_tfn" }] }
                    }
                    """));
            }

            if (path == "/bigquery/v2/projects/agency-au/datasets/grants_syd/tables/applicants/data")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "rows": [
                        { "f": [{ "v": "865 414 088" }, { "v": "123 456 782" }] }
                      ]
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var tokenEnv = "RIFFLE_TEST_BQ_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-gcp-oauth-ro");
        try
        {
            var connector = new BigQueryWarehouseConnector();
            var ctx = new ConnectorContext(
                Source: new DataSourceConfig(
                    Id: "src-bq-live",
                    Name: "Live BigQuery Sydney",
                    ConnectorType: ConnectorTypes.BigQueryWarehouse,
                    Enabled: true,
                    Settings: new SourceSettings(
                        Mode: "live",
                        ProjectId: "agency-au",
                        DelegatedTokenEnvVar: tokenEnv),
                    CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                    UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
                HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets); // VIEW skipped cleanly
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Equal("australia-southeast1", inv.Repositories[0].Region);

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("\"applicant_tfn\":\"123 456 782\"", sample, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }

        Assert.Equal("us-multi-region", BigQueryWarehouseConnector.NormaliseBigQueryLocation("US"));
        Assert.Equal("australia-southeast1", BigQueryWarehouseConnector.NormaliseBigQueryLocation("australia-southeast1"));
        Assert.Throws<ArgumentException>(() => BigQueryWarehouseConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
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
