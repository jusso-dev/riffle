using System.Net;
using System.Text;
using System.Text.Json;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class SnowflakeWarehouseConnectorTests
{
    [Fact]
    public async Task SnowflakeWarehouseFixture_EndToEndScan_DetectsOffshoreRegionPublicRoleAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Snowflake Warehouse Fixture (#50 Milestone)",
            ConnectorType: ConnectorTypes.SnowflakeWarehouse,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var offshore = Assert.Single(scan.Assets, static a => a.Name == "staging-public-grants.jsonl");
        Assert.Contains(offshore.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(offshore.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Single(offshore.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, offshore.Classification.UniqueRuleIds);

        // Verify APP 8.1 Data Residency Audit catches the offshore us-west-2 Snowflake table cleanly!
        var residency = engine.GetDataResidencyAudit();
        Assert.Equal("non-compliant", residency.ComplianceStatus);
        Assert.Equal(1, residency.OffshoreSensitiveAssets);
        Assert.Equal(2, residency.SovereignSensitiveAssets);
        Assert.Contains(residency.OffshoreAssets, static a => a.Region == "us-west-2" && a.AssetName == "staging-public-grants.jsonl");

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "prod-hr-payroll.jsonl");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "prod-secops-masked.jsonl");
        Assert.False(clean.IsSensitive);

        var offshoreFinding = Assert.Single(scan.Findings, static f => f.AssetName == "staging-public-grants.jsonl");
        var playbook = engine.GetRemediationPlaybook(offshoreFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task SnowflakeWarehouseLiveMode_EnforcesReadOnlySqlNormalisesRegionAndBlocksSsrf()
    {
        var executedSql = new List<string>();
        var handler = new StubHttpHandler(async req =>
        {
            var body = await req.Content!.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            var sql = doc.RootElement.GetProperty("statement").GetString()!;
            executedSql.Add(sql);

            if (sql.StartsWith("SELECT CURRENT_REGION()", StringComparison.Ordinal))
            {
                return JsonOk("""
                    {
                      "resultSetMetaData": { "rowType": [{ "name": "CURRENT_REGION()" }, { "name": "CURRENT_ROLE()" }, { "name": "CURRENT_WAREHOUSE()" }] },
                      "data": [["AWS_AP_SOUTHEAST_2", "RIFFLE_RO", "AUDIT_XS"]]
                    }
                    """);
            }

            if (sql == "SHOW TERSE DATABASES") return JsonOk("""{"resultSetMetaData":{"rowType":[{"name":"created_on"},{"name":"name"}]},"data":[["1","SNOWFLAKE"],["1","GRANTS_AU"]]}""");
            if (sql.Contains("\"GRANTS_AU\".INFORMATION_SCHEMA.TABLES", StringComparison.Ordinal)) return JsonOk("""{"resultSetMetaData":{"rowType":[]},"data":[["PUBLIC","CITIZENS","2048","12","2026-12-01T00:00:00Z","2026-01-01T00:00:00Z","GRANTS_OWNER"]]}""");

            if (sql.StartsWith("SELECT * FROM \"GRANTS_AU\".\"PUBLIC\".\"CITIZENS\"", StringComparison.Ordinal))
            {
                return JsonOk("""
                    {
                      "resultSetMetaData": { "rowType": [{ "name": "order_id" }, { "name": "applicant_tfn" }] },
                      "data": [["865 414 088", "123 456 782"]]
                    }
                    """);
            }

            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        });

        var tokenEnv = "RIFFLE_TEST_SF_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokenEnv, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJSSUZGTEUifQ.syntheticSig");
        try
        {
            var connector = new SnowflakeWarehouseConnector();
            var ctx = new ConnectorContext(
                Source: new DataSourceConfig(
                    Id: "src-sf-live",
                    Name: "Live Snowflake Sydney",
                    ConnectorType: ConnectorTypes.SnowflakeWarehouse,
                    Enabled: true,
                    Settings: new SourceSettings(
                        Mode: "live",
                        EndpointUrl: "https://agencyau-syd.ap-southeast-2.snowflakecomputing.com/",
                        DelegatedTokenEnvVar: tokenEnv),
                    CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                    UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
                HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);
            Assert.Contains("ap-southeast-2", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets); // SNOWFLAKE system DB skipped cleanly
            Assert.Equal("ap-southeast-2", inv.Repositories[0].Region);
            Assert.All(executedSql, static sql => TrinoLakehouseConnector.EnsureReadOnlySql(sql));

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("\"applicant_tfn\":\"123 456 782\"", sample, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }

        Assert.Equal("ap-southeast-2", SnowflakeWarehouseConnector.NormaliseSnowflakeRegion("AWS_AP_SOUTHEAST_2"));
        Assert.Equal("us-west-2", SnowflakeWarehouseConnector.NormaliseSnowflakeRegion("AWS_US_WEST_2"));
        Assert.Throws<ArgumentException>(() => SnowflakeWarehouseConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        Assert.Throws<ArgumentException>(() => SnowflakeWarehouseConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@agency.snowflakecomputing.com/")));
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
