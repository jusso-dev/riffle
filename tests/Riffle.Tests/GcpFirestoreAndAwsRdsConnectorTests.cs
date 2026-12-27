using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class GcpFirestoreAndAwsRdsConnectorTests
{
    [Fact]
    public async Task GcpFirestoreFixtureAndLive_FlagsNam5OffshoreOpenRulesFlattensFieldsAndBlocksSsrf()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign GCP Firestore",
            ConnectorType: ConnectorTypes.GcpFirestore,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "australia-southeast1")));

        Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
        var scan = await engine.RunScanAsync(new TriggerScanRequest([src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "grants-applicants.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);

        var finding = Assert.Single(scan.Findings, static f => f.AssetName == "grants-applicants.jsonl");
        var pb = engine.GetRemediationPlaybook(finding.Id)!;
        Assert.NotEmpty(pb.Commands);

        // Live stub test
        var handler = new StubHttpHandler(req =>
        {
            var url = req.RequestUri!.ToString();
            if (url.EndsWith("/databases", StringComparison.Ordinal))
            {
                return Task.FromResult(JsonOk("""{"databases":[{"name":"projects/au-prod/databases/(default)","locationId":"nam5"}]}"""));
            }
            return Task.FromResult(JsonOk("""{"documents":[{"name":"projects/au-prod/databases/(default)/documents/grants/1","fields":{"order_id":{"stringValue":"865 414 088"},"applicant_tfn":{"stringValue":"123 456 782"}}}]}"""));
        });

        var prevTok = Environment.GetEnvironmentVariable("RIFFLE_GCP_FIRESTORE_TOKEN");
        Environment.SetEnvironmentVariable("RIFFLE_GCP_FIRESTORE_TOKEN", "ya29" + ".mock-firestore-token");
        try
        {
            var connector = new GcpFirestoreConnector();
            var liveSrc = new DataSourceConfig("src-fs-live", "Live FS", ConnectorTypes.GcpFirestore, true,
                new SourceSettings(Mode: "live", ProjectId: "au-prod", TableAllowlist: ["grants"]),
                DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(liveSrc, HttpHandler: handler);
            Assert.True((await connector.TestConnectionAsync(ctx)).Ok);
            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.Equal("nam5", inv.Repositories[0].Region);
            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("\"applicant_tfn\":\"123 456 782\"", sample, StringComparison.Ordinal);
            Assert.Throws<ArgumentException>(() => GcpFirestoreConnector.ResolveBaseUri(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_GCP_FIRESTORE_TOKEN", prevTok);
        }
    }

    [Fact]
    public async Task AwsRdsPostureFixtureAndLive_FlagsPublicUnencryptedOffshoreAndUsesSigV4()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign AWS RDS Posture",
            ConnectorType: ConnectorTypes.AwsRdsPosture,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
        var scan = await engine.RunScanAsync(new TriggerScanRequest([src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "rds-posture-rds-grants-staging-use1.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);

        var finding = Assert.Single(scan.Findings, static f => f.AssetName == "rds-posture-rds-grants-staging-use1.env");
        var pb = engine.GetRemediationPlaybook(finding.Id)!;
        Assert.NotEmpty(pb.Commands);

        // Live SigV4 XML stub test
        var seenAuth = new List<string>();
        var handler = new StubHttpHandler(req =>
        {
            if (!req.RequestUri!.Query.Contains("DescribeDBInstances", StringComparison.Ordinal)) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            if (req.Headers.TryGetValues("Authorization", out var a)) seenAuth.Add(a.First());
            const string xml = """
                <DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
                  <DescribeDBInstancesResult>
                    <DBInstances>
                      <DBInstance>
                        <DBInstanceIdentifier>grants-live-pg</DBInstanceIdentifier>
                        <DBInstanceArn>arn:aws:rds:ap-southeast-2:111122223333:db:grants-live-pg</DBInstanceArn>
                        <Engine>postgres</Engine>
                        <PubliclyAccessible>true</PubliclyAccessible>
                        <StorageEncrypted>false</StorageEncrypted>
                        <DeletionProtection>false</DeletionProtection>
                        <IAMDatabaseAuthenticationEnabled>false</IAMDatabaseAuthenticationEnabled>
                        <TagList>
                          <Tag><Key>OwnerTfn</Key><Value>123 456 782</Value></Tag>
                        </TagList>
                      </DBInstance>
                    </DBInstances>
                  </DescribeDBInstancesResult>
                </DescribeDBInstancesResponse>
                """;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(xml, Encoding.UTF8, "application/xml") });
        });

        var prevAk = Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID");
        var prevSk = Environment.GetEnvironmentVariable("AWS_SECRET_ACCESS_KEY");
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET");
        try
        {
            var connector = new AwsRdsPostureConnector();
            var liveSrc = new DataSourceConfig("src-rds-live", "Live RDS", ConnectorTypes.AwsRdsPosture, true,
                new SourceSettings(Mode: "live", Region: "ap-southeast-2"),
                DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(liveSrc, HttpHandler: handler);
            Assert.True((await connector.TestConnectionAsync(ctx)).Ok);
            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.All(seenAuth, static a => Assert.Contains("ap-southeast-2/rds/aws4_request", a, StringComparison.Ordinal));
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.False(inv.Repositories[0].Encrypted);
            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("TAG_OWNER_TFN=123 456 782", sample, StringComparison.Ordinal);
            Assert.False((await connector.TestConnectionAsync(ctx with { Source = ctx.Source with { Settings = ctx.Source.Settings with { EndpointUrl = "http://169.254.169.254/" } } })).Ok);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", prevAk);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", prevSk);
        }
    }

    private static HttpResponseMessage JsonOk(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request);
    }
}
