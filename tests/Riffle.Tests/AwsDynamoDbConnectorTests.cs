using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class AwsDynamoDbConnectorTests
{
    [Fact]
    public async Task AwsDynamoDbFixture_EndToEndScan_FlagsOffshoreWildcardIsolatesOrderIdAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign AWS DynamoDB Fixture",
            ConnectorType: ConnectorTypes.AwsDynamoDb,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("sample data", testRes.Identity);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "grants-applicants-staging.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "secops-audit-cmk.jsonl");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "grants-applicants-staging.jsonl");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task AwsDynamoDbLiveMode_UsesSigV4FlattensAttributeValuesAndBlocksSsrf()
    {
        var seenTargets = new List<string>();
        var seenAuth = new List<string>();

        var handler = new StubHttpHandler(req =>
        {
            if (!req.Headers.TryGetValues("X-Amz-Target", out var targets)) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            var target = targets.First();
            seenTargets.Add(target);
            if (req.Headers.TryGetValues("Authorization", out var a)) seenAuth.Add(a.First());

            if (target == "DynamoDB_20120810.ListTables")
            {
                return Task.FromResult(DdbJsonOk("""{"TableNames":["grants-live"]}"""));
            }
            if (target == "DynamoDB_20120810.DescribeTable")
            {
                return Task.FromResult(DdbJsonOk("""{"Table":{"TableName":"grants-live","TableArn":"arn:aws:dynamodb:ap-southeast-2:111122223333:table/grants-live","SSEDescription":{"Status":"ENABLED","SSEType":"AES256"}}}"""));
            }
            if (target == "DynamoDB_20120810.GetResourcePolicy")
            {
                return Task.FromResult(DdbJsonOk("""{"Policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"dynamodb:Scan\",\"Resource\":\"*\"}]}"}"""));
            }
            if (target == "DynamoDB_20120810.Scan")
            {
                return Task.FromResult(DdbJsonOk("""
                    {
                      "Items": [
                        {
                          "order_id": { "S": "865 414 088" },
                          "applicant_tfn": { "S": "123 456 782" },
                          "meta": { "M": { "medicare_number": { "S": "2428 77910 1" } } }
                        }
                      ]
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest));
        });

        var prevAk = Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID");
        var prevSk = Environment.GetEnvironmentVariable("AWS_SECRET_ACCESS_KEY");
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET");
        try
        {
            var connector = new AwsDynamoDbConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-ddb-live",
                Name: "Live AWS DynamoDB Stub",
                ConnectorType: ConnectorTypes.AwsDynamoDb,
                Enabled: true,
                Settings: new SourceSettings(Mode: "live", Region: "ap-southeast-2"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.All(seenAuth, static a => Assert.Contains("ap-southeast-2/dynamodb/aws4_request", a, StringComparison.Ordinal));
            Assert.All(seenTargets, static t =>
            {
                Assert.DoesNotContain("PutItem", t, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("DeleteItem", t, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("UpdateItem", t, StringComparison.OrdinalIgnoreCase);
            });
            Assert.True(inv.Repositories[0].PublicAccessEnabled);

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("\"applicant_tfn\":\"123 456 782\"", sample, StringComparison.Ordinal);
            Assert.Contains("\"medicare_number\":\"2428 77910 1\"", sample, StringComparison.Ordinal);

            Assert.False((await connector.TestConnectionAsync(ctx with { Source = liveSource with { Settings = liveSource.Settings with { EndpointUrl = "http://169.254.169.254/" } } })).Ok);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", prevAk);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", prevSk);
        }
    }

    private static HttpResponseMessage DdbJsonOk(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/x-amz-json-1.0"),
        };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request);
    }
}
