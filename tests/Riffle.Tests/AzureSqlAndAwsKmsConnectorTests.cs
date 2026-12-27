using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class AzureSqlAndAwsKmsConnectorTests
{
    [Fact]
    public async Task AzureSqlSample_FlagsAnOpenFirewallAndADatabaseHeldOverseas()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Azure SQL Posture",
            ConnectorType: ConnectorTypes.AzureSqlPosture,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "australiaeast")));

        Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
        var scan = await engine.RunScanAsync(new TriggerScanRequest([src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "sql-posture-sql-grants-staging-eus.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "open-network");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);

        var finding = Assert.Single(scan.Findings, static f => f.AssetName == "sql-posture-sql-grants-staging-eus.env");
        var pb = engine.GetRemediationPlaybook(finding.Id)!;
        Assert.NotEmpty(pb.Commands);
    }

    [Fact]
    public async Task AwsKmsPostureFixtureAndLive_NeverCallsDecryptFlagsWildcardPolicyAndRotation()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign AWS KMS Posture",
            ConnectorType: ConnectorTypes.AwsKmsPosture,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
        var scan = await engine.RunScanAsync(new TriggerScanRequest([src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "kms-posture-cmk-grants-staging-use1.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);

        var finding = Assert.Single(scan.Findings, static f => f.AssetName == "kms-posture-cmk-grants-staging-use1.env");
        var pb = engine.GetRemediationPlaybook(finding.Id)!;
        Assert.NotEmpty(pb.Commands);

        var seenTargets = new List<string>();
        var seenAuth = new List<string>();
        var handler = new StubHttpHandler(req =>
        {
            if (!req.Headers.TryGetValues("X-Amz-Target", out var targets)) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            var target = targets.First();
            seenTargets.Add(target);
            if (req.Headers.TryGetValues("Authorization", out var a)) seenAuth.Add(a.First());

            return target switch
            {
                "TrentService.ListKeys" => Task.FromResult(JsonOk("""{"Keys":[{"KeyId":"cmk-live-1","KeyArn":"arn:aws:kms:ap-southeast-2:111122223333:key/cmk-live-1"}]}""")),
                "TrentService.DescribeKey" => Task.FromResult(JsonOk("""{"KeyMetadata":{"KeyId":"cmk-live-1","KeyManager":"CUSTOMER","Description":"Grants CMK"}}""")),
                "TrentService.GetKeyRotationStatus" => Task.FromResult(JsonOk("""{"KeyRotationEnabled":false}""")),
                "TrentService.GetKeyPolicy" => Task.FromResult(JsonOk("""{"Policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"kms:Decrypt\",\"Resource\":\"*\"}]}"}""")),
                "TrentService.ListResourceTags" => Task.FromResult(JsonOk("""{"Tags":[{"TagKey":"OwnerTfn","TagValue":"123 456 782"}]}""")),
                _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest)),
            };
        });

        var prevAk = Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID");
        var prevSk = Environment.GetEnvironmentVariable("AWS_SECRET_ACCESS_KEY");
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET");
        try
        {
            var connector = new AwsKmsPostureConnector();
            var liveSrc = new DataSourceConfig("src-kms-live", "Live KMS", ConnectorTypes.AwsKmsPosture, true,
                new SourceSettings(Mode: "live", Region: "ap-southeast-2"),
                DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(liveSrc, HttpHandler: handler);
            Assert.True((await connector.TestConnectionAsync(ctx)).Ok);
            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.All(seenAuth, static a => Assert.Contains("ap-southeast-2/kms/aws4_request", a, StringComparison.Ordinal));
            Assert.All(seenTargets, static t =>
            {
                Assert.DoesNotContain("Decrypt", t, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("GenerateDataKey", t, StringComparison.OrdinalIgnoreCase);
            });
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Contains(inv.Warnings, static w => w.StartsWith("1 key is never replaced", StringComparison.Ordinal));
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
