using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class AwsSecretsManagerConnectorTests
{
    [Fact]
    public async Task AwsSecretsMgrFixture_EndToEndScan_FlagsOffshoreWildcardAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign AWS Secrets Manager Posture",
            ConnectorType: ConnectorTypes.AwsSecretsMgr,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "secret-posture-grants-staging.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // TAG_ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "secret-posture-payroll-prod.env");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "secret-posture-secops-prod.env");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "secret-posture-grants-staging.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task AwsSecretsMgrLiveMode_NeverCallsGetSecretValueInspectsResourcePolicyAndBlocksSsrf()
    {
        var seenTargets = new List<string>();
        var seenAuth = new List<string>();

        var handler = new StubHttpHandler(req =>
        {
            var target = req.Headers.TryGetValues("X-Amz-Target", out var tv) ? tv.FirstOrDefault() ?? string.Empty : string.Empty;
            var auth = req.Headers.TryGetValues("Authorization", out var av) ? av.FirstOrDefault() ?? string.Empty : string.Empty;
            if (target.Length == 0) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            seenTargets.Add(target);
            seenAuth.Add(auth);

            if (target == "secretsmanager.ListSecrets")
            {
                return Task.FromResult(AmzJsonOk("""
                    {
                      "SecretList": [
                        {
                          "ARN": "arn:aws:secretsmanager:ap-southeast-2:111122223333:secret:grants/prod-AbCdEf",
                          "Name": "grants/prod",
                          "Description": "Grants DB secret with accidental TFN 123 456 782",
                          "RotationEnabled": false,
                          "LastChangedDate": 1766620800,
                          "Tags": [
                            { "Key": "OrderId", "Value": "865 414 088" },
                            { "Key": "FallbackDsn", "Value": "postgresql://sm_ro:S3cur3LiveSm99!@pg-syd.internal:5432/grants" }
                          ]
                        }
                      ]
                    }
                    """));
            }

            if (target == "secretsmanager.GetResourcePolicy")
            {
                return Task.FromResult(AmzJsonOk("""
                    {
                      "ARN": "arn:aws:secretsmanager:ap-southeast-2:111122223333:secret:grants/prod-AbCdEf",
                      "Name": "grants/prod",
                      "ResourcePolicy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"secretsmanager:GetSecretValue\",\"Resource\":\"*\"}]}"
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
            var connector = new AwsSecretsManagerConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-sm-live",
                Name: "Live AWS Secrets Manager Stub",
                ConnectorType: ConnectorTypes.AwsSecretsMgr,
                Enabled: true,
                Settings: new SourceSettings(Mode: "live", Region: "ap-southeast-2"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.All(seenTargets, static t =>
            {
                Assert.DoesNotContain("GetSecretValue", t, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("BatchGetSecretValue", t, StringComparison.OrdinalIgnoreCase);
            });
            Assert.All(seenAuth, static a => Assert.Contains("ap-southeast-2/secretsmanager/aws4_request", a, StringComparison.Ordinal));
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Contains(inv.Repositories[0].Grants, static g => g.External && g.PrincipalName == "Anyone with an AWS account");

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("TAG_FALLBACK_DSN=postgresql://sm_ro:", sample, StringComparison.Ordinal);

            Assert.False((await connector.TestConnectionAsync(ctx with { Source = liveSource with { Settings = liveSource.Settings with { EndpointUrl = "http://169.254.169.254/" } } })).Ok);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", prevAk);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", prevSk);
        }
    }

    private static HttpResponseMessage AmzJsonOk(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/x-amz-json-1.1"),
        };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request);
    }
}
