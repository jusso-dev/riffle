using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class AwsSsmParamsConnectorTests
{
    [Fact]
    public async Task AwsSsmFixture_EndToEndScan_FlagsOffshoreUnencryptedStringsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign AWS SSM Fixture",
            ConnectorType: ConnectorTypes.AwsSsmParams,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "ssm-prefix-grants-staging.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "ssm-prefix-payroll-prod.env");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "ssm-prefix-secops-prod.env");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "ssm-prefix-grants-staging.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task AwsSsmLiveMode_SignsSigV4NeverDecryptsSecureStringsAndBlocksSsrf()
    {
        var seenTargets = new List<string>();
        var seenAuthHeaders = new List<string>();
        var seenGetBodies = new List<string>();

        var handler = new StubHttpHandler(async req =>
        {
            var target = req.Headers.TryGetValues("X-Amz-Target", out var tv) ? tv.FirstOrDefault() ?? string.Empty : string.Empty;
            var auth = req.Headers.TryGetValues("Authorization", out var av) ? av.FirstOrDefault() ?? string.Empty : string.Empty;
            if (target.Length == 0) return new HttpResponseMessage(HttpStatusCode.Forbidden);
            seenTargets.Add(target);
            seenAuthHeaders.Add(auth);

            var body = await req.Content!.ReadAsStringAsync();
            if (target == "AmazonSSM.DescribeParameters")
            {
                return AmzJsonOk("""
                    {
                      "Parameters": [
                        { "Name": "/grants/prod/order_id", "Type": "String" },
                        { "Name": "/grants/prod/default_tfn", "Type": "String" },
                        { "Name": "/grants/prod/db_url", "Type": "String" },
                        { "Name": "/grants/prod/kms_master_secret", "Type": "SecureString" }
                      ]
                    }
                    """);
            }

            if (target == "AmazonSSM.GetParameter")
            {
                seenGetBodies.Add(body);
                return AmzJsonOk("""{"Parameter":{"Name":"/grants/prod/default_tfn","Type":"String","Value":"123 456 782"}}""");
            }

            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        });

        var prevAk = Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID");
        var prevSk = Environment.GetEnvironmentVariable("AWS_SECRET_ACCESS_KEY");
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET");
        try
        {
            var connector = new AwsSsmParamsConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-ssm-live",
                Name: "Live AWS SSM Stub",
                ConnectorType: ConnectorTypes.AwsSsmParams,
                Enabled: true,
                Settings: new SourceSettings(Mode: "live", Region: "ap-southeast-2"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(3, inv.Assets.Count);
            Assert.Contains(inv.Warnings, static w => w.Contains("1 parameter is encrypted (SecureString)", StringComparison.Ordinal));
            Assert.All(seenAuthHeaders, static h =>
            {
                Assert.Contains("AWS4-HMAC-SHA256", h, StringComparison.Ordinal);
                Assert.Contains("ap-southeast-2/ssm/aws4_request", h, StringComparison.Ordinal);
                Assert.Contains("x-amz-target", h, StringComparison.Ordinal);
            });

            Assert.Equal("DEFAULT_TFN=123 456 782\n", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[1], 64 * 1024)));
            Assert.Single(seenGetBodies);
            Assert.All(seenGetBodies, static b =>
            {
                Assert.Contains("\"WithDecryption\":false", b, StringComparison.Ordinal);
                Assert.DoesNotContain("kms_master_secret", b, StringComparison.Ordinal);
            });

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
