using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class BuildkiteCiConnectorTests
{
    [Fact]
    public async Task BuildkiteFixture_EndToEndScan_DetectsPublicPipelineSecretsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Buildkite Fixture",
            ConnectorType: ConnectorTypes.BuildkiteCi,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "pipeline-public-grants-ci.yaml");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "pipeline-org-payroll-release.yaml");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payroll.Classification.UniqueRuleIds);

        var billing = Assert.Single(scan.Assets, static a => a.Name == "pipeline-external-billing-sync.yaml");
        Assert.Contains(billing.Exposures, static e => e.Type == "external-share");
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, billing.Classification.UniqueRuleIds); // bkua_ token

        var clean = Assert.Single(scan.Assets, static a => a.Name == "pipeline-secops-oidc-deploy.yaml");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "pipeline-public-grants-ci.yaml");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task BuildkiteLiveMode_StrictlyUsesHttpGetFlagsPublicPipelineAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var path = req.RequestUri!.AbsolutePath;

            if (path == "/v2/user")
            {
                return Task.FromResult(JsonOk("{\"id\":\"u-1\",\"name\":\"Riffle RO Auditor\"}"));
            }

            if (path == "/v2/organizations/agency-au/pipelines")
            {
                return Task.FromResult(JsonOk("""
                    [
                      {
                        "slug": "grants-api",
                        "visibility": "public",
                        "web_url": "https://buildkite.com/agency-au/grants-api",
                        "env": {
                          "ORDER_ID": "865 414 088",
                          "GRANTS_DSN": "postgresql://bk_live:S3cur3Bk99!@pg-syd.internal:5432/grants"
                        },
                        "configuration": "steps:\n  - label: deploy\n    command: ./deploy.sh\n",
                        "provider": {
                          "settings": { "build_pull_request_forks": true }
                        }
                      }
                    ]
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        const string envVar = "RIFFLE_TEST_BUILDKITE_TOKEN";
        Environment.SetEnvironmentVariable(envVar, "bkua" + "_0000111122223333444455556666777788889999");
        try
        {
            var connector = new BuildkiteCiConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-bk-live",
                Name: "Live Buildkite Stub",
                ConnectorType: ConnectorTypes.BuildkiteCi,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://api.buildkite.com/",
                    ProjectId: "agency-au",
                    DelegatedTokenEnvVar: envVar),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.Single(inv.Assets);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Contains(inv.Assets[0].Grants, static g => g.Anonymous);
            Assert.Contains(inv.Assets[0].Grants, static g => g.External && g.Mechanism == "buildkite-fork-pr-enabled");

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("GRANTS_DSN:", sample, StringComparison.Ordinal);

            Assert.Throws<ArgumentException>(() => BuildkiteCiConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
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
