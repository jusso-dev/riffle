using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class TerraformCloudConnectorTests
{
    [Fact]
    public async Task TerraformCloudFixture_EndToEndScan_DetectsGlobalRemoteStateUnmaskedVarsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Terraform Enterprise Fixture",
            ConnectorType: ConnectorTypes.TerraformCloud,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "workspace-global-grants-state.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "workspace-prod-payroll-infra.env");
        Assert.Contains(payroll.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payroll.Classification.UniqueRuleIds);

        var billing = Assert.Single(scan.Assets, static a => a.Name == "workspace-billing-edge.env");
        Assert.Contains(ClassifierRuleIds.AuAbn, billing.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, billing.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "workspace-secops-oidc-vault.env");
        Assert.False(clean.IsSensitive);

        var globalFinding = Assert.Single(scan.Findings, static f => f.AssetName == "workspace-global-grants-state.env");
        var playbook = engine.GetRemediationPlaybook(globalFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task TerraformCloudLiveMode_StrictlyUsesHttpGetSkipsSensitiveVarsAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var path = req.RequestUri!.AbsolutePath;

            if (path == "/api/v2/account/details")
            {
                return Task.FromResult(JsonOk("""{"data":{"attributes":{"username":"riffle-tfe-ro"}}}"""));
            }

            if (path == "/api/v2/organizations/agency-au/workspaces")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "data": [
                        {
                          "id": "ws-grants-01",
                          "attributes": { "name": "grants-prod", "global-remote-state": true },
                          "relationships": { "current-state-version": { "data": { "id": "sv-1" } } }
                        }
                      ]
                    }
                    """));
            }

            if (path == "/api/v2/workspaces/ws-grants-01/vars")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "data": [
                        { "attributes": { "key": "ORDER_ID", "value": "865 414 088", "sensitive": false } },
                        { "attributes": { "key": "DEFAULT_TFN", "value": "123 456 782", "sensitive": false } },
                        { "attributes": { "key": "PROPERLY_MASKED_KEY", "value": null, "sensitive": true } }
                      ]
                    }
                    """));
            }

            if (path == "/api/v2/workspaces/ws-grants-01/current-state-version-outputs")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "data": [
                        { "attributes": { "name": "db_url", "value": "postgresql://tfe:S3cur3Live99!@pg.internal:5432/grants", "sensitive": false } },
                        { "attributes": { "name": "masked_out", "value": "hidden", "sensitive": true } }
                      ]
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var tokenEnv = "RIFFLE_TEST_TFE_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-tfe-api-token");
        try
        {
            var connector = new TerraformCloudConnector();
            var ctx = new ConnectorContext(
                Source: new DataSourceConfig(
                    Id: "src-tfe-live",
                    Name: "Live Sovereign TFE",
                    ConnectorType: ConnectorTypes.TerraformCloud,
                    Enabled: true,
                    Settings: new SourceSettings(
                        Mode: "live",
                        EndpointUrl: "https://tfe.internal.gov.au/",
                        ProjectId: "agency-au",
                        DelegatedTokenEnvVar: tokenEnv),
                    CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                    UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
                HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(["variables", "state"], inv.Assets.Select(static a => a.Metadata!["kind"]));
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.Contains(inv.Warnings, static w => w.Contains("global-remote-state=true", StringComparison.Ordinal));

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("DEFAULT_TFN=123 456 782", sample, StringComparison.Ordinal);
            Assert.DoesNotContain("PROPERLY_MASKED_KEY", sample, StringComparison.Ordinal);

            // This token may not read the state itself, so what the workspace publishes is read instead.
            var outputs = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[1], 64 * 1024));
            Assert.Contains("db_url=postgresql://", outputs, StringComparison.Ordinal);
            Assert.DoesNotContain("masked_out", outputs, StringComparison.Ordinal);
            Assert.True(inv.Assets[1].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }

        Assert.Throws<ArgumentException>(() => TerraformCloudConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        Assert.Throws<ArgumentException>(() => TerraformCloudConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@tfe.internal.gov.au/")));
    }

    private static HttpResponseMessage JsonOk(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/vnd.api+json"),
        };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request);
    }
}
