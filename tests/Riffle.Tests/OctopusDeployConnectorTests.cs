using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class OctopusDeployConnectorTests
{
    [Fact]
    public async Task OctopusDeployFixture_EndToEndScan_DetectsGuestPlaintextVariablesAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Octopus Deploy Fixture",
            ConnectorType: ConnectorTypes.OctopusDeploy,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "library-shared-grants-vars.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "project-payroll-deploy-vars.env");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "library-secops-oidc-vars.env");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "library-shared-grants-vars.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task OctopusDeployLiveMode_StrictlyUsesHttpGetSkipsSensitiveVarsAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var path = req.RequestUri!.AbsolutePath;

            if (path == "/api")
            {
                return Task.FromResult(JsonOk("{\"Version\":\"2026.2.1045\"}"));
            }

            if (path == "/api/spaces/all")
            {
                return Task.FromResult(JsonOk("[{\"Id\":\"Spaces-1\",\"Name\":\"Default\"}]"));
            }

            if (path == "/api/Spaces-1/libraryvariablesets/all")
            {
                return Task.FromResult(JsonOk("[{\"Id\":\"LibraryVariableSets-1\",\"Name\":\"Grants Shared\",\"VariableSetId\":\"variableset-LibraryVariableSets-1\"}]"));
            }

            if (path == "/api/Spaces-1/projects/all")
            {
                return Task.FromResult(JsonOk("[]"));
            }

            if (path == "/api/Spaces-1/variables/variableset-LibraryVariableSets-1")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "Variables": [
                        { "Name": "MaskedSecret", "Value": null, "IsSensitive": true },
                        { "Name": "VaultRef", "Value": "#{Vault.DbPassword}", "IsSensitive": false },
                        { "Name": "OrderId", "Value": "865 414 088", "IsSensitive": false },
                        { "Name": "Grants.DbUrl", "Value": "postgresql://octo:S3cur3Live99!@pg-syd.internal:5432/grants", "IsSensitive": false }
                      ]
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        const string envVar = "RIFFLE_TEST_OCTOPUS_KEY";
        Environment.SetEnvironmentVariable(envVar, "API-" + "SYNTHETICOCTOPUSTESTKEY123456");
        try
        {
            var connector = new OctopusDeployConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-octo-live",
                Name: "Live Octopus Stub",
                ConnectorType: ConnectorTypes.OctopusDeploy,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://octopus.agency.internal/",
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

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.DoesNotContain("MaskedSecret", sample, StringComparison.Ordinal);
            Assert.DoesNotContain("#{Vault.DbPassword}", sample, StringComparison.Ordinal);
            Assert.Contains("Grants_DbUrl=postgresql://octo:", sample, StringComparison.Ordinal);

            Assert.Throws<ArgumentException>(() => OctopusDeployConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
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
