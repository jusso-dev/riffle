using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class ArgoCdGitOpsConnectorTests
{
    [Fact]
    public async Task ArgoCdGitOpsFixture_EndToEndScan_DetectsAnonymousWildcardHelmSecretsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign ArgoCD GitOps Fixture",
            ConnectorType: ConnectorTypes.ArgoCdGitOps,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "app-grants-portal.yaml");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "app-payroll-sync.yaml");
        Assert.Contains(payroll.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payroll.Classification.UniqueRuleIds);

        var billing = Assert.Single(scan.Assets, static a => a.Name == "app-billing-api.yaml");
        Assert.Contains(billing.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Contains(ClassifierRuleIds.AuAbn, billing.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, billing.Classification.UniqueRuleIds);

        // Clean External Secrets Operator app must have zero hits
        var clean = Assert.Single(scan.Assets, static a => a.Name == "app-secops-eso.yaml");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "app-grants-portal.yaml");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task ArgoCdGitOpsLiveMode_StrictlyUsesHttpGetDetectsWildcardProjectAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var path = req.RequestUri!.AbsolutePath;

            if (path == "/api/version")
            {
                return Task.FromResult(JsonOk("{\"Version\":\"v2.13.1+sovereign\"}"));
            }

            if (path == "/api/v1/projects")
            {
                return Task.FromResult(JsonOk(
                    """
                    {
                      "items": [
                        {
                          "metadata": { "name": "wildcard-platform" },
                          "spec": {
                            "destinations": [{ "server": "*", "namespace": "*" }],
                            "clusterResourceWhitelist": [{ "group": "*", "kind": "*" }]
                          }
                        },
                        {
                          "metadata": { "name": "secops-only" },
                          "spec": {
                            "destinations": [{ "server": "https://kubernetes.default.svc", "namespace": "secops" }]
                          }
                        }
                      ]
                    }
                    """));
            }

            if (path == "/api/v1/applications")
            {
                return Task.FromResult(JsonOk(
                    """
                    {
                      "items": [
                        {
                          "metadata": { "name": "citizens-api" },
                          "spec": {
                            "project": "wildcard-platform",
                            "source": {
                              "repoURL": "https://git.internal.gov.au/platform/citizens.git",
                              "helm": {
                                "valuesObject": {
                                  "order_id": "865 414 088",
                                  "applicant_tfn": "123 456 782"
                                },
                                "parameters": [
                                  { "name": "db.url", "value": "postgresql://argo:S3cur3Live99!@pg.internal:5432/citizens" }
                                ]
                              }
                            }
                          }
                        },
                        {
                          "metadata": { "name": "ignored-other-project" },
                          "spec": {
                            "project": "secops-only",
                            "source": { "repoURL": "https://git.internal.gov.au/secops/app.git" }
                          }
                        }
                      ]
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var tokenEnv = "RIFFLE_TEST_ARGOCD_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-argocd-jwt-ro");
        try
        {
            var connector = new ArgoCdGitOpsConnector();
            var ctx = new ConnectorContext(
                Source: new DataSourceConfig(
                    Id: "src-argo-live",
                    Name: "Live ArgoCD",
                    ConnectorType: ConnectorTypes.ArgoCdGitOps,
                    Enabled: true,
                    Settings: new SourceSettings(
                        Mode: "live",
                        EndpointUrl: "https://argocd.internal.gov.au/",
                        DelegatedTokenEnvVar: tokenEnv,
                        IncludeSites: ["wildcard-platform"]),
                    CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                    UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
                HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.Contains(inv.Warnings, static w => w.Contains("wildcard-platform", StringComparison.Ordinal));

            var asset = inv.Assets[0];
            Assert.Equal("app-citizens-api.yaml", asset.Name);
            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, asset, 64 * 1024));
            Assert.Contains("applicant_tfn: 123 456 782", sample, StringComparison.Ordinal);
            Assert.Contains("db_url: postgresql://", sample, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }

        // SSRF and embedded credentials must be rejected
        Assert.Throws<ArgumentException>(() => ArgoCdGitOpsConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        Assert.Throws<ArgumentException>(() => ArgoCdGitOpsConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@argocd.internal.gov.au/")));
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
