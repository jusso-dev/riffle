using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class VaultPostureConnectorTests
{
    [Fact]
    public async Task VaultPostureFixture_EndToEndScan_DetectsWildcardPoliciesSecretsInCommentsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Canberra Vault Posture (Fixture)",
            ConnectorType: ConnectorTypes.VaultPosture,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var wildcard = Assert.Single(scan.Assets, static a => a.Name == "acl-legacy-dev-wildcard.md");
        Assert.Contains(wildcard.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, wildcard.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, wildcard.Classification.UniqueRuleIds);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "acl-grants-etl-policy.md");
        Assert.Equal(PspfLevels.Protected, grants.Classification.Pspf.HighestLevel);
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, grants.Classification.UniqueRuleIds);

        var mounts = Assert.Single(scan.Assets, static a => a.Name == "sys-mounts-and-audit.json");
        Assert.Contains(ClassifierRuleIds.AuAbn, mounts.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "acl-secops-readonly.md");
        Assert.False(clean.IsSensitive);

        var wildFinding = Assert.Single(scan.Findings, static f => f.AssetName == "acl-legacy-dev-wildcard.md");
        var playbook = engine.GetRemediationPlaybook(wildFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task VaultPostureLiveMode_OnlyCallsSysControlPlaneNeverReadsSecretValuesAndBlocksSsrf()
    {
        var seen = new List<(string Method, string Path, string? Namespace)>();
        var handler = new StubVaultHandler(seen);
        var envVar = "RIFFLE_TEST_VAULT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "hvs." + "synthetic_readonly_controlplane_token");

        try
        {
            var connector = new VaultPostureConnector();
            var source = new DataSourceConfig(
                Id: "src-vault-live",
                Name: "Live Mock Vault",
                ConnectorType: ConnectorTypes.VaultPosture,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://vault.internal.gov.au:8200/",
                    DelegatedTokenEnvVar: envVar,
                    ProjectId: "au-enclave",
                    Region: "sovereign-onprem"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(source, HttpHandler: handler);

            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.Equal("live", test.Mode);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal("live", inv.Mode);
            Assert.Equal(3, inv.Assets.Count); // 2 ACL policies (root skipped) + sys-mounts-and-audit.json
            Assert.Contains(inv.Warnings, static w => w.Contains("no audit device", StringComparison.Ordinal));

            var broadPol = Assert.Single(inv.Assets, static a => a.Name == "acl-dev-sudo.md");
            Assert.Contains(broadPol.Grants, static g => g.Mechanism == "vault-acl-wildcard");

            var scopedPol = Assert.Single(inv.Assets, static a => a.Name == "acl-app-ro.md");
            Assert.DoesNotContain(scopedPol.Grants, static g => g.Mechanism == "vault-acl-wildcard");

            var sample = await connector.ReadAssetSampleAsync(ctx, broadPol, 32 * 1024);
            var cls = AustralianClassifierEngine.ClassifyBuffer(sample, broadPol.Name, broadPol.MimeType);
            Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, cls.UniqueRuleIds);

            Assert.NotEmpty(seen);
            Assert.All(seen, static r =>
            {
                Assert.Equal("GET", r.Method);
                Assert.StartsWith("/v1/sys/", r.Path, StringComparison.Ordinal);
                Assert.DoesNotContain("/data/", r.Path, StringComparison.OrdinalIgnoreCase);
                Assert.Equal("au-enclave", r.Namespace);
            });

            Assert.True(VaultPostureConnector.IsOverlyBroadAclPolicy("path \"*\" { capabilities = [\"sudo\"] }"));
            Assert.False(VaultPostureConnector.IsOverlyBroadAclPolicy("path \"sys/mounts\" { capabilities = [\"read\"] }"));

            Assert.Throws<ArgumentException>(() => VaultPostureConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:8200/")));
            Assert.Throws<ArgumentException>(() => VaultPostureConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@vault.internal.gov.au:8200/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubVaultHandler(List<(string Method, string Path, string? Namespace)> seen) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            var ns = request.Headers.TryGetValues("X-Vault-Namespace", out var vals) ? vals.FirstOrDefault() : null;
            seen.Add((request.Method.Method, path, ns));

            if (path == "/v1/sys/health")
            {
                return Task.FromResult(JsonOk("{\"initialized\":true,\"sealed\":false,\"version\":\"1.18.2\"}"));
            }

            if (path == "/v1/sys/policies/acl")
            {
                return Task.FromResult(JsonOk("{\"data\":{\"keys\":[\"root\",\"dev-sudo\",\"app-ro\"]}}"));
            }

            if (path == "/v1/sys/policies/acl/dev-sudo")
            {
                return Task.FromResult(JsonOk("{\"data\":{\"name\":\"dev-sudo\",\"policy\":\"# Emergency key AKIA5RFL9K2M4P7W8X3Q\\npath \\\"*\\\" { capabilities = [\\\"sudo\\\", \\\"read\\\"] }\"}}"));
            }

            if (path == "/v1/sys/policies/acl/app-ro")
            {
                return Task.FromResult(JsonOk("{\"data\":{\"name\":\"app-ro\",\"policy\":\"path \\\"secret/data/app\\\" { capabilities = [\\\"read\\\"] }\"}}"));
            }

            if (path == "/v1/sys/mounts")
            {
                return Task.FromResult(JsonOk("{\"data\":{\"secret/\":{\"type\":\"kv\",\"options\":{\"version\":\"2\"}}}}"));
            }

            if (path == "/v1/sys/audit")
            {
                return Task.FromResult(JsonOk("{\"data\":{}}"));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
