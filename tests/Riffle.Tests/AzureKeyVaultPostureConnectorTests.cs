using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class AzureKeyVaultPostureConnectorTests
{
    [Fact]
    public async Task AzureKeyVaultPostureFixture_EndToEndScan_FlagsOffshorePublicLegacyRbacAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Azure Key Vault Posture",
            ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "australiaeast")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "vault-posture-kv-grants-staging-eus.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "open-network");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Contains(ClassifierRuleIds.AuTfn, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var secops = Assert.Single(scan.Assets, static a => a.Name == "vault-posture-kv-secops-hsm-aue.env");
        Assert.False(secops.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "vault-posture-kv-grants-staging-eus.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }
}
