using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class AzureAppConfigConnectorTests
{
    [Fact]
    public async Task AzureAppConfigFixture_EndToEndScan_FlagsOffshorePublicPlaintextKvAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Azure App Configuration Fixture",
            ConnectorType: ConnectorTypes.AzureAppConfig,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "australiaeast")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "appconfig-grants-offshore.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "overly-broad-group");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "appconfig-payroll-prod.env");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAzureCredential, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "appconfig-secops-keyvault-refs.env");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "appconfig-grants-offshore.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }
}
