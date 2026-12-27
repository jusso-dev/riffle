using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Riffle must never state that something is compliant without the evidence to say so.</summary>
public sealed class AssuranceTests
{
    /// <summary>One repository holding one file, with the region, grants, and kind set by the test.</summary>
    private sealed class OneFileConnector(string type, string? region, string content, string kind = "store", AccessGrant? grant = null, bool observesLocation = false) : IDataConnector
    {
        public string ConnectorType => type;
        public bool ObservesLocation => observesLocation;
        public bool Fail { get; set; }

        public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
            Task.FromResult(new ConnectorTestResult(true, "live", "ok"));

        public Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
        {
            if (Fail) throw new IOException("offline");
            var id = context.Source.Id;
            var stated = context.Source.Settings.Region ?? region;
            return Task.FromResult(new ConnectorInventory(
                type, id, "live", DateTimeOffset.UtcNow.ToString("O"), [],
                [new RepositoryRecord($"{type}:r", id, type, "Records", "test://", kind, true, grant?.Anonymous == true, true, [], grant is null ? [] : [grant], stated)],
                [new DiscoveredAsset($"{type}:f", $"test://{type}/f.txt", id, type, $"{type}:r", "Records", "f.txt", "f.txt", "text/plain", content.Length, DateTimeOffset.UtcNow.ToString("O"), [])],
                []));
        }

        public Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default) =>
            Task.FromResult(System.Text.Encoding.UTF8.GetBytes(content));
    }

    private const string Tfn = "Tax file number (TFN): 865 414 088";
    private const string ProtectedBrief = "PROTECTED\nCabinet brief. Tax file number (TFN): 865 414 088\nPROTECTED";

    private static RiffleEngine EngineWith(string? configuredRegion, params OneFileConnector[] connectors)
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore(), new ConnectorRegistry(connectors));
        foreach (var connector in connectors)
        {
            engine.CreateSource(new CreateSourceRequest(connector.ConnectorType, connector.ConnectorType, true, new SourceSettings(Mode: "live", Region: configuredRegion)));
        }

        return engine;
    }

    [Fact]
    public void WorkspaceWithoutAScan_ClaimsNothing()
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());

        var compliance = engine.GetComplianceSummary();
        Assert.All(compliance.Controls, static c => Assert.Equal(AssuranceStatuses.NotAssessed, c.Status));
        Assert.Equal(0, compliance.OverallReadinessScore);
        Assert.NotNull(compliance.Limitation);

        var residency = engine.GetDataResidencyAudit();
        Assert.Equal(AssuranceStatuses.NotAssessed, residency.ComplianceStatus);
        Assert.Equal(0, residency.SovereignResidencyPercent);
        Assert.Equal(1, engine.GetFleetResidencySummary().UnverifiedWorkspaces);

        var irap = engine.GetIrapReadinessReport();
        Assert.Equal(AssuranceStatuses.NotAssessed, irap.ReadinessBand);
        Assert.DoesNotContain(new AlignrEmbeddingAdapter(engine).BuildChecks().Checks, static c => c.Status == "PASS");
    }

    [Fact]
    public async Task ServiceWithNoStatedRegion_HasAnUnknownLocation()
    {
        // The connector supplies an Australian default that nobody has confirmed.
        var engine = EngineWith(null, new OneFileConnector(ConnectorTypes.DropboxBusiness, "ap-southeast-2", Tfn));
        await engine.RunScanAsync();

        var audit = engine.GetDataResidencyAudit();

        Assert.Equal(AssuranceStatuses.Unverified, audit.ComplianceStatus);
        Assert.Equal(1, audit.UnknownLocationSensitiveAssets);
        Assert.Equal(0, audit.SovereignResidencyPercent);
        Assert.Equal("warning", engine.GetIrapReadinessReport().Checks.Single(static c => c.CheckId == "IRAP-02").Status);
    }

    [Theory]
    [InlineData("ap-southeast-2", AssuranceStatuses.Compliant)]
    [InlineData("australiasoutheast", AssuranceStatuses.Compliant)]
    [InlineData("AUS", AssuranceStatuses.Compliant)]
    [InlineData("us-east-1", AssuranceStatuses.NonCompliant)]
    [InlineData("APC", AssuranceStatuses.NonCompliant)]
    public async Task StatedRegion_DecidesResidency(string region, string expected)
    {
        var engine = EngineWith(region, new OneFileConnector(ConnectorTypes.DropboxBusiness, null, Tfn));
        await engine.RunScanAsync();

        Assert.Equal(expected, engine.GetDataResidencyAudit().ComplianceStatus);
    }

    [Fact]
    public async Task PlatformThatCannotSayWhereDataIs_StaysUnknown()
    {
        var engine = EngineWith(null, new OneFileConnector(ConnectorTypes.GcsBucket, "unknown", Tfn, observesLocation: true));
        var scan = await engine.RunScanAsync();

        Assert.Null(Assert.Single(scan.Assets).Region);
        Assert.Equal(AssuranceStatuses.Unverified, engine.GetDataResidencyAudit().ComplianceStatus);
    }

    [Fact]
    public async Task ProtectedDocumentInAPublicRepository_FailsTheIrapGateAndPublicExposureControls()
    {
        var anyone = new AccessGrant("g", "anyone", "Anyone", "anonymous", "read", "git-public-repository", "r", "Public repository", External: true, Anonymous: true);
        var engine = EngineWith("ap-southeast-2", new OneFileConnector(ConnectorTypes.GitRepo, null, ProtectedBrief, "git-repo", anyone));
        var scan = await engine.RunScanAsync();

        var finding = Assert.Single(scan.Findings);
        Assert.Contains(PublicExposures.PublicRepository, finding.Exposures);
        Assert.Equal("fail", engine.GetIrapReadinessReport().Checks.Single(static c => c.CheckId == "IRAP-04").Status);
        Assert.True(engine.GetNdbTriageReport().ExposedPersonalInfoAssets > 0);
    }

    [Fact]
    public async Task ControlsPassInAlignr_OnlyWhenEverySourceWasObserved()
    {
        var healthy = new OneFileConnector(ConnectorTypes.AwsS3, "ap-southeast-2", "Nothing sensitive here.");
        var other = new OneFileConnector(ConnectorTypes.AzureBlob, "australiaeast", "Nothing sensitive here either.");
        var engine = EngineWith("ap-southeast-2", healthy, other);
        var adapter = new AlignrEmbeddingAdapter(engine);

        await engine.RunScanAsync();
        Assert.All(adapter.BuildChecks().Checks, static c => Assert.Equal("PASS", c.Status));

        other.Fail = true;
        await engine.RunScanAsync();
        var checks = adapter.BuildChecks().Checks;
        Assert.All(checks, static c => Assert.Equal("WARNING", c.Status));
        Assert.Contains(ConnectorTypes.AzureBlob, checks[0].Description, StringComparison.Ordinal);
    }
}
