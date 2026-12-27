using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class SonarQubeCodeConnectorTests
{
    [Fact]
    public async Task SonarQubeFixture_EndToEndScan_DetectsPublicProjectsIsolatesOrderIdAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign SonarQube Fixture",
            ConnectorType: ConnectorTypes.SonarQubeCode,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var testResult = await engine.TestSourceAsync(source.Id);
        Assert.True(testResult.Ok);
        Assert.Equal("fixture", testResult.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(3, scan.Assets.Count);
        Assert.Equal(2, scan.Scan.SensitiveAssetsFound);

        var pubJson = Assert.Single(scan.Assets, static a => a.Name == "appsettings.Production.json");
        Assert.Single(pubJson.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // OrderId isolated cleanly
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, pubJson.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAzureCredential, pubJson.Classification.UniqueRuleIds);
        Assert.Contains(pubJson.Exposures, static e => e.Type == "anonymous-link");

        var props = Assert.Single(scan.Assets, static a => a.Name == "application.properties");
        Assert.Equal(PspfLevels.Protected, props.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuMedicare, props.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretGithubToken, props.Classification.UniqueRuleIds);
        Assert.Contains(props.Exposures, static e => e.Type == "overly-broad-group");

        var clean = Assert.Single(scan.Assets, static a => a.Name == "Program.cs");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "appsettings.Production.json");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task SonarQubeLiveMode_UsesBearerAuthReadsHotspotSourcesAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var seenSchemes = new List<string?>();
        var handler = new StubSonarQubeHandler(seenMethods, seenSchemes);
        var envVar = "RIFFLE_TEST_SONAR_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "squ_synthetic_sovereign_token_12345");
        try
        {
            var connector = new SonarQubeCodeConnector();
            var source = new DataSourceConfig(
                Id: "src-sonar-live",
                Name: "Live SonarQube",
                ConnectorType: ConnectorTypes.SonarQubeCode,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://sonar.agency.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "sovereign-onprem"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(source, HttpHandler: handler);
            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(2, inv.Assets.Count);

            var pubRepo = Assert.Single(inv.Repositories, static r => r.Name == "SonarQube: Public Portal");
            Assert.True(pubRepo.PublicAccessEnabled);

            var privRepo = Assert.Single(inv.Repositories, static r => r.Name == "SonarQube: SecOps Private");
            Assert.False(privRepo.PublicAccessEnabled);

            var cfgAsset = Assert.Single(inv.Assets, static a => a.Name == "appsettings.json");
            var sampleBytes = await connector.ReadAssetSampleAsync(ctx, cfgAsset, 64 * 1024);
            var classified = AustralianClassifierEngine.ClassifyBuffer(sampleBytes, cfgAsset.Name, cfgAsset.MimeType);
            Assert.Single(classified.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, classified.UniqueRuleIds);

            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.Equal(2, seenSchemes.Count(static s => s is null)); // Once for each project, to see whether anyone can open it.

            Assert.Throws<ArgumentException>(() => SonarQubeCodeConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254/"));
            Assert.Throws<ArgumentException>(() => SonarQubeCodeConnector.ValidateAndNormaliseEndpoint("https://user:pass@sonar.agency.gov.au/"));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubSonarQubeHandler(List<HttpMethod> seenMethods, List<string?> seenSchemes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seenMethods.Add(request.Method);
            seenSchemes.Add(request.Headers.Authorization?.Scheme);
            var pathAndQuery = request.RequestUri?.PathAndQuery ?? "/";

            if (request.Headers.Authorization is null && pathAndQuery != "/api/components/show?component=pub-portal") return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
            string content = pathAndQuery switch
            {
                "/api/system/status" => "{\"id\":\"sonar-au\",\"version\":\"10.7.0\",\"status\":\"UP\"}",
                "/api/components/search_projects?ps=100" => "{\"paging\":{\"pageIndex\":1,\"pageSize\":100,\"total\":2},\"components\":[{\"key\":\"pub-portal\",\"name\":\"Public Portal\",\"visibility\":\"public\"},{\"key\":\"secops-private\",\"name\":\"SecOps Private\",\"visibility\":\"private\"}]}",
                "/api/components/tree?component=pub-portal&qualifiers=FIL,UTS&ps=100" => "{\"paging\":{\"pageIndex\":1,\"pageSize\":100,\"total\":1},\"components\":[{\"key\":\"pub-portal:src/appsettings.json\",\"path\":\"src/appsettings.json\"}]}",
                "/api/components/tree?component=secops-private&qualifiers=FIL,UTS&ps=100" => "{\"paging\":{\"pageIndex\":1,\"pageSize\":100,\"total\":1},\"components\":[{\"key\":\"secops-private:src/Clean.cs\",\"path\":\"src/Clean.cs\"}]}",
                "/api/sources/raw?key=pub-portal%3Asrc%2Fappsettings.json" => "{\"OrderId\":\"865 414 088\",\"EmployeeTfn\":\"123 456 782\",\"Db\":\"postgresql://sq:S3cur3Sq99!@db.internal:5432/portal\"}",
                "/api/sources/raw?key=secops-private%3Asrc%2FClean.cs" => "public static class Clean { }",
                _ => "{}",
            };

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(content, Encoding.UTF8, "application/json"),
            });
        }
    }
}
