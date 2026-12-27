using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class RedmineItsmConnectorTests
{
    [Fact]
    public async Task RedmineItsmFixture_EndToEndScan_DetectsPublicProjectsIsolatesOrderIdAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Redmine ITSM Fixture",
            ConnectorType: ConnectorTypes.RedmineItsm,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var testResult = await engine.TestSourceAsync(source.Id);
        Assert.True(testResult.Ok);
        Assert.Equal("fixture", testResult.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var pubIssue = Assert.Single(scan.Assets, static a => a.Name == "issue-4102.md");
        Assert.Single(pubIssue.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated in Markdown table
        Assert.Contains(ClassifierRuleIds.AuMedicare, pubIssue.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, pubIssue.Classification.UniqueRuleIds);
        Assert.Contains(pubIssue.Exposures, static e => e.Type == "anonymous-link");

        var pubWiki = Assert.Single(scan.Assets, static a => a.Name == "wiki-Database-Failover.md");
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, pubWiki.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, pubWiki.Classification.UniqueRuleIds);

        var intIssue = Assert.Single(scan.Assets, static a => a.Name == "issue-5890.md");
        Assert.Equal(PspfLevels.Protected, intIssue.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuCrn, intIssue.Classification.UniqueRuleIds);
        Assert.Contains(intIssue.Exposures, static e => e.Type == "overly-broad-group");

        var privIssue = Assert.Single(scan.Assets, static a => a.Name == "issue-6012-private.md");
        Assert.False(privIssue.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "issue-4102.md");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task RedmineItsmLiveMode_SendsApiKeyReadsIssuesJournalsWikisAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var seenApiKeys = new List<string?>();
        var handler = new StubRedmineHandler(seenMethods, seenApiKeys);
        var envVar = "RIFFLE_TEST_REDMINE_KEY_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "synthetic-redmine-api-key-001");
        try
        {
            var connector = new RedmineItsmConnector();
            var source = new DataSourceConfig(
                Id: "src-redmine-live",
                Name: "Live Redmine",
                ConnectorType: ConnectorTypes.RedmineItsm,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://redmine.agency.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "sovereign-onprem"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(source, HttpHandler: handler);
            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(3, inv.Assets.Count);

            var pubIssue = Assert.Single(inv.Assets, static a => a.Name == "issue-101.md");
            Assert.Contains(pubIssue.Grants, static g => g.Anonymous);

            var privIssue = Assert.Single(inv.Assets, static a => a.Name == "issue-102.md");
            Assert.DoesNotContain(privIssue.Grants, static g => g.Anonymous);

            var sampleBytes = await connector.ReadAssetSampleAsync(ctx, pubIssue, 64 * 1024);
            var classified = AustralianClassifierEngine.ClassifyBuffer(sampleBytes, pubIssue.Name, pubIssue.MimeType);
            Assert.Single(classified.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, classified.UniqueRuleIds);

            var wikiAsset = Assert.Single(inv.Assets, static a => a.Name == "wiki-Runbook.md");
            var wikiBytes = await connector.ReadAssetSampleAsync(ctx, wikiAsset, 64 * 1024);
            var wikiClassified = AustralianClassifierEngine.ClassifyBuffer(wikiBytes, wikiAsset.Name, wikiAsset.MimeType);
            Assert.Contains(ClassifierRuleIds.AuMedicare, wikiClassified.UniqueRuleIds);

            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.Single(seenApiKeys, static k => k is null); // Asked once without the key, to see whether anyone can read the project.
            Assert.All(seenApiKeys.OfType<string>(), static k => Assert.Equal("synthetic-redmine-api-key-001", k));

            Assert.Throws<ArgumentException>(() => RedmineItsmConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254/"));
            Assert.Throws<ArgumentException>(() => RedmineItsmConnector.ValidateAndNormaliseEndpoint("https://user:pass@redmine.agency.gov.au/"));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubRedmineHandler(List<HttpMethod> seenMethods, List<string?> seenApiKeys) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seenMethods.Add(request.Method);
            seenApiKeys.Add(request.Headers.TryGetValues("X-Redmine-API-Key", out var vals) ? vals.FirstOrDefault() : null);
            var path = request.RequestUri?.AbsolutePath ?? "/";

            string json = path switch
            {
                "/my/account.json" => "{\"user\":{\"id\":7,\"login\":\"secops-bot\"}}",
                "/projects.json" => "{\"projects\":[{\"id\":1,\"identifier\":\"public-desk\",\"name\":\"Public Desk\",\"is_public\":true}]}",
                "/issues.json" => "{\"issues\":[{\"id\":101,\"subject\":\"Disbursement\",\"is_private\":false},{\"id\":102,\"subject\":\"SecOps Private\",\"is_private\":true}]}",
                "/issues/101.json" => "{\"issue\":{\"id\":101,\"subject\":\"Disbursement\",\"description\":\"| Order ID | Employee TFN |\\n| --- | --- |\\n| 865 414 088 | 123 456 782 |\",\"journals\":[{\"notes\":\"DB: postgresql://rm:S3cur3Rm99!@db.internal:5432/app\"}]}}",
                "/projects/public-desk/wiki/index.json" => "{\"wiki_pages\":[{\"title\":\"Runbook\"}]}",
                "/projects/public-desk/wiki/Runbook.json" => "{\"wiki_page\":{\"title\":\"Runbook\",\"text\":\"Medicare Number: 2428 77910 1\"}}",
                _ => "{}",
            };

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });
        }
    }
}
