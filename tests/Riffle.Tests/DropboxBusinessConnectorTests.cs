using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class DropboxBusinessConnectorTests
{
    [Fact]
    public async Task DropboxBusinessFixture_EndToEndScan_DetectsPublicExternalTeamSharesAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Dropbox Business Fixture",
            ConnectorType: ConnectorTypes.DropboxBusiness,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var testResult = await engine.TestSourceAsync(source.Id);
        Assert.True(testResult.Ok);
        Assert.Equal("fixture", testResult.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var pubCsv = Assert.Single(scan.Assets, static a => a.Name == "Public_Grants_Share.csv");
        Assert.Single(pubCsv.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, pubCsv.Classification.UniqueRuleIds);
        Assert.Contains(pubCsv.Exposures, static e => e.Type == "anonymous-link");

        var extDoc = Assert.Single(scan.Assets, static a => a.Name == "External_Vendor_Audit.md");
        Assert.Equal(PspfLevels.Protected, extDoc.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, extDoc.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, extDoc.Classification.UniqueRuleIds);
        Assert.Contains(extDoc.Exposures, static e => e.Type == "external-share");

        var teamRoster = Assert.Single(scan.Assets, static a => a.Name == "All_Staff_Payroll_Roster.csv");
        Assert.Contains(ClassifierRuleIds.AuAbn, teamRoster.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuDin, teamRoster.Classification.UniqueRuleIds);
        Assert.Contains(teamRoster.Exposures, static e => e.Type == "tenant-wide-link");

        var clean = Assert.Single(scan.Assets, static a => a.Name == "SecOps_Retention_Policy.md");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "Public_Grants_Share.csv");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task DropboxBusinessLiveMode_OnlyCallsReadOnlyEndpointsDetectsPublicLinkAndBlocksSsrf()
    {
        var seenPaths = new List<string>();
        var handler = new StubDropboxHandler(seenPaths);
        var envVar = "RIFFLE_TEST_DROPBOX_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "sl.synthetic_dropbox_readonly_token");
        try
        {
            var connector = new DropboxBusinessConnector();
            var source = new DataSourceConfig(
                Id: "src-dropbox-live",
                Name: "Live Dropbox",
                ConnectorType: ConnectorTypes.DropboxBusiness,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://dropbox-proxy.agency.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "ap-southeast-2"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(source, HttpHandler: handler);
            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(3, inv.Assets.Count); // The picture is listed too, as not inspected.

            var pubAsset = Assert.Single(inv.Assets, static a => a.Name == "grants.csv");
            Assert.Contains(pubAsset.Grants, static g => g.Anonymous);

            var teamAsset = Assert.Single(inv.Assets, static a => a.Name == "roster.csv");
            Assert.Contains(teamAsset.Grants, static g => g.LinkScope == "organization");

            var sampleBytes = await connector.ReadAssetSampleAsync(ctx, pubAsset, 32 * 1024);
            var classified = AustralianClassifierEngine.ClassifyBuffer(sampleBytes, pubAsset.Name, pubAsset.MimeType);
            Assert.Single(classified.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.AuMedicare, classified.UniqueRuleIds);

            Assert.All(seenPaths, static p => Assert.True(
                p is "/2/users/get_current_account" or "/2/sharing/list_shared_links" or "/2/sharing/list_folder_members" or "/2/files/list_folder" or "/2/files/download",
                $"Unexpected Dropbox endpoint: {p}"));

            Assert.Throws<ArgumentException>(() => DropboxBusinessConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
            Assert.Throws<ArgumentException>(() => DropboxBusinessConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@api.dropboxapi.com/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubDropboxHandler(List<string> seenPaths) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            seenPaths.Add(path);

            if (path == "/2/files/download")
            {
                Assert.NotNull(request.Headers.Range);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.PartialContent)
                {
                    Content = new StringContent("Order ID,Employee TFN,Medicare Number\n865 414 088,123 456 782,2428 77910 1\n", Encoding.UTF8, "text/csv"),
                });
            }

            string json = path switch
            {
                "/2/users/get_current_account" => "{\"account_id\":\"dbid:123\",\"email\":\"auditor@agency.gov.au\"}",
                "/2/sharing/list_shared_links" => """
                    {
                      "links": [
                        { "path_lower": "/grants/grants.csv", "link_permissions": { "resolved_visibility": { ".tag": "public" } } },
                        { "path_lower": "/grants/roster.csv", "link_permissions": { "resolved_visibility": { ".tag": "team_only" } } }
                      ]
                    }
                    """,
                "/2/files/list_folder" => """
                    {
                      "entries": [
                        { ".tag": "file", "id": "id:1", "name": "grants.csv", "path_display": "/Grants/grants.csv", "path_lower": "/grants/grants.csv", "size": 120, "server_modified": "2026-12-25T00:00:00Z" },
                        { ".tag": "file", "id": "id:2", "name": "roster.csv", "path_display": "/Grants/roster.csv", "path_lower": "/grants/roster.csv", "size": 80, "server_modified": "2026-12-25T00:00:00Z" },
                        { ".tag": "file", "id": "id:3", "name": "logo.png", "path_display": "/Grants/logo.png", "path_lower": "/grants/logo.png", "size": 4096 }
                      ]
                    }
                    """,
                _ => "{}",
            };

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });
        }
    }
}
