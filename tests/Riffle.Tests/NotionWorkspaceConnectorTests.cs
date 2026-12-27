using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class NotionWorkspaceConnectorTests
{
    [Fact]
    public async Task NotionWorkspaceFixture_EndToEndScan_DetectsPublicWebWorkspaceGuestAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Agency Notion Workspace (Fixture)",
            ConnectorType: ConnectorTypes.NotionWorkspace,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var pubGrants = Assert.Single(scan.Assets, static a => a.Name == "Public_Community_Grants_Portal.md");
        Assert.Contains(pubGrants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(pubGrants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // Reference ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, pubGrants.Classification.UniqueRuleIds);

        var wsRunbook = Assert.Single(scan.Assets, static a => a.Name == "Workspace_Deployment_Runbook.md");
        Assert.Contains(wsRunbook.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, wsRunbook.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, wsRunbook.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, wsRunbook.Classification.UniqueRuleIds);

        var extVendor = Assert.Single(scan.Assets, static a => a.Name == "External_Contractor_Briefing.md");
        Assert.Contains(extVendor.Exposures, static e => e.Type == "external-share");
        Assert.Contains(ClassifierRuleIds.AuAbn, extVendor.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, extVendor.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "SecOps_Sovereign_Charter.md");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "Public_Community_Grants_Portal.md");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task NotionWorkspaceLiveMode_OnlyCallsReadOnlyEndpointsDetectsPublicUrlAndBlocksSsrf()
    {
        var requests = new List<(string Method, string Path, string? Version)>();
        var handler = new StubNotionHandler(requests);
        var envName = "RIFFLE_TEST_NOTION_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envName, "ntn_live_mock_test_token");

        try
        {
            var connector = new NotionWorkspaceConnector();
            var source = new DataSourceConfig(
                Id: "src-notion-live",
                Name: "Live Mock Notion",
                ConnectorType: ConnectorTypes.NotionWorkspace,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://notion-proxy.agency.gov.au/",
                    DelegatedTokenEnvVar: envName,
                    Region: "ap-southeast-2"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));
            var ctx = new ConnectorContext(source, HttpHandler: handler);

            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.Equal("live", test.Mode);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal("live", inv.Mode);
            Assert.Equal(2, inv.Assets.Count);

            var pubAsset = Assert.Single(inv.Assets, static a => a.Name == "Public_Patient_List.md");
            Assert.Contains(pubAsset.Grants, static g => g.Anonymous && g.LinkScope == "anonymous");

            var privAsset = Assert.Single(inv.Assets, static a => a.Name == "Internal_Notes.md");
            Assert.DoesNotContain(privAsset.Grants, static g => g.Anonymous || g.LinkScope == "anonymous");

            var pubBytes = await connector.ReadAssetSampleAsync(ctx, pubAsset, 64 * 1024);
            var pubText = Encoding.UTF8.GetString(pubBytes);
            Assert.Contains("PROTECTED // PERSONAL PRIVACY", pubText);
            var cls = AustralianClassifierEngine.ClassifyBuffer(pubBytes, pubAsset.Name, pubAsset.MimeType);
            Assert.Single(cls.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.PspfMarking, cls.UniqueRuleIds);

            Assert.All(requests, static r => Assert.Equal("2022-06-28", r.Version));
            Assert.All(requests, static r => Assert.True(
                (r.Method == "GET" && (r.Path == "/v1/users/me" || r.Path.StartsWith("/v1/pages/", StringComparison.Ordinal) || r.Path.StartsWith("/v1/blocks/", StringComparison.Ordinal))) ||
                (r.Method == "POST" && r.Path == "/v1/search")));

            Assert.Throws<ArgumentException>(() => NotionWorkspaceConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
            Assert.Throws<ArgumentException>(() => NotionWorkspaceConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@api.notion.com/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envName, null);
        }
    }

    private sealed class StubNotionHandler(List<(string Method, string Path, string? Version)> requests) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            var version = request.Headers.TryGetValues("Notion-Version", out var vals) ? vals.FirstOrDefault() : null;
            requests.Add((request.Method.Method, path, version));

            if (path == "/v1/users/me")
            {
                return Task.FromResult(JsonOk("{\"object\":\"user\",\"id\":\"bot-1\",\"name\":\"Riffle Sovereign Auditor\"}"));
            }

            if (path == "/v1/search")
            {
                const string searchJson = """
                    {
                      "object": "list",
                      "has_more": false,
                      "results": [
                        {
                          "object": "page",
                          "id": "page-pub-1",
                          "url": "https://www.notion.so/Public-Patient-List-1",
                          "public_url": "https://agency.notion.site/Public-Patient-List-1",
                          "last_edited_time": "2026-12-25T10:00:00.000Z",
                          "parent": { "type": "workspace", "workspace": true },
                          "properties": {
                            "title": {
                              "type": "title",
                              "title": [{ "plain_text": "Public Patient List" }]
                            }
                          }
                        },
                        {
                          "object": "page",
                          "id": "page-priv-2",
                          "url": "https://www.notion.so/Internal-Notes-2",
                          "public_url": null,
                          "last_edited_time": "2026-12-25T10:05:00.000Z",
                          "parent": { "type": "page_id", "page_id": "parent-secops" },
                          "properties": {
                            "Name": {
                              "type": "title",
                              "title": [{ "plain_text": "Internal Notes" }]
                            }
                          }
                        }
                      ]
                    }
                    """;
                return Task.FromResult(JsonOk(searchJson));
            }

            if (path == "/v1/blocks/page-pub-1/children")
            {
                const string blocksJson = """
                    {
                      "object": "list",
                      "has_more": false,
                      "results": [
                        {
                          "type": "paragraph",
                          "paragraph": {
                            "rich_text": [{ "plain_text": "PROTECTED // PERSONAL PRIVACY" }]
                          }
                        },
                        {
                          "type": "table_row",
                          "table_row": {
                            "cells": [
                              [{ "plain_text": "Reference ID" }],
                              [{ "plain_text": "Patient TFN" }]
                            ]
                          }
                        },
                        {
                          "type": "table_row",
                          "table_row": {
                            "cells": [
                              [{ "plain_text": "865 414 088" }],
                              [{ "plain_text": "123 456 782" }]
                            ]
                          }
                        }
                      ]
                    }
                    """;
                return Task.FromResult(JsonOk(blocksJson));
            }

            if (path == "/v1/blocks/page-priv-2/children")
            {
                return Task.FromResult(JsonOk("{\"object\":\"list\",\"has_more\":false,\"results\":[{\"type\":\"paragraph\",\"paragraph\":{\"rich_text\":[{\"plain_text\":\"Non-sensitive meeting agenda.\"}]}}]}"));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
