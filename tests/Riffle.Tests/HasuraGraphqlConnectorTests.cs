using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class HasuraGraphqlConnectorTests
{
    [Fact]
    public async Task HasuraFixture_EndToEndScan_DetectsAnonPermissionsPlaintextDsnAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Hasura GraphQL Fixture",
            ConnectorType: ConnectorTypes.HasuraGraphql,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "hasura-source-grants-anon.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "hasura-remote-payroll-schema.env");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "hasura-secops-from-env.env");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "hasura-source-grants-anon.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task HasuraLiveMode_ExportsReadOnlyMetadataSkipsFromEnvFlagsAnonAndBlocksSsrf()
    {
        var seenBodies = new List<string>();
        var handler = new StubHttpHandler(async req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/version")
            {
                return JsonOk("{\"version\":\"v2.43.0\"}");
            }

            if (path == "/v1/metadata")
            {
                var body = await req.Content!.ReadAsStringAsync();
                seenBodies.Add(body);
                return JsonOk("""
                    {
                      "version": 3,
                      "sources": [
                        {
                          "name": "grants_pg",
                          "configuration": {
                            "connection_info": {
                              "database_url": "postgresql://hasura_ro:S3cur3Live99!@pg-syd.internal:5432/grants"
                            }
                          },
                          "tables": [
                            {
                              "table": { "schema": "public", "name": "grants_applicants" },
                              "select_permissions": [
                                { "role": "anonymous", "permission": { "columns": "*", "filter": {} } }
                              ],
                              "event_triggers": [
                                {
                                  "name": "notify_grants",
                                  "headers": [
                                    { "name": "X-Safe-Secret", "value_from_env": "SAFE_ENV_REF" },
                                    { "name": "X-Inline-Webhook", "value": "whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" }
                                  ]
                                }
                              ]
                            }
                          ]
                        },
                        {
                          "name": "secops_env_only",
                          "configuration": {
                            "connection_info": {
                              "database_url": { "from_env": "SECOPS_DB_URL" }
                            }
                          },
                          "tables": []
                        }
                      ]
                    }
                    """);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        const string envVar = "RIFFLE_TEST_HASURA_SECRET";
        Environment.SetEnvironmentVariable(envVar, "synthetic-hasura-admin-secret-99");
        try
        {
            var connector = new HasuraGraphqlConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-hasura-live",
                Name: "Live Hasura Stub",
                ConnectorType: ConnectorTypes.HasuraGraphql,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://graphql.agency.internal/",
                    DelegatedTokenEnvVar: envVar),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.All(seenBodies, static b => Assert.Contains("export_metadata", b, StringComparison.Ordinal));
            Assert.Equal(["hasura-source-grants_pg.env", "public.grants_applicants.jsonl"], inv.Assets.Select(static a => a.Name));
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Contains(inv.Assets[0].Grants, static g => g.Anonymous);

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.DoesNotContain("SAFE_ENV_REF", sample, StringComparison.Ordinal);
            Assert.Contains("SOURCE_DATABASE_URL=postgresql://hasura_ro:", sample, StringComparison.Ordinal);
            Assert.Contains("X_Inline_Webhook=whsec_", sample, StringComparison.Ordinal);

            Assert.Throws<ArgumentException>(() => HasuraGraphqlConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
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
