using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class GcpSecretManagerConnectorTests
{
    [Fact]
    public async Task GcpSecretMgrFixture_EndToEndScan_FlagsGlobalAutomaticOffshoreAllUsersAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign GCP Secret Manager Posture",
            ConnectorType: ConnectorTypes.GcpSecretMgr,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "australia-southeast1", ProjectId: "au-agency-prod")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("sample data", testRes.Identity);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "secret-posture-grants-staging.env");
        Assert.Contains(grants.Exposures, static e => e.Type == "offshore-region");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.DoesNotContain(grants.Exposures, static e => e.Type == "unencrypted-storage"); // The provider encrypts it, whoever holds the key.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // LABEL_ORDER_ID isolated cleanly
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var secops = Assert.Single(scan.Assets, static a => a.Name == "secret-posture-secops-prod.env");
        Assert.False(secops.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "secret-posture-grants-staging.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task GcpSecretMgrLiveMode_NeverCallsAccessInspectsIamAndReplicationAndBlocksSsrf()
    {
        var seenUrls = new List<string>();
        var handler = new StubHttpHandler(req =>
        {
            var url = req.RequestUri!.ToString();
            seenUrls.Add(url);

            if (url.Contains("/v1/roles/", StringComparison.Ordinal)) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            if (url.Contains("pageSize=1", StringComparison.Ordinal))
            {
                return Task.FromResult(JsonOk("""{"secrets":[]}"""));
            }

            if (url.Contains(":getIamPolicy", StringComparison.Ordinal))
            {
                if (url.Contains("grants-live", StringComparison.Ordinal))
                {
                    return Task.FromResult(JsonOk("""
                        {
                          "bindings": [
                            { "role": "roles/secretmanager.secretAccessor", "members": ["allUsers"] }
                          ]
                        }
                        """));
                }
                return Task.FromResult(JsonOk("""{"bindings":[]}"""));
            }

            if (url.Contains("pageToken=tok2", StringComparison.Ordinal))
            {
                return Task.FromResult(JsonOk("""
                    {
                      "secrets": [
                        {
                          "name": "projects/au-prod/secrets/secops-live",
                          "replication": {
                            "userManaged": {
                              "replicas": [
                                {
                                  "location": "australia-southeast1",
                                  "customerManagedEncryption": { "kmsKeyName": "projects/au-prod/locations/australia-southeast1/keyRings/sec/cryptoKeys/cmk" }
                                }
                              ]
                            }
                          },
                          "rotation": { "rotationPeriod": "2592000s" },
                          "labels": { "env": "prod" }
                        }
                      ]
                    }
                    """));
            }

            return Task.FromResult(JsonOk("""
                {
                  "secrets": [
                    {
                      "name": "projects/au-prod/secrets/grants-live",
                      "replication": { "automatic": {} },
                      "annotations": {
                        "ownerTfn": "123 456 782",
                        "fallbackDsn": "postgresql://gcpsm_ro:S3cur3LiveGcp99!@pg-syd.internal:5432/grants"
                      }
                    }
                  ],
                  "nextPageToken": "tok2"
                }
                """));
        });

        var prevTok = Environment.GetEnvironmentVariable("RIFFLE_GCP_SECRET_TOKEN");
        Environment.SetEnvironmentVariable("RIFFLE_GCP_SECRET_TOKEN", "ya29" + ".mock-gcp-secret-viewer-token");
        try
        {
            var connector = new GcpSecretManagerConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-gcpsm-live",
                Name: "Live GCP Secret Manager Posture Stub",
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                Enabled: true,
                Settings: new SourceSettings(Mode: "live", ProjectId: "au-prod"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(2, inv.Assets.Count);
            Assert.All(seenUrls, static u =>
            {
                Assert.DoesNotContain(":access", u, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("/versions", u, StringComparison.OrdinalIgnoreCase);
            });

            var grantsRepo = Assert.Single(inv.Repositories, static r => r.Name.Contains("grants-live", StringComparison.Ordinal));
            Assert.True(grantsRepo.PublicAccessEnabled);
            Assert.True(grantsRepo.Encrypted); // Google always encrypts secrets. The key is only sometimes the customer's own.
            Assert.Equal("global", grantsRepo.Region);

            var secopsRepo = Assert.Single(inv.Repositories, static r => r.Name.Contains("secops-live", StringComparison.Ordinal));
            Assert.False(secopsRepo.PublicAccessEnabled);
            Assert.True(secopsRepo.Encrypted);
            Assert.Equal("australia-southeast1", secopsRepo.Region);

            var grantsAsset = Assert.Single(inv.Assets, static a => a.Name == "secret-posture-grants-live.env");
            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, grantsAsset, 64 * 1024));
            Assert.Contains("ANNOTATION_OWNER_TFN=123 456 782", sample, StringComparison.Ordinal);

            Assert.Throws<ArgumentException>(() => GcpSecretManagerConnector.ResolveBaseUri(
                new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_GCP_SECRET_TOKEN", prevTok);
        }
    }

    private static HttpResponseMessage JsonOk(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request);
    }
}
