using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class PostgRestApiConnectorTests
{
    [Fact]
    public async Task PostgRestFixture_EndToEndScan_DetectsAnonRlsExposureAndGeneratesSqlPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign PostgREST Fixture",
            ConnectorType: ConnectorTypes.PostgRestApi,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "grants_applications.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.True(grants.AnonymousReachable);
        // Verify order_id "865 414 088" is isolated and NOT flagged as TFN; only applicant_tfn is matched.
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "payroll_exports.jsonl");
        Assert.Contains(payroll.Exposures, static e => e.Type == "tenant-wide-link");
        Assert.Contains(payroll.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "rls_health_metrics.jsonl");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "grants_applications.jsonl");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task PostgRestLiveMode_StrictlyUsesHttpGetDetectsSupabaseAnonJwtSkipsRpcAndBlocksSsrf()
    {
        // Build a synthetic unsigned JWT carrying {"role":"anon","iss":"supabase"} to verify anon-role detection.
        static string Base64Url(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var fakeAnonJwt = $"{Base64Url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}")}.{Base64Url("{\"role\":\"anon\",\"iss\":\"supabase\"}")}.syntheticSig";
        Assert.True(PostgRestApiConnector.IsSupabaseAnonJwt(fakeAnonJwt));
        Assert.False(PostgRestApiConnector.IsSupabaseAnonJwt("not-a-jwt"));
        Assert.False(PostgRestApiConnector.IsSafeTableName("../etc/passwd"));
        Assert.True(PostgRestApiConnector.IsSafeTableName("grants_applications"));

        var seenMethods = new List<HttpMethod>();
        var seenPaths = new List<string>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            seenPaths.Add(req.RequestUri!.AbsolutePath);

            if (req.RequestUri.AbsolutePath == "/")
            {
                return Task.FromResult(JsonOk("""
                    {
                      "swagger": "2.0",
                      "paths": {
                        "/": { "get": {} },
                        "/rpc/delete_everything": { "post": {} },
                        "/citizen_claims": { "get": {} },
                        "/../bad_path": { "get": {} }
                      }
                    }
                    """));
            }

            if (req.RequestUri.AbsolutePath == "/citizen_claims")
            {
                return Task.FromResult(JsonOk("""
                    [
                      { "order_id": "865 414 088", "tfn": "123 456 782", "medicare": "2428 77910 1" }
                    ]
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        const string testEnvVar = "RIFFLE_TEST_POSTGREST_ANON_JWT";
        Environment.SetEnvironmentVariable(testEnvVar, fakeAnonJwt);
        try
        {
            var connector = new PostgRestApiConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-pgrest-live",
                Name: "Live PostgREST Stub",
                ConnectorType: ConnectorTypes.PostgRestApi,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://pgrst.agency.internal",
                    ClientSecretEnvVar: testEnvVar,
                    MaxSampleRows: 25),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);
            Assert.Contains("without signing in", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.DoesNotContain("/rpc/delete_everything", seenPaths);
            Assert.Single(inv.Assets);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Contains(inv.Assets[0].Grants, static g => g.Anonymous);

            // SSRF guard must block cloud metadata endpoint.
            var ssrfSource = liveSource with
            {
                Settings = new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/latest/meta-data"),
            };
            var ssrfRes = await connector.TestConnectionAsync(new ConnectorContext(ssrfSource));
            Assert.False(ssrfRes.Ok);
        }
        finally
        {
            Environment.SetEnvironmentVariable(testEnvVar, null);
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
