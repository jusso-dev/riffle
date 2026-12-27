using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class CouchDbStoreConnectorTests
{
    [Fact]
    public async Task CouchDbFixture_EndToEndScan_DetectsEmptySecurityExposureIsolatesOrderIdAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign CouchDB Fixture",
            ConnectorType: ConnectorTypes.CouchDbStore,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var testResult = await engine.TestSourceAsync(source.Id);
        Assert.True(testResult.Ok);
        Assert.Equal("fixture", testResult.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(3, scan.Assets.Count);
        Assert.Equal(2, scan.Scan.SensitiveAssetsFound);

        var openGrants = Assert.Single(scan.Assets, static a => a.Name == "citizen_grants_open.jsonl");
        Assert.Single(openGrants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated from employee_tfn
        Assert.Contains(ClassifierRuleIds.AuMedicare, openGrants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, openGrants.Classification.UniqueRuleIds);
        Assert.Contains(openGrants.Exposures, static e => e.Type == "anonymous-link");

        var claims = Assert.Single(scan.Assets, static a => a.Name == "claims_review_team.jsonl");
        Assert.Equal(PspfLevels.Protected, claims.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuNdis, claims.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, claims.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, claims.Classification.UniqueRuleIds);
        Assert.Contains(claims.Exposures, static e => e.Type == "overly-broad-group");

        var secOps = Assert.Single(scan.Assets, static a => a.Name == "secops_audit_private.jsonl");
        Assert.False(secOps.IsSensitive);

        var openFinding = Assert.Single(scan.Findings, static f => f.AssetName == "citizen_grants_open.jsonl");
        var playbook = engine.GetRemediationPlaybook(openFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task CouchDbLiveMode_UsesStrictGetVerbsDetectsEmptySecurityAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubCouchDbHandler(seenMethods);
        var envVar = "RIFFLE_TEST_COUCHDB_AUTH_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "auditor:S3cur3Aud1t!");
        try
        {
            var connector = new CouchDbStoreConnector();
            var source = new DataSourceConfig(
                Id: "src-couch-live",
                Name: "Live CouchDB",
                ConnectorType: ConnectorTypes.CouchDbStore,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://couchdb.agency.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "ap-southeast-2"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(source, HttpHandler: handler);
            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(3, inv.Assets.Count); // _users is skipped. _replicator can hold passwords, so it is read.

            var openRepo = Assert.Single(inv.Repositories, static r => r.Name == "CouchDB: grants_open");
            Assert.True(openRepo.PublicAccessEnabled);
            Assert.Contains(openRepo.Grants, static g => g.Anonymous);

            var scopedRepo = Assert.Single(inv.Repositories, static r => r.Name == "CouchDB: secops_scoped");
            Assert.False(scopedRepo.PublicAccessEnabled);
            Assert.DoesNotContain(scopedRepo.Grants, static g => g.Anonymous);

            var openAsset = Assert.Single(inv.Assets, static a => a.Name == "grants_open.jsonl");
            var sampleBytes = await connector.ReadAssetSampleAsync(ctx, openAsset, 64 * 1024);
            var classified = AustralianClassifierEngine.ClassifyBuffer(sampleBytes, openAsset.Name, openAsset.MimeType);
            Assert.Single(classified.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.AuMedicare, classified.UniqueRuleIds);
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));

            Assert.Throws<ArgumentException>(() => CouchDbStoreConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254/"));
            Assert.Throws<ArgumentException>(() => CouchDbStoreConnector.ValidateAndNormaliseEndpoint("https://admin:pass@couchdb.agency.gov.au/"));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubCouchDbHandler(List<HttpMethod> seenMethods) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seenMethods.Add(request.Method);
            var path = request.RequestUri?.AbsolutePath ?? "/";

            if (request.Headers.Authorization is null && path != "/grants_open/_all_docs") return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
            string json = path switch
            {
                "/" => "{\"couchdb\":\"Welcome\",\"version\":\"3.4.2\"}",
                "/_all_dbs" => "[\"_users\",\"_replicator\",\"grants_open\",\"secops_scoped\"]",
                "/grants_open/_security" => "{}",
                "/secops_scoped/_security" => "{\"admins\":{\"roles\":[\"secops\"]},\"members\":{\"roles\":[\"secops-readers\"]}}",
                "/grants_open/_all_docs" => "{\"rows\":[{\"id\":\"d1\",\"doc\":{\"_id\":\"d1\",\"order_id\":\"865 414 088\",\"employee_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\"}}]}",
                "/secops_scoped/_all_docs" => "{\"rows\":[{\"id\":\"d2\",\"doc\":{\"_id\":\"d2\",\"status\":\"ok\"}}]}",
                _ => "{}",
            };

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });
        }
    }
}
