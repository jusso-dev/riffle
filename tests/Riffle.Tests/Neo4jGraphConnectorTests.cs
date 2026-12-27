using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

[Collection("EnvVarSerial")]
public sealed class Neo4jGraphConnectorTests
{
    [Fact]
    public async Task Neo4jFixture_EndToEndScan_IsolatesOrderIdFlagsUnauthHttpAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Neo4j Graph Fixture",
            ConnectorType: ConnectorTypes.Neo4jGraph,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("sample data", testRes.Identity);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var grants = Assert.Single(scan.Assets, static a => a.Name == "neo4j.grants_applicant.jsonl");
        Assert.Contains(grants.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(grants.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(grants.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, grants.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grants.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "neo4j.audit_topology.jsonl");
        Assert.False(clean.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "neo4j.grants_applicant.jsonl");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task Neo4jLiveMode_EnforcesReadOnlyCypherSamplesJsonlAndBlocksSsrf()
    {
        var seenBodies = new List<string>();
        var handler = new StubHttpHandler(async req =>
        {
            if (req.Method == HttpMethod.Get && req.RequestUri!.AbsolutePath == "/")
            {
                return JsonOk("""{"neo4j_version":"5.26.0","transaction":"https://neo4j.agency.internal:7473/db/{databaseName}/tx"}""");
            }

            var body = await req.Content!.ReadAsStringAsync();
            seenBodies.Add(body);

            if (req.Headers.Authorization is null) return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            if (body.Contains("db.relationshipTypes()", StringComparison.Ordinal) || body.Contains("SHOW ", StringComparison.Ordinal)) return JsonOk("""{"results":[],"errors":[]}""");
            if (body.Contains("count(n)", StringComparison.Ordinal))
            {
                return JsonOk("""{"results":[{"columns":["nodeCount"],"data":[{"row":[42]}]}],"errors":[]}""");
            }

            if (body.Contains("db.labels()", StringComparison.Ordinal))
            {
                return JsonOk("""{"results":[{"columns":["label"],"data":[{"row":["GrantsApplicant"]}]}],"errors":[]}""");
            }

            return JsonOk("""
                {
                  "results": [
                    {
                      "columns": ["props"],
                      "data": [
                        { "row": [{ "order_id": "865 414 088", "applicant_tfn": "123 456 782" }] }
                      ]
                    }
                  ],
                  "errors": []
                }
                """);
        });

        var prevAuth = Environment.GetEnvironmentVariable("RIFFLE_NEO4J_AUTH");
        Environment.SetEnvironmentVariable("RIFFLE_NEO4J_AUTH", "riffle_ro:S3cur3Neo4jRo99!");
        try
        {
            var connector = new Neo4jGraphConnector();
            var liveSource = new DataSourceConfig(
                Id: "src-neo4j-live",
                Name: "Live Neo4j Stub",
                ConnectorType: ConnectorTypes.Neo4jGraph,
                Enabled: true,
                Settings: new SourceSettings(Mode: "live", EndpointUrl: "https://neo4j.agency.internal:7473", ProjectId: "neo4j"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(liveSource, HttpHandler: handler);
            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Single(inv.Assets);
            Assert.Equal("neo4j.grantsapplicant.jsonl", inv.Assets[0].Name);

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
            Assert.Contains("\"applicant_tfn\": \"123 456 782\"", sample, StringComparison.Ordinal);

            // Verify strict read-only Cypher guard rejects mutations & procedures
            Assert.Throws<InvalidOperationException>(() => Neo4jGraphConnector.EnsureReadOnlyCypher("MATCH (n) DETACH DELETE n"));
            Assert.Throws<InvalidOperationException>(() => Neo4jGraphConnector.EnsureReadOnlyCypher("CREATE (n:Evil) RETURN n"));
            Assert.Throws<InvalidOperationException>(() => Neo4jGraphConnector.EnsureReadOnlyCypher("MATCH (n) SET n.x = 1 RETURN n"));
            Assert.Throws<InvalidOperationException>(() => Neo4jGraphConnector.EnsureReadOnlyCypher("CALL db.labels()"));
            Neo4jGraphConnector.EnsureReadOnlyCypher("MATCH (x:`Grant`) RETURN x"); // A name, not a command.
            Assert.Throws<ArgumentException>(() => Neo4jGraphConnector.ResolveEndpoint(
                new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable("RIFFLE_NEO4J_AUTH", prevAuth);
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
