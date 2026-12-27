using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class KafkaConnectConnectorTests
{
    [Fact]
    public async Task KafkaConnectFixture_EndToEndScan_DetectsUnauthPlaintextSecretsAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Kafka Connect Fixture",
            ConnectorType: ConnectorTypes.KafkaConnect,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var jdbcFinding = Assert.Single(scan.Findings, static f => f.AssetName == "connector-jdbc-grants-source.env");
        Assert.Contains(ClassifierRuleIds.AuTfn, jdbcFinding.DataClasses);
        Assert.Contains(ClassifierRuleIds.AuMedicare, jdbcFinding.DataClasses);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, jdbcFinding.DataClasses);
        Assert.Contains("anonymous-link", jdbcFinding.Exposures);
        Assert.Contains("unencrypted-storage", jdbcFinding.Exposures);

        // ORDER_ID=865 414 088 must NOT false-positive as a second TFN
        var jdbcAsset = Assert.Single(scan.Assets, static a => a.Name == "connector-jdbc-grants-source.env");
        Assert.Single(jdbcAsset.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);

        var payrollFinding = Assert.Single(scan.Findings, static f => f.AssetName == "connector-s3-payroll-sink.env");
        Assert.Equal(PspfLevels.Protected, payrollFinding.PspfLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payrollFinding.DataClasses);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, payrollFinding.DataClasses);

        var cdcFinding = Assert.Single(scan.Findings, static f => f.AssetName == "connector-debezium-billing-cdc.env");
        Assert.Contains(ClassifierRuleIds.AuAbn, cdcFinding.DataClasses);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, cdcFinding.DataClasses);

        // Clean Vault ConfigProvider connector must have zero hits
        Assert.DoesNotContain(scan.Findings, static f => f.AssetName == "connector-secops-audit-sink.env");

        var playbook = engine.GetRemediationPlaybook(jdbcFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task KafkaConnectLiveMode_StrictlyUsesHttpGetExpandsConfigsAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var pathAndQuery = req.RequestUri!.PathAndQuery;

            if (pathAndQuery == "/connectors")
            {
                return Task.FromResult(JsonOk("[\"pg-citizens-sink\",\"vault-clean-sink\"]"));
            }

            if (pathAndQuery.StartsWith("/connectors?expand=info", StringComparison.Ordinal))
            {
                return Task.FromResult(JsonOk(
                    """
                    {
                      "pg-citizens-sink": {
                        "info": {
                          "name": "pg-citizens-sink",
                          "config": {
                            "connector.class": "io.confluent.connect.jdbc.JdbcSinkConnector",
                            "connection.url": "jdbc:postgresql://pg-syd.internal:5432/citizens?user=kc&password=S3cur3Live99!",
                            "default.tfn": "123 456 782",
                            "order.id": "865 414 088"
                          }
                        },
                        "status": {
                          "connector": { "state": "RUNNING" }
                        }
                      },
                      "vault-clean-sink": {
                        "info": {
                          "name": "vault-clean-sink",
                          "config": {
                            "connector.class": "io.confluent.connect.s3.S3SinkConnector",
                            "aws.secret.access.key": "${vault:secret/data/s3:key}"
                          }
                        },
                        "status": {
                          "connector": { "state": "RUNNING" }
                        }
                      }
                    }
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var connector = new KafkaConnectConnector();
        var ctx = new ConnectorContext(
            Source: new DataSourceConfig(
                Id: "src-kc-live",
                Name: "Live Kafka Connect",
                ConnectorType: ConnectorTypes.KafkaConnect,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "http://127.0.0.1:8083/",
                    IncludeSites: ["pg-citizens-sink"]),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
            HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(ctx);
        Assert.True(testRes.Ok);
        Assert.StartsWith("Connected to Kafka Connect", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.Single(inv.Assets);
        Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));

        var asset = inv.Assets[0];
        Assert.Equal("connector-pg-citizens-sink.env", asset.Name);
        Assert.True(inv.Repositories[0].PublicAccessEnabled); // The stub answers without a sign-in.
        var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, asset, 64 * 1024));
        Assert.Contains("connection_url=jdbc:postgresql://", sample, StringComparison.Ordinal);
        Assert.Contains("default_tfn=123 456 782", sample, StringComparison.Ordinal);

        // SSRF, embedded credentials, and remote plaintext HTTP must be rejected
        Assert.Throws<ArgumentException>(() => KafkaConnectConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:8083/")));
        Assert.Throws<ArgumentException>(() => KafkaConnectConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@connect.internal.gov.au:8443/")));
        Assert.Throws<ArgumentException>(() => KafkaConnectConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://connect.internal.gov.au:8083/")));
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
