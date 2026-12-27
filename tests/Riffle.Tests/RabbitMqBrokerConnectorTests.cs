using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class RabbitMqBrokerConnectorTests
{
    [Fact]
    public async Task RabbitMqFixture_EndToEndScan_DetectsGuestPlaintextShovelUriAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var src = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign RabbitMQ Broker Fixture",
            ConnectorType: ConnectorTypes.RabbitMqBroker,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture")));

        var testRes = await engine.TestSourceAsync(src.Id);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var shovel = Assert.Single(scan.Assets, static a => a.Name == "shovel-grants-replication.env");
        Assert.Contains(shovel.Exposures, static e => e.Type == "anonymous-link");
        Assert.Contains(shovel.Exposures, static e => e.Type == "unencrypted-storage");
        Assert.Single(shovel.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated
        Assert.Contains(ClassifierRuleIds.AuMedicare, shovel.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, shovel.Classification.UniqueRuleIds); // amqps:// credential URI!

        var fed = Assert.Single(scan.Assets, static a => a.Name == "federation-payroll-upstream.env");
        Assert.Contains(fed.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, fed.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, fed.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "vhost-secops-hardened.env");
        Assert.False(clean.IsSensitive);

        var shovelFinding = Assert.Single(scan.Findings, static f => f.AssetName == "shovel-grants-replication.env");
        var playbook = engine.GetRemediationPlaybook(shovelFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task RabbitMqLiveMode_StrictlyUsesHttpGetDetectsGuestAndShovelUriAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var handler = new StubHttpHandler(req =>
        {
            seenMethods.Add(req.Method);
            var path = req.RequestUri!.AbsolutePath;

            if (path == "/api/overview")
            {
                return Task.FromResult(JsonOk("{\"rabbitmq_version\":\"3.13.7\",\"cluster_name\":\"rabbit@canberra-01\"}"));
            }

            if (path == "/api/whoami")
            {
                return Task.FromResult(req.Headers.Authorization?.Parameter == "Z3Vlc3Q6Z3Vlc3Q=" ? JsonOk("{\"name\":\"guest\"}") : new HttpResponseMessage(HttpStatusCode.Unauthorized));
            }

            if (path == "/api/users")
            {
                return Task.FromResult(JsonOk("[{\"name\":\"guest\",\"tags\":[\"administrator\"]}]"));
            }

            if (path == "/api/permissions")
            {
                return Task.FromResult(JsonOk("[{\"user\":\"guest\",\"vhost\":\"/\",\"configure\":\".*\",\"write\":\".*\",\"read\":\".*\"}]"));
            }

            if (path == "/api/parameters")
            {
                return Task.FromResult(JsonOk("""
                    [
                      {
                        "component": "shovel",
                        "vhost": "/",
                        "name": "grants-bridge",
                        "value": {
                          "dest-uri": "amqps://rmq_bridge:S3cur3Live99!@broker.internal:5671/grants"
                        }
                      }
                    ]
                    """));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var connector = new RabbitMqBrokerConnector();
        var ctx = new ConnectorContext(
            Source: new DataSourceConfig(
                Id: "src-rmq-live",
                Name: "Live RabbitMQ",
                ConnectorType: ConnectorTypes.RabbitMqBroker,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "http://127.0.0.1:15672/"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O")),
            HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(ctx);
        Assert.True(testRes.Ok);
        Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(ctx);
        Assert.Single(inv.Assets);
        Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
        Assert.True(inv.Repositories[0].PublicAccessEnabled);
        Assert.Contains(inv.Warnings, static w => w.Contains("guest and guest", StringComparison.Ordinal));

        var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 64 * 1024));
        Assert.Contains("dest_uri=amqps://rmq_bridge:", sample, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => RabbitMqBrokerConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254:15672/")));
        Assert.Throws<ArgumentException>(() => RabbitMqBrokerConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@rabbitmq.internal.gov.au:15671/")));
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
