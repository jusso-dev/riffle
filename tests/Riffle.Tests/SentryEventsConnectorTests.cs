using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class SentryEventsConnectorTests
{
    [Fact]
    public async Task SentryEventsFixture_EndToEndScan_DetectsPublicIssueUnscrubbedPiiAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);

        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Agency Sentry Self-Hosted (Fixture)",
            ConnectorType: ConnectorTypes.SentryEvents,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var test = await engine.TestSourceAsync(source.Id);
        Assert.True(test.Ok);
        Assert.Equal("fixture", test.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(4, scan.Assets.Count);
        Assert.Equal(3, scan.Scan.SensitiveAssetsFound);

        var pubIssue = Assert.Single(scan.Assets, static a => a.Name == "issue-public-grants-500.jsonl");
        Assert.Contains(pubIssue.Exposures, static e => e.Type == "anonymous-link");
        Assert.Single(pubIssue.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly
        Assert.Contains(ClassifierRuleIds.AuMedicare, pubIssue.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, pubIssue.Classification.UniqueRuleIds); // Basic auth header

        var payroll = Assert.Single(scan.Assets, static a => a.Name == "issue-unscrubbed-payroll-timeout.jsonl");
        Assert.Contains(payroll.Exposures, static e => e.Type == "overly-broad-group");
        Assert.Equal(PspfLevels.Protected, payroll.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payroll.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payroll.Classification.UniqueRuleIds);

        var billing = Assert.Single(scan.Assets, static a => a.Name == "issue-unscrubbed-billing-webhook.jsonl");
        Assert.Contains(ClassifierRuleIds.AuAbn, billing.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, billing.Classification.UniqueRuleIds);

        var clean = Assert.Single(scan.Assets, static a => a.Name == "issue-secops-scrubbed-404.jsonl");
        Assert.False(clean.IsSensitive);

        var pubFinding = Assert.Single(scan.Findings, static f => f.AssetName == "issue-public-grants-500.jsonl");
        var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task SentryEventsLiveMode_OnlyCallsReadOnlyGetEndpointsDetectsPublicIssueAndBlocksSsrf()
    {
        var seen = new List<(string Method, string Path)>();
        var handler = new StubSentryHandler(seen);
        var envVar = "RIFFLE_TEST_SENTRY_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "sntr" + "ys_synthetic_readonly_sentry_token");

        try
        {
            var connector = new SentryEventsConnector();
            var source = new DataSourceConfig(
                Id: "src-sentry-live",
                Name: "Live Mock Sentry",
                ConnectorType: ConnectorTypes.SentryEvents,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://sentry.internal.gov.au/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "sovereign-onprem"),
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

            var pubIssue = Assert.Single(inv.Assets, static a => a.Name == "issue-GRANTS-101.jsonl");
            Assert.Contains(pubIssue.Grants, static g => g.Anonymous && g.LinkScope == "anonymous");

            var privIssue = Assert.Single(inv.Assets, static a => a.Name == "issue-SECOPS-202.jsonl");
            Assert.DoesNotContain(privIssue.Grants, static g => g.Anonymous || g.LinkScope == "anonymous");

            var sample = await connector.ReadAssetSampleAsync(ctx, pubIssue, 32 * 1024);
            var cls = AustralianClassifierEngine.ClassifyBuffer(sample, pubIssue.Name, pubIssue.MimeType);
            Assert.Single(cls.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.AuMedicare, cls.UniqueRuleIds);

            Assert.NotEmpty(seen);
            Assert.All(seen, static r =>
            {
                Assert.Equal("GET", r.Method);
                Assert.StartsWith("/api/0/", r.Path, StringComparison.Ordinal);
            });

            Assert.Throws<ArgumentException>(() => SentryEventsConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
            Assert.Throws<ArgumentException>(() => SentryEventsConnector.ResolveApiBase(new SourceSettings(Mode: "live", EndpointUrl: "https://user:pass@sentry.internal.gov.au/")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubSentryHandler(List<(string Method, string Path)> seen) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "/";
            seen.Add((request.Method.Method, path));

            if (path == "/api/0/")
            {
                return Task.FromResult(JsonOk("{\"user\":{\"email\":\"auditor@agency.gov.au\"}}"));
            }

            if (path == "/api/0/projects/")
            {
                const string projects = """
                    [
                      { "slug": "grants-portal", "dataScrubber": false, "organization": { "slug": "agency" } },
                      { "slug": "secops-api", "dataScrubber": true, "organization": { "slug": "agency" } }
                    ]
                    """;
                return Task.FromResult(JsonOk(projects));
            }

            if (path == "/api/0/projects/agency/grants-portal/issues/")
            {
                return Task.FromResult(JsonOk("[{\"id\":\"9001\",\"shortId\":\"GRANTS-101\",\"isPublic\":true,\"lastSeen\":\"2026-12-25T10:00:00Z\"}]"));
            }

            if (path == "/api/0/projects/agency/secops-api/issues/")
            {
                return Task.FromResult(JsonOk("[{\"id\":\"9002\",\"shortId\":\"SECOPS-202\",\"isPublic\":false,\"lastSeen\":\"2026-12-25T10:05:00Z\"}]"));
            }

            if (path == "/api/0/issues/9001/events/")
            {
                return Task.FromResult(JsonOk("[{\"eventID\":\"e1\",\"context\":{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare\":\"2428 77910 1\"}}]"));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
