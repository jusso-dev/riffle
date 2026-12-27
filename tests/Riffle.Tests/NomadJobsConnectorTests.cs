using System.Net;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class NomadJobsConnectorTests
{
    [Fact]
    public async Task NomadJobsFixture_EndToEndScan_DetectsAclDisabledExposureIsolatesOrderIdAndBuildsPlaybook()
    {
        using var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store);
        var source = engine.CreateSource(new CreateSourceRequest(
            Name: "Sovereign Nomad Fixture",
            ConnectorType: ConnectorTypes.NomadJobs,
            Enabled: true,
            Settings: new SourceSettings(Mode: "fixture", Region: "sovereign-onprem")));

        var testResult = await engine.TestSourceAsync(source.Id);
        Assert.True(testResult.Ok);
        Assert.Equal("fixture", testResult.Mode);

        var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [source.Id], Incremental: false));
        Assert.Equal("completed", scan.Scan.Status);
        Assert.Equal(3, scan.Assets.Count);
        Assert.Equal(2, scan.Scan.SensitiveAssetsFound);

        var grantsJob = Assert.Single(scan.Assets, static a => a.Name == "grants-batch-worker.env");
        Assert.Single(grantsJob.Classification.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated from SAMPLE_EMPLOYEE_TFN
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, grantsJob.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, grantsJob.Classification.UniqueRuleIds);
        Assert.Contains(grantsJob.Exposures, static e => e.Type == "anonymous-link");

        var payrollJob = Assert.Single(scan.Assets, static a => a.Name == "payroll-sync-cron.env");
        Assert.Equal(PspfLevels.Protected, payrollJob.Classification.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuMedicare, payrollJob.Classification.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, payrollJob.Classification.UniqueRuleIds);
        Assert.Contains(payrollJob.Exposures, static e => e.Type == "overly-broad-group");

        var probeJob = Assert.Single(scan.Assets, static a => a.Name == "secops-health-probe.env");
        Assert.False(probeJob.IsSensitive);

        var grantsFinding = Assert.Single(scan.Findings, static f => f.AssetName == "grants-batch-worker.env");
        var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
        Assert.NotNull(playbook);
        Assert.NotEmpty(playbook!.Commands);
    }

    [Fact]
    public async Task NomadJobsLiveMode_SendsNomadTokenExtractsEnvAndTemplatesAndBlocksSsrf()
    {
        var seenMethods = new List<HttpMethod>();
        var seenTokens = new List<string?>();
        var handler = new StubNomadHandler(seenMethods, seenTokens);
        var envVar = "RIFFLE_TEST_NOMAD_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVar, "synthetic-nomad-acl-token");
        try
        {
            var connector = new NomadJobsConnector();
            var source = new DataSourceConfig(
                Id: "src-nomad-live",
                Name: "Live Nomad",
                ConnectorType: ConnectorTypes.NomadJobs,
                Enabled: true,
                Settings: new SourceSettings(
                    Mode: "live",
                    EndpointUrl: "https://nomad.agency.gov.au:4646/",
                    DelegatedTokenEnvVar: envVar,
                    Region: "sovereign-onprem"),
                CreatedAt: DateTimeOffset.UtcNow.ToString("O"),
                UpdatedAt: DateTimeOffset.UtcNow.ToString("O"));

            var ctx = new ConnectorContext(source, HttpHandler: handler);
            var test = await connector.TestConnectionAsync(ctx);
            Assert.True(test.Ok);
            Assert.StartsWith("Connected to ", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.Equal(2, inv.Assets.Count);

            var defaultRepo = Assert.Single(inv.Repositories, static r => r.Name == "Nomad: default");
            Assert.False(defaultRepo.PublicAccessEnabled);

            var secRepo = Assert.Single(inv.Repositories, static r => r.Name == "Nomad: secops");
            Assert.False(secRepo.PublicAccessEnabled);

            var apiAsset = Assert.Single(inv.Assets, static a => a.Name == "citizen-api.env");
            var sampleBytes = await connector.ReadAssetSampleAsync(ctx, apiAsset, 64 * 1024);
            var classified = AustralianClassifierEngine.ClassifyBuffer(sampleBytes, apiAsset.Name, apiAsset.MimeType);
            Assert.Single(classified.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, classified.UniqueRuleIds);
            Assert.All(seenMethods, static m => Assert.Equal(HttpMethod.Get, m));
            Assert.Single(seenTokens, static t => t is null); // Once, to see what a visitor is shown.

            Assert.Throws<ArgumentException>(() => NomadJobsConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254:4646/"));
            Assert.Throws<ArgumentException>(() => NomadJobsConnector.ValidateAndNormaliseEndpoint("https://user:pass@nomad.agency.gov.au:4646/"));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, null);
        }
    }

    private sealed class StubNomadHandler(List<HttpMethod> seenMethods, List<string?> seenTokens) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seenMethods.Add(request.Method);
            seenTokens.Add(request.Headers.TryGetValues("X-Nomad-Token", out var vals) ? vals.FirstOrDefault() : null);

            var pathAndQuery = request.RequestUri?.PathAndQuery ?? "/";
            if (!request.Headers.Contains("X-Nomad-Token")) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            string json = pathAndQuery switch
            {
                "/v1/status/leader" => "\"10.10.0.10:4647\"",
                "/v1/jobs?namespace=*&per_page=100" => "[{\"ID\":\"citizen-api\",\"Namespace\":\"default\"},{\"ID\":\"audit-probe\",\"Namespace\":\"secops\"}]",
                "/v1/job/citizen-api?namespace=default" => """
                    {
                      "ID": "citizen-api",
                      "TaskGroups": [
                        {
                          "Name": "web",
                          "Tasks": [
                            {
                              "Name": "api",
                              "Env": {
                                "ORDER_ID": "865 414 088",
                                "EMPLOYEE_TFN": "123 456 782"
                              },
                              "Templates": [
                                {
                                  "EmbeddedTmpl": "DB_URI=postgresql://api_svc:S3cur3T3mpl99!@db.internal:5432/citizen\n"
                                }
                              ]
                            }
                          ]
                        }
                      ]
                    }
                    """,
                "/v1/job/audit-probe?namespace=secops" => "{\"ID\":\"audit-probe\",\"TaskGroups\":[]}",
                _ => "[]",
            };

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });
        }
    }
}
