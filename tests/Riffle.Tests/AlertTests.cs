using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Riffle.Core.Models;
using Riffle.Core.Serialization;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>An alert has to arrive, say what happened, and give away nothing it should not.</summary>
public sealed class AlertTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"riffle-alerts-{Guid.NewGuid():N}"));
    private readonly Receiver _receiver = new();
    private readonly RiffleEngine _engine;

    /// <summary>Unique to each test, because the environment is shared by all of them.</summary>
    private readonly string _variable = $"RIFFLE_ALERT_{Guid.NewGuid():N}";

    public AlertTests() => _engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: _receiver);

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(_variable, null);
        _root.Delete(recursive: true);
    }

    private sealed class Receiver : HttpMessageHandler
    {
        public List<(Uri Address, JsonNode Body)> Alerts { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Alerts.Add((request.RequestUri!, JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!));
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private const string Trap = "<!channel> [Click here](evil.example) *pay*.csv";

    [Fact]
    public async Task Slack_GetsAMessageWhereAFileNameCannotBeALinkOrAMention()
    {
        await ScanOneFileAsync(Trap, AlertFormats.Slack, "https://hooks.slack.com/services/T0/B0/made-up");

        var body = Assert.Single(_receiver.Alerts).Body;
        Assert.Equal("1 finding is new or worse in the workspace default.", (string?)body["text"]);
        Assert.Equal(["header", "section"], body["blocks"]!.AsArray().Select(static b => (string)b!["type"]!));
        Assert.All(body["blocks"]!.AsArray(), static b => Assert.Equal("plain_text", (string)b!["text"]!["type"]!)); // Slack reads markup in the other kind.
        Assert.Contains(Trap, (string)body["blocks"]![1]!["text"]!["text"]!, StringComparison.Ordinal);
        Assert.Contains("The posture score is ", (string)body["blocks"]![1]!["text"]!["text"]!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Teams_GetsACardWhereAFileNameCannotBeALink()
    {
        await ScanOneFileAsync(Trap, AlertFormats.Teams, "https://abc.0a.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/1/triggers/manual/paths/invoke?sig=made-up");

        var body = Assert.Single(_receiver.Alerts).Body;
        var attachment = Assert.Single(body["attachments"]!.AsArray())!;
        Assert.Equal(("message", "application/vnd.microsoft.card.adaptive", "AdaptiveCard"), ((string)body["type"]!, (string)attachment["contentType"]!, (string)attachment["content"]!["type"]!));
        var blocks = attachment["content"]!["body"]!.AsArray();
        Assert.All(blocks, static b => Assert.Equal(("RichTextBlock", "TextRun"), ((string)b!["type"]!, (string)b["inlines"]![0]!["type"]!))); // Teams reads markdown in a TextBlock.
        Assert.Contains(blocks, static b => ((string)b!["inlines"]![0]!["text"]!).Contains(Trap, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("https://hooks.slack.com/services/T0/B0/made-up")]
    [InlineData("https://agency.webhook.office.com/webhookb2/made-up")]
    [InlineData("https://abc.0a.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/1?api-version=1&sig=made-up")]
    [InlineData("https://siem.agency.gov.au/hook?TOKEN=made-up")]
    public void AddressThatWorksLikeAPassword_IsNotKept(string address)
    {
        var refused = Assert.Throws<ArgumentException>(() => _engine.SavePolicy(_engine.GetPolicy() with { AlertWebhookUrl = address }));

        Assert.Equal("Anyone who has this address can post to it, so it was not saved. Put it in an environment variable on the server, such as RIFFLE_ALERT_URL, and enter that name here.", refused.Message);
        Assert.Null(_engine.GetPolicy().AlertWebhookUrl);
    }

    [Fact]
    public async Task AddressInAVariable_IsUsedAndNeverShown()
    {
        _engine.SavePolicy(_engine.GetPolicy() with { AlertWebhookUrl = _variable, AlertFormat = "Slack" });
        Assert.Contains($"send alerts to the address in {_variable}; send alerts as Slack messages", _engine.GetAuditLog().Events[0].Summary, StringComparison.Ordinal);

        var unset = await _engine.TestAlertWebhookAsync();
        Assert.Equal((false, $"The alert was not sent, because {_variable} is not set on the server."), (unset.Delivered, unset.Message));

        Environment.SetEnvironmentVariable(_variable, "http://hooks.example/made-up-secret");
        var unsafeAddress = await _engine.TestAlertWebhookAsync();
        Assert.Equal((false, $"The alert was not sent, because {_variable} does not hold an https address that alerts can go to."), (unsafeAddress.Delivered, unsafeAddress.Message));

        Environment.SetEnvironmentVariable(_variable, "https://hooks.slack.com/services/made-up-secret");
        var sent = await _engine.TestAlertWebhookAsync();
        Assert.Equal((true, "Sent a test alert to hooks.slack.com."), (sent.Delivered, sent.Message));
        Assert.Equal("https://hooks.slack.com/services/made-up-secret", Assert.Single(_receiver.Alerts).Address.ToString());

        string[] shown =
        [
            JsonSerializer.Serialize(_engine.GetPolicy(), RiffleJsonContext.Default.WorkspaceScanPolicy),
            JsonSerializer.Serialize(_engine.ExportWorkspaceConfigBundle(), RiffleJsonContext.Default.WorkspaceConfigBundle),
            JsonSerializer.Serialize(_engine.GetAuditLog(), RiffleJsonContext.Default.AuditLogResponse),
        ];
        Assert.All(shown, static text => Assert.DoesNotContain("made-up-secret", text, StringComparison.Ordinal));
    }

    [Fact]
    public async Task SourceThatStopsAnswering_IsRaisedOnceAndAFailedScanEveryTime()
    {
        var (kept, lost) = (_root.CreateSubdirectory("kept"), _root.CreateSubdirectory("lost"));
        await File.WriteAllTextAsync(Path.Combine(kept.FullName, "notes.txt"), "Nothing here.");
        await File.WriteAllTextAsync(Path.Combine(lost.FullName, "notes.txt"), "Nothing here.");
        AddFolder("Kept", kept);
        AddFolder("Lost", lost);
        SendTo(null, "https://siem.agency.gov.au/hook");
        await _engine.RunScanAsync();
        Assert.Empty(_receiver.Alerts);

        lost.Delete(recursive: true);
        await _engine.RunScanAsync();
        await _engine.RunScanAsync();
        var problem = Assert.Single(_receiver.Alerts).Body;
        Assert.Equal(AlertEvents.SourceProblem, (string?)problem["eventType"]);
        Assert.StartsWith("Lost could not be fully checked. ", (string)Assert.Single(problem["problems"]!.AsArray())!, StringComparison.Ordinal);
        Assert.Contains(_engine.GetAuditLog().Events, static e => e.Action == "webhook.delivered" && e.Summary.EndsWith("It was about 1 source that could not be fully checked.", StringComparison.Ordinal));

        kept.Delete(recursive: true);
        for (var i = 0; i < 2; i++) await Assert.ThrowsAnyAsync<Exception>(() => _engine.RunScanAsync());
        Assert.Equal([AlertEvents.SourceProblem, AlertEvents.ScanFailed, AlertEvents.ScanFailed], _receiver.Alerts.Select(static a => (string)a.Body["eventType"]!));
        Assert.Contains(_engine.GetAuditLog().Events, static e => e.Summary.EndsWith("It was about a scan that failed.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ManyFindings_AreCountedInFullWhenOnlySomeAreListed()
    {
        for (var i = 0; i < 40; i++) await File.WriteAllTextAsync(Path.Combine(_root.FullName, $"payroll-{i:00}.csv"), "tfn\n123 456 782\n");
        AddFolder("Share", _root);
        SendTo(null, "https://siem.agency.gov.au/hook");
        await _engine.RunScanAsync();
        SendTo(AlertFormats.Slack, "https://siem.agency.gov.au/hook");

        var json = Assert.Single(_receiver.Alerts).Body;
        Assert.Equal((40, 25), ((int)json["triggeringFindingsCount"]!, json["triggeringFindings"]!.AsArray().Count));
        var alert = json.Deserialize(RiffleJsonContext.Default.WebhookAlertPayload)!;
        Assert.Contains("And 30 more findings.", AlertMessage.Lines(alert));
        Assert.True(((string)JsonNode.Parse(AlertMessage.Body(alert, AlertFormats.Slack))!["blocks"]![1]!["text"]!["text"]!).Length <= 3_000); // The most Slack accepts.
    }

    private void AddFolder(string name, DirectoryInfo folder) =>
        _engine.CreateSource(new CreateSourceRequest(name, ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: folder.FullName)));

    private void SendTo(string? format, string address) =>
        _engine.SavePolicy(_engine.GetPolicy() with { AlertWebhookUrl = address, AlertFormat = format, AlertMinSeverity = Severities.Low });

    private async Task ScanOneFileAsync(string name, string format, string address)
    {
        Environment.SetEnvironmentVariable(_variable, address);
        await File.WriteAllTextAsync(Path.Combine(_root.FullName, name), "tfn\n123 456 782\n");
        AddFolder("Share", _root);
        SendTo(format, _variable);
        await _engine.RunScanAsync();
    }
}
