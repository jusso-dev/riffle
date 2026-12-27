using System.Text.Json;
using System.Text.Json.Nodes;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Core.Serialization;

namespace Riffle.Engine;

/// <summary>
/// Writes an alert the way its receiver reads it: Riffle's own JSON for other systems, or a message for
/// Slack or Microsoft Teams. File names come from strangers, so in a message they are always plain text,
/// where a link or a mention of a whole channel does nothing.
/// </summary>
internal static class AlertMessage
{
    private const int FindingsShown = 10;
    private const int LongestLine = 240;
    private const int LongestSlackText = 3_000;

    public static string Body(WebhookAlertPayload alert, string? format) => format switch
    {
        AlertFormats.Slack => Slack(alert),
        AlertFormats.Teams => Teams(alert),
        _ => JsonSerializer.Serialize(alert, RiffleJsonContext.Default.WebhookAlertPayload),
    };

    /// <summary>What happened, in one sentence.</summary>
    internal static string Title(WebhookAlertPayload alert) => alert.EventType switch
    {
        AlertEvents.Test => "This is a test from Riffle.",
        AlertEvents.ScanFailed => $"The scan of the workspace {alert.WorkspaceId} failed.",
        AlertEvents.Findings => $"{Words.Count(alert.TriggeringFindingsCount, "finding is new or worse", "findings are new or worse")} in the workspace {alert.WorkspaceId}.",
        AlertEvents.AccessChanged => $"Who can reach {Words.Count(alert.ExposureDriftCount, "item")} changed in the workspace {alert.WorkspaceId}.",
        _ => $"{Words.Count(alert.Problems.Count, "source")} could not be fully checked in the workspace {alert.WorkspaceId}.",
    };

    internal static List<string> Lines(WebhookAlertPayload alert)
    {
        var lines = alert.TriggeringFindings.Take(FindingsShown).Select(static f => $"{Words.Sentence(f.Severity)}: {f.Title}, in {f.RepositoryName}").ToList();
        if (alert.TriggeringFindingsCount > lines.Count) lines.Add($"And {Words.Count(alert.TriggeringFindingsCount - lines.Count, "more finding")}.");
        lines.AddRange(alert.Problems);
        if (alert.ExposureDriftCount > 0 && alert.EventType != AlertEvents.AccessChanged) lines.Add($"Who can reach {Words.Count(alert.ExposureDriftCount, "item")} also changed.");
        lines.Add(alert.EventType switch
        {
            AlertEvents.Test => "Alerts will arrive here.",
            AlertEvents.ScanFailed => "The results in Riffle are from the last scan that finished.",
            _ => $"The posture score is {alert.PostureScore} of 100. Open Riffle to see more.",
        });
        return lines.Select(static l => Cut(l.ReplaceLineEndings(" "), LongestLine)).ToList();
    }

    private static string Slack(WebhookAlertPayload alert) => new JsonObject
    {
        // Shown in notifications, where Slack reads these three characters as markup.
        ["text"] = Title(alert).Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal),
        ["blocks"] = new JsonArray(
            new JsonObject { ["type"] = "header", ["text"] = SlackText(Cut(Title(alert), 150)) },
            new JsonObject { ["type"] = "section", ["text"] = SlackText(Cut(string.Join('\n', Lines(alert)), LongestSlackText)) }),
    }.ToJsonString();

    private static JsonObject SlackText(string text) => new() { ["type"] = "plain_text", ["text"] = text, ["emoji"] = false };

    private static string Teams(WebhookAlertPayload alert) => new JsonObject
    {
        ["type"] = "message",
        ["attachments"] = new JsonArray(new JsonObject
        {
            ["contentType"] = "application/vnd.microsoft.card.adaptive",
            ["contentUrl"] = null,
            ["content"] = new JsonObject
            {
                ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
                ["type"] = "AdaptiveCard",
                ["version"] = "1.2",
                ["body"] = new JsonArray([TeamsText(Title(alert), "Bolder"), .. Lines(alert).Select(static l => TeamsText(l, "Default"))]),
            },
        }),
    }.ToJsonString();

    /// <summary>A text run, because Teams reads markdown in every other kind of text.</summary>
    private static JsonNode TeamsText(string text, string weight) => new JsonObject
    {
        ["type"] = "RichTextBlock",
        ["inlines"] = new JsonArray(new JsonObject { ["type"] = "TextRun", ["text"] = text, ["weight"] = weight }),
    };

    private static string Cut(string text, int length) => text.Length <= length ? text : $"{text[..(length - 3)]}...";
}
