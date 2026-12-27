using System.Text;
using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Engine.Remediation;

namespace Riffle.Engine;

/// <summary>
/// One page in Markdown for a board, or an audit and risk committee: what was found, what to do first,
/// and how far to rely on it. It holds no values, only names and counts.
/// </summary>
public static class BoardBrief
{
    private const int Shown = 5;
    private static readonly string[] Looking = ["See ", "List ", "Find ", "Check "];

    public static string Build(
        string organisationName,
        ScanRecord? scan,
        IReadOnlyList<ScannedAssetRecord> assets,
        IReadOnlyList<FindingRecord> findings,
        ComplianceSummary compliance,
        BlastRadiusGraph graph,
        FindingSlaSummary times,
        NdbTriageReport breach,
        AuditLogResponse audit,
        LabellingAuditResponse labels,
        IrapReadinessReport irap,
        DataResidencyAuditResponse residency)
    {
        var active = findings
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .OrderByDescending(static f => f.RiskScore)
            .ThenByDescending(static f => Severities.Rank(f.Severity))
            .ToList();
        var page = new StringBuilder(4096);
        void Line(string text = "") => page.Append(text).Append('\n');

        Line($"# Data security brief: {Plain(organisationName)}");
        Line();
        Line($"{(scan is null ? "No scan has finished" : $"Last scan {Words.Moment(scan.CompletedAt ?? scan.StartedAt)}")}. Brief made {Words.Moment(DateTimeOffset.UtcNow.ToString("O"))}.");
        foreach (var caution in EvidenceExporter.Cautions(scan))
        {
            Line();
            Line($"> **Read this first.** {Plain(caution)}");
        }

        Line();
        Line("## In short");
        Line();
        if (scan is not null)
        {
            Line($"- {ExecutiveReport.Overview(assets, scan)}");
            Line($"- The posture score is **{scan.PostureScore} of 100**. Higher is better.");
        }

        var critical = active.Count(static f => f.Severity == Severities.Critical);
        var high = active.Count(static f => f.Severity == Severities.High);
        Line(active.Count == 0
            ? "- No finding is open."
            : $"- {Words.Count(active.Count, "finding is", "findings are")} open: {critical:N0} critical and {high:N0} high.{(times.BreachedCount > 0 ? $" {Words.Count(times.BreachedCount, "is", "are")} past the date your policy sets." : string.Empty)}");
        Line($"- Notifiable data breach: {ExecutiveReport.BreachTier(breach.RiskTier).Text.ToLowerInvariant()}. {Plain(breach.AssessmentSummary)}");
        if (breach.EstimatedAffectedRecords > 0)
        {
            var most = breach.ExposedIdentifiers.OrderByDescending(static i => i.TotalMatchHits).Take(3).Select(static i => $"{i.Category} ({i.TotalMatchHits:N0})");
            Line($"- Exposed personal information: an estimated **{Words.Count(breach.EstimatedAffectedRecords, "record")}** in {Words.Count(breach.ExposedPersonalInfoAssets, "item")}. The most common: {string.Join(", ", most)}.");
        }

        if (residency.SensitiveAssets > 0) Line($"- {ExecutiveReport.WhereHeld(residency)}");
        if (labels.SensitiveAssets > 0) Line($"- Protective labels that match the content: {labels.AlignmentText}.");

        Table("What to do first", ["Severity", "What was found", "Where it is", "First step"], active.Take(Shown).Select(static f => new[]
        {
            Words.Sentence(f.Severity), f.Title, f.RepositoryName, FirstStep(f),
        }));
        Table("Who can reach the most", ["Who", "Access", "Sensitive items"], graph.TopIdentities.Take(Shown).Select(static who => new[]
        {
            who.DisplayName, ExecutiveReport.Reach(who), who.ReachableSensitiveAssetCount.ToString("N0"),
        }));
        Table("Australian obligations", ["Framework", "Controls with issues", "Need attention", "Not verified"], compliance.Controls
            .GroupBy(static c => c.Framework)
            .Select(static g => (
                Name: ComplianceCatalogue.Frameworks.FirstOrDefault(f => f.Id == g.Key)?.Label ?? g.Key, Total: g.Count(),
                Issues: g.Count(static c => c.Status == AssuranceStatuses.NonCompliant),
                Attention: g.Count(static c => c.Status == AssuranceStatuses.Attention),
                Open: g.Count(static c => c.Status is AssuranceStatuses.Unverified or AssuranceStatuses.NotAssessed)))
            .OrderByDescending(static f => f.Issues).ThenBy(static f => f.Name, StringComparer.Ordinal)
            .Select(static f => new[] { f.Name, $"{f.Issues} of {f.Total}", $"{f.Attention}", $"{f.Open}" }));

        Line();
        Line("## How far to rely on this");
        Line();
        Line("- Riffle ran on your own server, only read your sources, and sent nothing out. It supports a decision and does not make one.");
        if (compliance.Limitation is not null) Line($"- {Plain(compliance.Limitation)}");
        Line($"- {ExecutiveReport.AuditState(audit)}");
        Line($"- Preparing for an IRAP assessment: {irap.PassedCount} of {Words.Count(irap.Checks.Count, "check")} passed. Only an IRAP assessor can assess a system.");
        return page.ToString();

        void Table(string title, string[] headings, IEnumerable<string[]> rows)
        {
            var body = rows.ToList();
            if (body.Count == 0) return;
            Line();
            Line($"## {title}");
            Line();
            Line($"| {string.Join(" | ", headings)} |");
            Line($"|{string.Concat(headings.Select(static _ => " --- |"))}");
            foreach (var row in body) Line($"| {string.Join(" | ", row.Select(Plain))} |");
        }
    }

    /// <summary>The first step that changes something. The ones before it only look, which is for whoever does the work.</summary>
    private static string FirstStep(FindingRecord finding)
    {
        var steps = RemediationPlaybookBuilder.Build(finding).Commands;
        return (steps.FirstOrDefault(static c => !Looking.Any(c.Title.StartsWith)) ?? steps.FirstOrDefault())?.Title ?? "Decide who should have it";
    }

    /// <summary>Text from a source, on one line and without anything Markdown would act on in a table.</summary>
    private static string Plain(string text) => EvidenceExporter.SanitiseMdCell(text);
}
