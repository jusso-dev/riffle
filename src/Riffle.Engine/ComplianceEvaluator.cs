using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Matches open findings to the obligations they bear on. A control with no findings is only as good
/// as the scan behind it, so nothing is reported as compliant until a scan has inspected something.
/// </summary>
public static class ComplianceEvaluator
{
    public static ComplianceSummary Evaluate(
        string? scanId,
        IReadOnlyList<FindingRecord> findings,
        int assetsInspected,
        IReadOnlyList<ScanSourceOutcome>? outcomes = null,
        IReadOnlyList<string>? frameworks = null)
    {
        var nothingFound = WhenNothingFound(scanId, assetsInspected, outcomes);
        var applicable = ComplianceCatalogue.Applicable(frameworks);

        // Matched here, not when the finding was made, so a change of catalogue or of the frameworks
        // that apply takes effect at once.
        var active = findings
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .Select(static f => (Finding: f, Facts: FactsOf(f)))
            .ToList();

        var assessments = ComplianceCatalogue.Controls
            .Where(c => applicable.Contains(c.Framework))
            .Select(control =>
            {
                var matched = active.Where(x => control.Applies(x.Facts)).Select(static x => x.Finding).ToList();
                return new ComplianceControlAssessment(
                    Framework: control.Framework,
                    ControlId: control.ControlId,
                    Section: control.Section,
                    Title: control.Title,
                    Obligation: control.Obligation,
                    Status: StatusOf(control, matched, nothingFound),
                    FindingCount: matched.Count,
                    AffectedAssetCount: matched.Select(static f => f.AssetId).Distinct(StringComparer.Ordinal).Count(),
                    HighestSeverity: matched.Select(static f => f.Severity).MaxBy(Severities.Rank),
                    FindingIds: matched.Select(static f => f.Id).ToList());
            })
            .ToList();

        var byFramework = ComplianceCatalogue.Frameworks
            .Where(f => applicable.Contains(f.Id))
            .ToDictionary(
                static f => f.Id,
                f =>
                {
                    var own = assessments.Where(c => c.Framework == f.Id).ToList();
                    return new FrameworkReadinessStats(
                        Label: f.Label,
                        TotalControls: own.Count,
                        CompliantControls: own.Count(static c => c.Status == AssuranceStatuses.Compliant),
                        AttentionControls: own.Count(static c => c.Status == AssuranceStatuses.Attention),
                        NonCompliantControls: own.Count(static c => c.Status == AssuranceStatuses.NonCompliant),
                        ReadinessPercent: Readiness(own),
                        Edition: f.Edition,
                        Source: f.Source);
                },
                StringComparer.Ordinal);

        return new ComplianceSummary(
            ScanId: scanId,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            OverallReadinessScore: Readiness(assessments),
            ByFramework: byFramework,
            Controls: assessments,
            Limitation: DescribeLimitation(nothingFound != AssuranceStatuses.NotAssessed, outcomes));
    }

    public static FindingFacts FactsOf(FindingRecord finding) =>
        FindingFacts.From(finding.DataClasses, finding.Exposures, finding.ShadowSignals, finding.PspfLevel);

    /// <summary>
    /// What it means when no finding bears on a control. Only a scan that saw every source supports
    /// "compliant", because a source it could not read might hold a problem.
    /// </summary>
    public static string WhenNothingFound(string? scanId, int assetsInspected, IReadOnlyList<ScanSourceOutcome>? outcomes) =>
        scanId is null || assetsInspected == 0 ? AssuranceStatuses.NotAssessed
        : outcomes?.Any(static o => SourceCoverageStatuses.IsUnresolved(o.Status)) == true ? AssuranceStatuses.Unverified
        : AssuranceStatuses.Compliant;

    /// <summary>What open findings say about one control. A prompt to check never reads as a failure.</summary>
    public static string StatusOf(ComplianceControlDefinition control, IReadOnlyList<FindingRecord> open, string nothingFound)
    {
        if (open.Count == 0) return nothingFound;
        return !control.NeedsJudgement && open.Any(static f => f.Severity is Severities.Critical or Severities.High)
            ? AssuranceStatuses.NonCompliant
            : AssuranceStatuses.Attention;
    }

    private static int Readiness(IReadOnlyCollection<ComplianceControlAssessment> controls) =>
        controls.Count == 0
            ? 0
            : (int)(controls.Sum(static c => c.Status == AssuranceStatuses.Compliant ? 100.0 : c.Status == AssuranceStatuses.Attention ? 50.0 : 0.0) / controls.Count);

    private static string? DescribeLimitation(bool assessed, IReadOnlyList<ScanSourceOutcome>? outcomes)
    {
        if (!assessed) return "No scan has inspected any data yet, so controls have not been assessed.";
        var unobserved = outcomes?.Where(static o => SourceCoverageStatuses.IsUnresolved(o.Status)).Select(static o => o.SourceName).ToList() ?? [];
        return unobserved.Count == 0
            ? null
            : $"{Words.Count(unobserved.Count, "source has", "sources have")} not been fully checked ({string.Join(", ", unobserved)}). Controls that depend on them are not verified.";
    }

    public static ComplianceSummary FilterByFramework(ComplianceSummary summary, string? framework)
    {
        if (string.IsNullOrWhiteSpace(framework))
        {
            return summary;
        }

        var matchedKey = summary.ByFramework.Keys.FirstOrDefault(
            k => k.Equals(framework.Trim(), StringComparison.OrdinalIgnoreCase));
        if (matchedKey is null)
        {
            var known = ComplianceCatalogue.FrameworkLabels.Keys.FirstOrDefault(k => k.Equals(framework.Trim(), StringComparison.OrdinalIgnoreCase));
            throw new ArgumentException(known is not null
                ? $"Framework '{known}' is not among those chosen in this workspace's policy."
                : $"Unknown framework '{framework}'. Choose from {string.Join(", ", ComplianceCatalogue.FrameworkLabels.Keys)}.");
        }

        var filteredControls = summary.Controls.Where(c => c.Framework == matchedKey).ToList();
        var stats = summary.ByFramework[matchedKey];
        var filteredMap = new Dictionary<string, FrameworkReadinessStats>(StringComparer.Ordinal)
        {
            [matchedKey] = stats,
        };

        return new ComplianceSummary(
            ScanId: summary.ScanId,
            GeneratedAt: summary.GeneratedAt,
            OverallReadinessScore: stats.ReadinessPercent,
            ByFramework: filteredMap,
            Controls: filteredControls,
            Limitation: summary.Limitation);
    }
}
