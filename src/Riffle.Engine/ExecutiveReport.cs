using System.Globalization;
using System.Text;
using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Core.Security;
using Riffle.Engine.Remediation;

namespace Riffle.Engine;

/// <summary>
/// The report for executives and assessors: one HTML file that opens anywhere, prints cleanly and
/// loads nothing from the internet. Identifiers and secrets appear only in masked form.
/// </summary>
public static class ExecutiveReport
{
    private const int FindingsShown = 60;
    private const int RowsShown = 25;

    /// <param name="onlyShows">What the report was limited to, such as "critical findings". Null for the whole workspace.</param>
    public static string Build(
        string organisationName,
        ScanRecord? latestScan,
        IReadOnlyList<ScannedAssetRecord> assets,
        IReadOnlyList<FindingRecord> findings,
        ComplianceSummary compliance,
        BlastRadiusGraph graph,
        AuditLogResponse? audit = null,
        ScanDiffReport? scanDiff = null,
        DuplicateClustersResponse? duplicateClusters = null,
        EntitlementMatrixExport? entitlements = null,
        FindingSlaSummary? slaSummary = null,
        IReadOnlyList<SuppressionRule>? activeSuppressions = null,
        NdbTriageReport? ndbTriage = null,
        LabellingAuditResponse? labellingAudit = null,
        IrapReadinessReport? irapReadiness = null,
        DataResidencyAuditResponse? residencyAudit = null,
        string? onlyShows = null)
    {
        var page = new Page();
        var active = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).OrderByDescending(static f => f.RiskScore).ToList();
        var accepted = findings.Where(static f => f.Status == FindingStatuses.AcceptedRisk).ToList();

        page.Raw($"""
            <header>
              {Logo}
              <h1>Data security report</h1>
              <dl class="facts">
                <div><dt>Organisation</dt><dd>{Cell.Escape(organisationName)}</dd></div>
                <div><dt>Last scan</dt><dd>{Cell.Escape(latestScan is null ? "None has finished" : Words.Moment(latestScan.CompletedAt ?? latestScan.StartedAt))}</dd></div>
                <div><dt>Report made</dt><dd>{Words.Moment(DateTimeOffset.UtcNow.ToString("O"))}</dd></div>
                <div><dt>Shows</dt><dd>{Cell.Escape(onlyShows ?? "The whole workspace")}</dd></div>
              </dl>
            </header>
            """);

        foreach (var caution in EvidenceExporter.Cautions(latestScan)) page.Note("caution", $"<strong>Read this first.</strong> {Cell.Escape(caution)}");
        if (compliance.Limitation is not null) page.Note("caution", Cell.Escape(compliance.Limitation));

        var issues = compliance.Controls.Count(static c => c.Status == AssuranceStatuses.NonCompliant);
        page.Figures(
            ("Posture score", $"{latestScan?.PostureScore ?? RiskScorer.ComputePostureScore(findings, assets.Count)}", "of 100, higher is better"),
            ("Critical findings", Number(active.Count(static f => f.Severity == Severities.Critical)), $"and {Number(active.Count(static f => f.Severity == Severities.High))} high"),
            ("Sensitive items", Number(assets.Count(static a => a.IsSensitive)), $"of {Words.Count(assets.Count, "item")}"),
            ("Shadow data", Number(assets.Count(static a => a.IsShadowData)), "out of place"),
            ("Controls with issues", Number(issues), $"of {compliance.Controls.Count}"));

        Summary(page, assets, active, latestScan);
        Coverage(page, latestScan);
        Holdings(page, assets);
        Changes(page, scanDiff);
        Findings(page, active, findings.Count);
        Fixes(page, active);
        if (ndbTriage is not null) Breach(page, ndbTriage);
        Access(page, graph, entitlements);
        if (duplicateClusters is { Clusters.Count: > 0 }) Copies(page, duplicateClusters);
        if (residencyAudit is not null) Locations(page, residencyAudit);
        if (labellingAudit is not null) Labels(page, labellingAudit);
        Controls(page, compliance);
        if (slaSummary is not null) Timeliness(page, slaSummary);
        Exceptions(page, accepted, activeSuppressions);
        if (irapReadiness is not null) Irap(page, irapReadiness);

        page.Section("How this report was made");
        page.Text("Riffle runs on your own server, only reads your sources, and stores matches in masked form. This file loads nothing from the internet.");
        if (audit is not null)
        {
            page.Text(AuditState(audit));
        }

        page.Text("It supports a compliance decision and does not make one.");
        return page.Finish();
    }

    /// <summary>What was found, the worst of it and what to do first, for someone who reads no further.</summary>
    private static void Summary(Page page, IReadOnlyList<ScannedAssetRecord> assets, List<FindingRecord> active, ScanRecord? scan)
    {
        if (assets.Count == 0) return;
        page.Section("Summary");
        var found = Overview(assets, scan);
        if (active.Count == 0)
        {
            page.Lead($"{found} No finding is open.");
            return;
        }

        var worst = active[0];
        var severity = active.Max(static f => Severities.Rank(f.Severity));
        var first = active.Count(f => Severities.Rank(f.Severity) == severity);
        var name = active.First(f => Severities.Rank(f.Severity) == severity).Severity;
        page.Lead($"{found} The riskiest is {worst.Title}, in {worst.RepositoryName}.");
        page.Lead($"Start with the {Words.Count(first, $"{name} finding")}. Fixing {(first == 1 ? "it" : "them")} would raise the posture score from {scan?.PostureScore ?? RiskScorer.ComputePostureScore(active, assets.Count)} to {RiskScorer.ScoreWithoutWorst(active, assets.Count)}.");
    }

    internal static string Overview(IReadOnlyList<ScannedAssetRecord> assets, ScanRecord? scan) =>
        $"Riffle checked {Words.Count(assets.Count, "item")} in {Words.Count(scan?.SourceOutcomes?.Count ?? 0, "source")}. {Words.Count(assets.Count(static a => a.IsSensitive), "item holds", "items hold")} sensitive data, and {Number(assets.Count(static a => a.IsExposed))} of those can be reached by too many people.";

    internal static string AuditState(AuditLogResponse audit) => audit.ChainVerified
        ? $"The audit log is intact. Each of its {Words.Count(audit.TotalEvents, "entry", "entries")} is linked to the one before, and none has been changed."
        : $"Warning: the audit log has been changed or is damaged. It holds {Words.Count(audit.TotalEvents, "entry", "entries")}.";

    internal static (string Tone, string Text) BreachTier(string tier) => tier switch
    {
        "likely-eligible" => ("bad", "Indicators of an eligible data breach"),
        "expedited-assessment" => ("warn", "Prompt s.26WH assessment needed"),
        "containment-monitoring" => ("warn", "Personal information held, not exposed"),
        AssuranceStatuses.NotAssessed => ("none", "Not assessed"),
        AssuranceStatuses.Unverified => ("warn", "Not verified"),
        _ => ("good", "No breach indicators found"),
    };

    internal static string Reach(IdentityReachSummary who) =>
        who.Anonymous ? "Anyone" : who.External ? "Outside the organisation" : who.BroadScope ? "Large group" : "Named access";

    internal static string WhereHeld(DataResidencyAuditResponse residency) =>
        $"{Words.Count(residency.SensitiveAssets, "sensitive item")}: {Number(residency.SovereignSensitiveAssets)} in approved regions, {Number(residency.OffshoreSensitiveAssets)} outside them, and {Number(residency.UnknownLocationSensitiveAssets)} where the location is not known.";

    private static void Coverage(Page page, ScanRecord? scan)
    {
        page.Section("What was checked");
        if (scan?.SourceOutcomes is not { Count: > 0 } outcomes)
        {
            page.Text(scan is null ? "No scan has finished." : "Coverage was not recorded for this scan.");
            return;
        }

        var missed = outcomes.Count(static o => SourceCoverageStatuses.IsUnresolved(o.Status));
        page.Text(missed == 0
            ? "Every source was fully checked the last time it was scanned."
            : $"{missed} of {Words.Count(outcomes.Count, "source")} could not be fully checked. Findings there are as last seen, and controls that rely on them are not verified.");
        if (scan.AssetsNotInspected > 0) page.Text($"{Words.Count(scan.AssetsNotInspected, "item")} could not be inspected: images, scans without text, files that need a password, or formats Riffle does not read.");
        if (scan.AssetsPartlyInspected > 0) page.Text($"{Words.Count(scan.AssetsPartlyInspected, "item")} {(scan.AssetsPartlyInspected == 1 ? "was" : "were")} checked in part, because of their length or something in them that could not be read.");
        page.Table(["Source", "Result", "#Checked", "#Unreadable", "#As last seen", "What was missed"], outcomes.Select(static o =>
        {
            var limits = o.Gaps.Select(static g => g.Count > 1 ? $"{g.Detail} ({g.Count} times)" : g.Detail).ToList();
            if (o.ErrorMessage is not null) limits.Insert(0, o.ErrorMessage);
            if (o.AssetsCarriedForward > 0 && o.SnapshotCollectedAt is not null) limits.Add($"Last seen {Words.Moment(o.SnapshotCollectedAt)}");
            return new Cell[]
            {
                o.SourceName,
                o.Status switch
                {
                    SourceCoverageStatuses.Complete => "Fully checked",
                    SourceCoverageStatuses.Partial => Cell.Tag("warn", "Partly checked"),
                    SourceCoverageStatuses.Failed => Cell.Tag("bad", "Not checked"),
                    SourceCoverageStatuses.NeverObserved => Cell.Tag("warn", "Never scanned"),
                    _ => "Checked in an earlier scan",
                },
                o.AssetsObserved, o.AssetsUnreadable, o.AssetsCarriedForward, limits.Count == 0 ? "Nothing" : Cell.Lines(limits),
            };
        }));
    }

    /// <summary>What the organisation holds, by kind. It is the first thing anyone asks, and the start of an information asset register.</summary>
    private static void Holdings(Page page, IReadOnlyList<ScannedAssetRecord> assets)
    {
        var kinds = assets
            .SelectMany(static a => a.Classification.CountsByRule.Where(static c => c.Key != ClassifierRuleIds.PspfMarking).Select(c => (Kind: c.Key, Values: (long)c.Value, Item: a)))
            .GroupBy(static x => x.Kind, StringComparer.Ordinal)
            .Select(static g => (Kind: g.Key, Items: g.Count(), Values: g.Sum(static x => x.Values), Public: g.Count(static x => x.Item.AnonymousReachable), Outside: g.Count(static x => x.Item.AnonymousReachable || x.Item.ExternalReachable)))
            .OrderBy(static k => k.Kind is ClassifierRuleIds.AuAbn or ClassifierRuleIds.AuAcn) // Public information.
            .ThenByDescending(static k => k.Outside).ThenByDescending(static k => k.Items).ThenBy(static k => ClassifierRuleIds.Label(k.Kind), StringComparer.Ordinal)
            .ToList();
        if (kinds.Count == 0) return;

        page.Section("What was found");
        var partly = assets.Count(static a => a.IsSensitive && a.InspectionStatus == InspectionStatuses.PartlyInspected);
        page.Text($"Each different value is counted once in every item that holds it.{(partly > 0 ? $" {Words.Count(partly, "of these items was", "of these items were")} only read in part, so there may be more." : string.Empty)}");
        page.Table(["Kind of data", "#Items", "#Values", "#Items anyone can open", "#Items people outside can open"], kinds.Select(static k => new Cell[]
        {
            Cell.Strong(ClassifierRuleIds.Label(k.Kind)), k.Items, new Cell(Number(k.Values)), k.Public, k.Outside,
        }));
    }

    private static void Changes(Page page, ScanDiffReport? diff)
    {
        if (string.IsNullOrWhiteSpace(diff?.PreviousScanId)) return;
        page.Section("What changed since the scan before");
        page.Text($"{(diff.PostureScoreDelta == 0 ? "The score is unchanged." : $"The score went from {diff.PreviousPostureScore} to {diff.CurrentPostureScore}.")} " +
                  $"{Words.Count(diff.NewSensitiveAssets.Count, "new sensitive item")}, {Number(diff.RemovedSensitiveAssets.Count)} no longer present, and {Words.Count(diff.ExposureChanges.Count, "change")} in who can reach an item.");
    }

    private static void Controls(Page page, ComplianceSummary compliance)
    {
        page.Section("Australian obligations");
        page.Text("Findings matched to the obligations they bear on. \"No issues found\" means the scan found nothing that bears on it.");
        var names = ComplianceCatalogue.Frameworks.ToDictionary(static f => f.Id, static f => f.Label, StringComparer.Ordinal);
        foreach (var framework in compliance.Controls.GroupBy(static c => c.Framework))
        {
            page.Heading(names.GetValueOrDefault(framework.Key, framework.Key));
            page.Table(["Control", "What it asks for", "Result", "#Findings", "#Items"], framework.Select(static c => new Cell[]
            {
                Cell.Strong(c.ControlId), c.Title, Assurance(c.Status), c.FindingCount, c.AffectedAssetCount,
            }), "same");
        }
    }

    private static void Findings(Page page, List<FindingRecord> active, int total)
    {
        page.Section("Findings that need action");
        page.Text(active.Count == 0
            ? total == 0 ? "There are none." : "Nothing is open."
            : active.Count > FindingsShown ? $"The {FindingsShown} riskiest of {Number(active.Count)}. Export the findings as CSV for the rest." : $"{Words.Count(active.Count, "finding")}, riskiest first. Samples are masked.");
        page.Table(["Severity", "#Risk", "Finding", "Where it is", "Sample", "Controls"], active.Take(FindingsShown).Select(static f => new Cell[]
        {
            Severity(f.Severity), f.RiskScore,
            new Cell($"<strong>{Cell.Escape(f.Title)}</strong><br />{Cell.Escape(Kinds(f.DataClasses, f.DataCounts))}{(f.PspfLevel is null ? string.Empty : $"<br />{Marking(f.PspfLevel).Html}")}"),
            Cell.Lines([f.RepositoryName, Breakable(f.AssetPath)]),
            Samples(f),
            string.Join(", ", f.ComplianceControls.Take(4).Select(static c => c.ControlId)) + (f.ComplianceControls.Count > 4 ? $" and {f.ComplianceControls.Count - 4} more" : string.Empty),
        }), "findings");
    }

    private static Cell Samples(FindingRecord finding)
    {
        var values = finding.MaskedSamples.Where(static s => s.RuleId != ClassifierRuleIds.PspfMarking).Select(static s => s.MaskedValue).Distinct().ToList();
        var shown = values.Where(static v => !v.StartsWith("[REDACTED", StringComparison.Ordinal)).Take(3).ToList();
        return shown.Count > 0 ? Cell.Code(shown) : values.Count > 0 ? "Hidden" : string.Empty;
    }

    private static void Fixes(Page page, List<FindingRecord> active)
    {
        var urgent = active.Where(static f => f.Severity is Severities.Critical or Severities.High).Take(5).ToList();
        if (urgent.Count == 0) return;
        page.Section("How to fix the most urgent findings");
        foreach (var finding in urgent)
        {
            page.Heading(finding.Title);
            foreach (var step in RemediationPlaybookBuilder.Build(finding).Commands.Take(4))
            {
                page.Raw($"<div class=\"step\"><p><strong>{Cell.Escape(step.Title)}</strong> ({Cell.Escape(step.Platform)})</p>");
                page.Raw(step.Language == RemediationLanguages.Words ? $"<p class=\"lines\">{Cell.Escape(step.Command)}</p>" : $"<pre>{Cell.Escape(step.Command)}</pre>");
                if (!string.IsNullOrWhiteSpace(step.Notes)) page.Raw($"<p>{Cell.Escape(step.Notes)}</p>");
                page.Raw("</div>");
            }
        }
    }

    private static void Breach(Page page, NdbTriageReport report)
    {
        page.Section("Could this be a notifiable data breach?");
        var (tone, tier) = BreachTier(report.RiskTier);
        page.Raw($"<p>{Cell.Tag(tone, tier).Html}</p>");
        page.Text(report.AssessmentSummary);
        page.Text($"{Words.Count(report.ExposedPersonalInfoAssets, "item")} with exposed personal information, and an estimated {Words.Count(report.EstimatedAffectedRecords, "record")}. An assessment has to be finished within {report.StatutoryAssessmentWindowDays} days (Privacy Act, s.26WH).");
        page.Table(["What to do", "Privacy Act", "Status"], report.StatutoryChecklist.Select(static i => new Cell[]
        {
            i.Action, i.StatutoryReference,
            i.Status switch
            {
                "action-required" => Cell.Tag("bad", "Action required"),
                "standby" => Cell.Tag("none", "If needed"),
                AssuranceStatuses.Unverified => Cell.Tag("warn", "Not verified"),
                AssuranceStatuses.NotAssessed => Cell.Tag("none", "Not assessed"),
                _ => Cell.Tag("good", "Nothing found"),
            },
        }));
    }

    private static void Access(Page page, BlastRadiusGraph graph, EntitlementMatrixExport? entitlements)
    {
        page.Section("Who can reach sensitive data");
        if (graph.TopIdentities.Count == 0)
        {
            page.Text("No one was found with access to sensitive data.");
            return;
        }

        page.Table(["Who", "Kind", "#Sensitive items", "#Critical", "Highest marking", "Data"], graph.TopIdentities.Take(12).Select(static who => new Cell[]
        {
            Cell.Strong(who.DisplayName),
            who.Anonymous ? Cell.Tag("bad", Reach(who)) : who.External ? Cell.Tag("warn", Reach(who)) : Reach(who),
            who.ReachableSensitiveAssetCount, who.CriticalAssetCount, Marking(who.HighestPspfLevel), Kinds(who.DataClassesReachable),
        }));
        if (entitlements is not { Entitlements.Count: > 0 }) return;
        page.Heading("Access to review");
        page.Text(entitlements.TotalEntitlements > RowsShown ? $"The first {RowsShown} of {Words.Count(entitlements.TotalEntitlements, "way")} that someone can reach a sensitive item." : "Each way that someone can reach a sensitive item.");
        page.Table(["Who", "How they get in", "Item", "Marking"], entitlements.Entitlements.Take(RowsShown).Select(static row => new Cell[]
        {
            Cell.Strong(row.IdentityName), Via(row), Cell.Lines([row.AssetName, row.RepositoryName]), Marking(row.PspfLevel),
        }));
    }

    private static void Copies(Page page, DuplicateClustersResponse duplicates)
    {
        page.Section("Copies of sensitive files");
        page.Text($"{Words.Count(duplicates.TotalClusters, "file")} {(duplicates.TotalClusters == 1 ? "exists" : "exist")} in more than one place.");
        page.Table(["File", "#Copies", "#Highest risk", "Marking", "Where"], duplicates.Clusters.Take(15).Select(static c => new Cell[]
        {
            Cell.Strong(c.PrimaryAssetName), c.CopyCount, c.HighestRiskScore, Marking(c.HighestPspfLevel),
            Cell.Lines([.. c.Copies.Take(6).Select(static copy => $"{copy.RepositoryName}, {copy.Path}"), .. c.Copies.Count > 6 ? new[] { $"and {c.Copies.Count - 6} more" } : []]),
        }));
    }

    private static void Locations(Page page, DataResidencyAuditResponse residency)
    {
        page.Section("Where sensitive data is held");
        page.Text(WhereHeld(residency));
        page.Table(["Region", "Result", "#Items", "#Sensitive", "#Exposed"], residency.Regions.Select(static r => new Cell[]
        {
            Cell.Strong(r.Region == AssuranceStatuses.UnknownRegion ? "Not known" : Names.Place(r.Region)),
            r.IsSovereignAllowed ? Cell.Tag("good", "Approved") : r.Region == AssuranceStatuses.UnknownRegion ? Cell.Tag("warn", "Location not confirmed") : Cell.Tag("bad", "Outside the approved regions"),
            r.TotalAssets, r.SensitiveAssets, r.ExposedAssets,
        }));
        if (residency.OffshoreAssets.Count == 0) return;
        page.Heading("Items outside the approved regions");
        page.Table(["Item", "Region", "#Risk", "What to do"], residency.OffshoreAssets.Take(RowsShown).Select(static a => new Cell[]
        {
            Cell.Lines([a.AssetName, a.RepositoryName]), Names.Place(a.Region), a.RiskScore, a.MigrationGuidance,
        }));
    }

    private static void Labels(Page page, LabellingAuditResponse labels)
    {
        page.Section("Protective markings and sensitivity labels");
        page.Text($"Labels that match the content: {labels.AlignmentText}. {Words.Count(labels.UnlabelledCount, "item")} unlabelled, {Number(labels.UnderLabelledCount)} labelled too low, {Number(labels.OverLabelledCount)} labelled too high, and {Number(labels.NotInspectedCount)} that could not be read.");
        page.Table(["Item", "Label now", "Suggested label", "Result", "#Risk"], labels.MismatchedAssets.Take(RowsShown).Select(static a => new Cell[]
        {
            Cell.Lines([a.AssetName, a.RepositoryName]), a.CurrentDeclaredLabel ?? "None", Cell.Strong(a.RecommendedPurviewLabel),
            a.AlignmentStatus == "under-labelled" ? Cell.Tag("bad", "Labelled too low") : a.AlignmentStatus == "over-labelled" ? Cell.Tag("warn", "Labelled too high") : Cell.Tag("warn", Words.Sentence(a.AlignmentStatus)),
            a.RiskScore,
        }));
    }

    private static void Timeliness(Page page, FindingSlaSummary times)
    {
        page.Section("Time taken to fix findings");
        page.Table(["#Overdue", "#Critical overdue", "#High overdue", "#Due soon", "#On track", "Oldest open"],
            [[times.BreachedCount, times.BreachedCriticalCount, times.BreachedHighCount, times.DueSoonCount, times.OnTrackCount, Words.Count(times.OldestOpenDays, "day")]]);
        page.Text($"Your policy allows {times.Policy.CriticalDays} days for critical findings, {times.Policy.HighDays} for high, {times.Policy.MediumDays} for medium and {times.Policy.LowDays} for low.");
    }

    private static void Exceptions(Page page, List<FindingRecord> accepted, IReadOnlyList<SuppressionRule>? ignored)
    {
        page.Section("Accepted risks and ignored files");
        if (accepted.Count == 0 && ignored is not { Count: > 0 })
        {
            page.Text("There are none, so nothing has been left out of this report.");
            return;
        }

        page.Table(["Accepted risk", "Where it is", "Reason", "Until"], accepted.Take(RowsShown).Select(static f => new Cell[]
        {
            Cell.Strong(f.Title), Cell.Lines([f.RepositoryName, f.AssetPath]), f.Notes ?? "None given", f.AcceptedUntil is null ? "No end date" : Words.Day(f.AcceptedUntil),
        }));
        page.Table(["Ignored path", "Data", "Reason", "Until"], (ignored ?? []).Take(40).Select(static r => new Cell[]
        {
            Cell.Code([r.PathPattern]), string.IsNullOrWhiteSpace(r.RuleId) ? "All data" : ClassifierRuleIds.Label(r.RuleId), r.Reason, r.ExpiresAt is null ? "No end date" : Words.Day(r.ExpiresAt),
        }));
    }

    private static void Irap(Page page, IrapReadinessReport irap)
    {
        page.Section("Preparing for an IRAP assessment");
        page.Text($"Score {irap.OverallScore} of 100. {irap.PassedCount} passed, {irap.WarningCount} to check and {irap.FailedCount} failed. Only an IRAP assessor can assess a system.");
        page.Table(["Check", "Relates to", "Result", "Evidence"], irap.Checks.Select(static c => new Cell[]
        {
            Cell.Strong(c.Title), c.ControlReference, c.Status switch { "pass" => Cell.Tag("good", "Passed"), "warning" => Cell.Tag("warn", "Check"), _ => Cell.Tag("bad", "Failed") }, c.Evidence,
        }));
    }

    private static string Number(long value) => value.ToString("N0", CultureInfo.InvariantCulture);

    private static Cell Severity(string severity) => new($"<span class=\"sev {Cell.Escape(severity)}\">{Cell.Escape(Words.Sentence(severity))}</span>");

    private static Cell Marking(string? level) => level is null
        ? "None"
        : new Cell($"<span class=\"mark {level switch { PspfLevels.TopSecret => "ts", PspfLevels.Secret => "s", PspfLevels.Protected => "p", PspfLevels.OfficialSensitive => "os", _ => "o" }}\">{Cell.Escape(level)}</span>");

    private static Cell Assurance(string status) => status switch
    {
        AssuranceStatuses.Compliant => Cell.Tag("good", "No issues found"),
        AssuranceStatuses.NonCompliant => Cell.Tag("bad", "Issues found"),
        AssuranceStatuses.Attention => Cell.Tag("warn", "Needs attention"),
        AssuranceStatuses.Unverified => Cell.Tag("warn", "Not verified"),
        _ => Cell.Tag("none", "Not assessed"),
    };

    /// <summary>The way in, without the person's own name and with the mechanism in words.</summary>
    private static Cell Via(EntitlementMatrixRow row)
    {
        var hops = row.AccessPath.Split(" -> ").SkipWhile(hop => hop == row.IdentityName);
        return Cell.Lines(hops.Select(hop => hop.Replace(row.AccessMechanism, Names.Access(row.AccessMechanism), StringComparison.Ordinal)));
    }

    /// <summary>Lets a long path break after a slash or a hyphen, and not in the middle of a word.</summary>
    private static string Breakable(string path) => path.Replace("/", "/\u200b", StringComparison.Ordinal).Replace("_", "_\u200b", StringComparison.Ordinal);

    private static string Kinds(IReadOnlyList<string> rules, Dictionary<string, int>? counts = null) =>
        string.Join(", ", rules.Take(4).Select(r => r != ClassifierRuleIds.PspfMarking && counts?.GetValueOrDefault(r) is > 1 and var held ? $"{ClassifierRuleIds.Label(r)} ({Number(held)})" : ClassifierRuleIds.Label(r))) + (rules.Count > 4 ? $" and {rules.Count - 4} more" : string.Empty);

    /// <summary>What one table cell holds. Text is escaped unless a method here built the HTML.</summary>
    private readonly record struct Cell(string Html)
    {
        public static implicit operator Cell(string text) => new(Escape(text));

        public static implicit operator Cell(int number) => new(Number(number));

        public static string Escape(string? text) => SecurityHelpers.EscapeHtml(text ?? string.Empty);

        public static Cell Strong(string text) => new($"<strong>{Escape(text)}</strong>");

        public static Cell Tag(string tone, string text) => new($"<span class=\"tag {tone}\">{Escape(text)}</span>");

        public static Cell Lines(IEnumerable<string> lines) => new(string.Join("<br />", lines.Select(Escape)));

        public static Cell Code(IEnumerable<string> values) => new(string.Join("<br />", values.Select(static v => $"<code>{Escape(v)}</code>")));
    }

    /// <summary>Puts the page together, and numbers the sections so people can refer to them.</summary>
    private sealed class Page
    {
        private readonly StringBuilder _html = new(Head.Replace("FONT", Font.Value, StringComparison.Ordinal), 160 * 1024);
        private int _section;

        public void Raw(string html) => _html.Append(html).Append('\n');

        public void Section(string title) => Raw($"<h2>{++_section}. {Cell.Escape(title)}</h2>");

        public void Heading(string title) => Raw($"<h3>{Cell.Escape(title)}</h3>");

        public void Text(string text) => Raw($"<p>{Cell.Escape(text)}</p>");

        /// <summary>Larger text, for the summary.</summary>
        public void Lead(string text) => Raw($"<p class=\"lead\">{Cell.Escape(text)}</p>");

        public void Note(string kind, string html) => Raw($"<p class=\"note {kind}\">{html}</p>");

        public void Figures(params (string Label, string Value, string Detail)[] figures) =>
            Raw($"<dl class=\"figures\">{string.Concat(figures.Select(static f => $"<div><dt>{Cell.Escape(f.Label)}</dt><dd class=\"value\">{Cell.Escape(f.Value)}</dd><dd>{Cell.Escape(f.Detail)}</dd></div>"))}</dl>");

        /// <summary>Adds a table unless it would be empty. A heading that starts with # is for a column of numbers.</summary>
        public void Table(string[] headings, IEnumerable<Cell[]> rows, string kind = "")
        {
            var body = rows.ToList();
            if (body.Count == 0) return;
            string Class(int column) => headings[column].StartsWith('#') ? " class=\"number\"" : string.Empty;
            Raw($"<table class=\"{kind}\"><thead><tr>{string.Concat(headings.Select((h, i) => $"<th{Class(i)}>{Cell.Escape(h.TrimStart('#'))}</th>"))}</tr></thead><tbody>");
            foreach (var row in body) Raw($"<tr>{string.Concat(row.Select((cell, i) => $"<td{Class(i)}>{cell.Html}</td>"))}</tr>");
            Raw("</tbody></table>");
        }

        public string Finish()
        {
            Raw("<footer>Made with Riffle</footer></main></body></html>");
            return _html.ToString();
        }
    }

    /// <summary>The typeface, carried in the file so that the report looks the same everywhere and loads nothing.</summary>
    private static readonly Lazy<string> Font = new(static () =>
    {
        using var stream = typeof(ExecutiveReport).Assembly.GetManifestResourceStream("ibm-plex-sans.woff2") ?? throw new InvalidOperationException("The report font is missing from this build.");
        using var bytes = new MemoryStream();
        stream.CopyTo(bytes);
        return Convert.ToBase64String(bytes.ToArray());
    });

    private const string Logo = """
        <svg class="logo" viewBox="0 0 107 32" role="img" aria-label="Riffle"><path fill="#0b4a54" d="M4 3.5H18.5A8 8 0 0 1 26.44 10.5H4zM4 12.5H26.44A8 8 0 0 1 18.5 19.5H4zM4 21.5H11V28.5H4z"/><path fill="#17a2a6" d="M14.6 21.5H22L27.6 28.5H20.2z"/><path fill="#13262b" d="M44.65 18.15V25.1H41.11V6.9H49.41Q51.08 6.9 52.28 7.6Q53.49 8.3 54.15 9.57Q54.81 10.83 54.81 12.56Q54.81 14.42 53.96 15.8Q53.12 17.17 51.42 17.75L55.14 25.1H51.19L47.83 18.15ZM44.65 15.16H49.03Q49.69 15.16 50.16 14.93Q50.62 14.7 50.88 14.25Q51.13 13.81 51.13 13.17V11.97Q51.13 11.32 50.88 10.88Q50.62 10.45 50.16 10.22Q49.69 9.98 49.03 9.98H44.65ZM59.83 9.61Q58.78 9.61 58.3 9.11Q57.82 8.62 57.82 7.87V7.36Q57.82 6.6 58.3 6.11Q58.78 5.63 59.83 5.63Q60.89 5.63 61.37 6.11Q61.85 6.6 61.85 7.36V7.87Q61.85 8.62 61.37 9.11Q60.89 9.61 59.83 9.61ZM58.11 25.1V11.47H61.55V25.1ZM65.9 25.1V14.19H63.91V11.47H65.9V9.59Q65.9 7.75 66.88 6.78Q67.86 5.8 69.73 5.8H72.12V8.53H69.34V11.47H72.12V14.19H69.34V25.1ZM74.93 25.1V14.19H72.94V11.47H74.93V9.59Q74.93 7.75 75.91 6.78Q76.89 5.8 78.75 5.8H81.15V8.53H78.37V11.47H81.15V14.19H78.37V25.1ZM88.49 25.1H86.72Q84.95 25.1 84.11 24.22Q83.27 23.34 83.27 21.72V5.8H86.71V22.38H88.49ZM96.39 25.41Q94.37 25.41 92.92 24.54Q91.48 23.67 90.71 22.06Q89.95 20.45 89.95 18.27Q89.95 16.12 90.69 14.52Q91.44 12.92 92.85 12.04Q94.27 11.15 96.27 11.15Q98.43 11.15 99.8 12.1Q101.18 13.05 101.84 14.61Q102.51 16.18 102.51 18.04V19.15H93.51V19.46Q93.51 20.91 94.33 21.79Q95.14 22.67 96.76 22.67Q98 22.67 98.79 22.15Q99.58 21.63 100.21 20.87L102.03 22.95Q101.18 24.07 99.73 24.74Q98.28 25.41 96.39 25.41ZM96.33 13.74Q95.47 13.74 94.84 14.13Q94.2 14.52 93.86 15.22Q93.51 15.91 93.51 16.85V17.05H98.93V16.8Q98.93 15.88 98.64 15.2Q98.34 14.51 97.76 14.12Q97.18 13.74 96.33 13.74Z"/></svg>
        """;

    private const string Head = """
        <!DOCTYPE html>
        <html lang="en-AU">
        <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>Data security report | Riffle</title>
        <style>
        @font-face { font-family: "Plex Sans"; font-weight: 100 700; src: url(data:font/woff2;base64,FONT) format("woff2"); }
        :root { color-scheme: light; --ink: #17262b; --ink-2: #3c4d53; --muted: #55676d; --rule: #d9e0e2; --sunken: #f1f5f5; --accent: #0b5c68; }
        * { box-sizing: border-box; }
        body { margin: 0; background: #fff; color: var(--ink); font: 13px/1.5 "Plex Sans", "Segoe UI", "Helvetica Neue", Arial, sans-serif; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        main { max-width: 1080px; margin: 0 auto; padding: 40px 32px; }
        .logo { height: 30px; display: block; }
        h1 { margin: 36px 0 20px; font-size: 32px; line-height: 1.15; font-weight: 600; letter-spacing: -0.015em; }
        h2 { margin: 44px 0 8px; padding-top: 14px; border-top: 2px solid var(--ink); font-size: 18px; font-weight: 600; break-after: avoid; }
        h3 { margin: 22px 0 6px; font-size: 14px; font-weight: 600; break-after: avoid; overflow-wrap: anywhere; }
        p { margin: 6px 0; max-width: 76ch; }
        .lead { font-size: 15px; }
        dl, dd { margin: 0; }
        dt { color: var(--muted); font-size: 12px; }
        .facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px 24px; padding: 14px 0; border-block: 1px solid var(--rule); }
        .facts dd { font-weight: 600; }
        .figures { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); margin: 24px 0 0; border: 1px solid var(--rule); border-radius: 4px; }
        .figures > div { padding: 14px 16px; border-right: 1px solid var(--rule); }
        .figures > div:last-child { border-right: 0; }
        .figures dd { color: var(--muted); font-size: 12px; }
        .figures .value { color: var(--ink); font-size: 28px; line-height: 1.25; font-weight: 600; font-variant-numeric: tabular-nums; }
        .note { max-width: none; margin: 16px 0 0; padding: 10px 14px; border: 1px solid #e8cf86; border-radius: 4px; background: #fdf7e4; color: #5c4510; }
        table { width: 100%; margin: 12px 0 4px; border-collapse: collapse; font-size: 12px; font-variant-numeric: tabular-nums; }
        .same, .findings { table-layout: fixed; } .findings th:nth-child(1) { width: 9%; } .findings th:nth-child(2) { width: 6%; } .findings th:nth-child(4) { width: 26%; } .findings th:nth-child(5) { width: 15%; } .findings th:nth-child(6) { width: 16%; }
        .findings td { overflow-wrap: break-word; }
        .same th:nth-child(1) { width: 19%; } .same th:nth-child(3) { width: 16%; } .same th:nth-child(n+4) { width: 10%; }
        thead { display: table-header-group; }
        tr { break-inside: avoid; }
        th { padding: 6px 12px 6px 0; border-bottom: 1px solid var(--ink-2); color: var(--muted); font-weight: 500; text-align: left; vertical-align: bottom; }
        td { padding: 7px 12px 7px 0; border-bottom: 1px solid var(--rule); vertical-align: top; overflow-wrap: anywhere; }
        td strong { font-weight: 600; }
        th.number, td.number { text-align: right; white-space: nowrap; padding-right: 20px; }
        .tag, .mark { display: inline-block; padding: 1px 6px; border-radius: 2px; font-size: 11px; font-weight: 500; white-space: nowrap; }
        .tag.good { background: #e6f5ec; color: #17603b; } .tag.warn { background: #fcf3d6; color: #6b4e0c; } .tag.bad { background: #fdeceb; color: #a31c14; } .tag.none { background: var(--sunken); color: var(--ink-2); }
        .mark { font-weight: 600; } .mark.ts { background: #b8261c; color: #fff; } .mark.s { background: #f5a99f; } .mark.p { background: #1c51a6; color: #fff; } .mark.os { background: #f5dc4e; } .mark.o { background: #d7dcde; }
        .sev { font-weight: 600; white-space: nowrap; } .sev::before { content: ""; display: inline-block; width: 8px; height: 8px; margin-right: 6px; border-radius: 1px; background: #9aa8ac; }
        .sev.critical::before { background: #d0281d; } .sev.high::before { background: #e8791f; } .sev.medium::before { background: #e3b43a; }
        code, pre { font: 11px/1.5 "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
        pre { margin: 6px 0; padding: 10px 12px; border: 1px solid var(--rule); border-radius: 4px; background: var(--sunken); white-space: pre-wrap; overflow-wrap: anywhere; }
        .step { margin: 10px 0 14px; } .lines { white-space: pre-line; }
        footer { margin-top: 48px; padding-top: 12px; border-top: 1px solid var(--rule); color: var(--muted); font-size: 12px; }
        @media (max-width: 700px) { main { padding: 24px 16px; } table { display: block; overflow-x: auto; } }
        @page { size: A4; margin: 16mm 14mm; }
        @media print { main { max-width: none; padding: 0; } body { font-size: 11px; } table { font-size: 10px; } }
        </style>
        </head>
        <body>
        <main>
        """;
}
