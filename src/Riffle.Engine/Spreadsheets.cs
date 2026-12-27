using System.Globalization;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Engine;

/// <summary>
/// CSV files for people to open in a spreadsheet, in the same words as the console. Programs should use
/// the JSON, which has the codes. Text that a spreadsheet would run as a formula is made harmless.
/// </summary>
public static class Spreadsheets
{
    public static string Findings(IReadOnlyList<FindingRecord> findings, FindingSlaPolicy times) => Table(findings,
        ("Severity", static f => Words.Sentence(f.Severity)),
        ("Risk", static f => f.RiskScore),
        ("Status", static f => Names.FindingStatus(f.Status)),
        ("What was found", static f => f.Title.Replace($" ({f.AssetName})", string.Empty, StringComparison.Ordinal)),
        ("Item", static f => f.AssetName),
        ("Where", static f => f.RepositoryName),
        ("Source", static f => Names.Connector(f.ConnectorType)),
        ("Path", static f => f.AssetPath),
        ("Kinds of data", static f => List(f.DataClasses, Names.Data)),
        ("Marking", static f => f.PspfLevel),
        ("Caveats", static f => List(f.Caveats)),
        ("How it is exposed", static f => List(f.Exposures, Names.Exposure)),
        ("Shadow data", static f => List(f.ShadowSignals, Names.Shadow)),
        ("Related controls", static f => List(f.ComplianceControls.Select(static c => c.ControlId))),
        ("Examples, mostly hidden", static f => List(f.MaskedSamples.Select(static s => $"{Names.Data(s.RuleId)} {(s.MaskedValue.StartsWith("[REDACTED", StringComparison.Ordinal) ? "(hidden)" : s.MaskedValue)}").Distinct())),
        ("Fix by (UTC)", f => ResultSearch.IsActive(f) ? ResultSearch.DueAt(f, times)?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null),
        ("Assigned to", static f => f.Assignee),
        ("Notes", static f => f.Notes),
        ("Accepted until (UTC)", static f => Words.Cell(f.AcceptedUntil)),
        ("First seen (UTC)", static f => Words.Cell(f.FirstSeenAt)),
        ("Last seen (UTC)", static f => Words.Cell(f.LastSeenAt)),
        ("Address", static f => f.CanonicalUri),
        ("Finding ID", static f => f.Id),
        ("How many of each", static f => HowMany(f.DataClasses, f.DataCounts)),
        ("Where in the file", static f => FoundIn(f.FoundIn, f.FoundInCount)));

    /// <summary>Every item, as an information asset register. What was not read is never called clean.</summary>
    public static string Items(IEnumerable<ScannedAssetRecord> items) => Table(
        items.OrderByDescending(static a => a.RiskScore).ThenBy(static a => a.RepositoryName, StringComparer.Ordinal).ThenBy(static a => a.Path, StringComparer.Ordinal),
        ("Item", static a => a.Name),
        ("Where", static a => a.RepositoryName),
        ("Source", static a => Names.Connector(a.ConnectorType)),
        ("Path", static a => a.Path),
        ("Sensitive", static a => a.IsSensitive ? "Yes" : a.InspectionStatus is InspectionStatuses.Unreadable or InspectionStatuses.NotInspected ? "Not known" : a.InspectionStatus == InspectionStatuses.PartlyInspected ? "Not in the part that was read" : "No"),
        ("Read", static a => a.InspectionStatus switch
        {
            InspectionStatuses.Unreadable => "Could not be read",
            InspectionStatuses.NotInspected => "Holds no text that can be read",
            InspectionStatuses.PartlyInspected => "In part",
            InspectionStatuses.CarriedForward => "Not in the latest scan",
            _ => "Yes",
        }),
        ("Kinds of data", static a => List(a.Classification.UniqueRuleIds, Names.Data)),
        ("Marking", static a => a.Classification.Pspf.HighestLevel),
        ("Caveats", static a => List(a.Classification.Pspf.Caveats)),
        ("Label", static a => a.DeclaredLabel),
        ("Risk", static a => a.RiskScore),
        ("Severity", static a => Words.Sentence(a.RiskSeverity)),
        ("How it is exposed", static a => List(a.Exposures.Select(static e => e.Type), Names.Exposure)),
        ("Shadow data", static a => List(a.ShadowSignals.Select(static s => s.Type), Names.Shadow)),

        // Access is only worked out for sensitive items, so nothing is said about the rest.
        ("People and groups with access", static a => a.IsSensitive ? a.ReachablePrincipalCount : null),
        ("Anyone can open it", static a => a.IsSensitive ? a.AnonymousReachable : null),
        ("Outsiders can open it", static a => a.IsSensitive ? a.ExternalReachable : null),
        ("Owner", static a => a.OwnerDisplayName),
        ("Held in", static a => Names.Place(a.Region)),
        ("File type", static a => a.Classification.FormatInspected),
        ("Size (bytes)", static a => a.SizeBytes),
        ("Changed (UTC)", static a => Words.Cell(a.LastModifiedAt)),
        ("Address", static a => a.CanonicalUri),
        ("Item ID", static a => a.Id),
        ("How many of each", static a => HowMany(a.Classification.UniqueRuleIds, a.Classification.CountsByRule)),
        ("Where in the file", static a => FoundIn(a.Classification.FoundIn, a.Classification.FoundInCount)));

    /// <summary>The parts of a file that hold something, such as "Sheet 'Pay'; Hidden sheet 'Old'". Empty when it is all in the main text.</summary>
    private static string FoundIn(IReadOnlyList<FilePart>? parts, int total) =>
        parts is null ? string.Empty : List(parts.Select(static p => p.Name).Concat(total > parts.Count ? [$"and {total - parts.Count:N0} more"] : []));

    /// <summary>Different values of each kind in one item, such as "Tax file number 4000". A marking is not counted.</summary>
    private static string HowMany(IReadOnlyList<string> kinds, Dictionary<string, int>? counts) =>
        List(kinds.Where(k => k != ClassifierRuleIds.PspfMarking && counts?.ContainsKey(k) == true).Select(k => $"{Names.Data(k)} {counts![k]}"));

    public static string Access(EntitlementMatrixExport access)
    {
        var table = Table(access.Entitlements,
            ("Who", static r => r.IdentityName),
            ("What they are", static r => Names.Person(r.IdentityType)),
            ("Anyone", static r => r.Anonymous),
            ("Outside the organisation", static r => r.External),
            ("How", static r => Names.Access(r.AccessMechanism)),
            ("Route", static r => r.AccessPath.Replace(r.AccessMechanism, Names.Access(r.AccessMechanism), StringComparison.Ordinal)),
            ("Item", static r => r.AssetName),
            ("Where", static r => r.RepositoryName),
            ("Source", static r => Names.Connector(r.ConnectorType)),
            ("Severity", static r => Words.Sentence(r.Severity)),
            ("Risk", static r => r.RiskScore),
            ("Marking", static r => r.PspfLevel),
            ("Kinds of data", static r => List(r.DataClasses, Names.Data)),
            ("Identity ID", static r => r.IdentityId),
            ("Item ID", static r => r.AssetId));
        return access.Truncated ? $"{table}\n\"This file stops at {access.Entitlements.Count:N0} of {access.TotalEntitlements:N0} rows. Choose a source, or outsiders only, to see others.\"" : table;
    }

    /// <summary>The audit log, with the exact time and hashes that show whether an entry was changed.</summary>
    public static string AuditLog(AuditLogResponse log) => Table(log.Events,
        ("When (UTC)", static e => Words.Cell(e.Timestamp)),
        ("Who", static e => e.Actor),
        ("What", static e => Names.AuditAction(e.Action)),
        ("Details", static e => e.Summary),
        ("Workspace", static e => e.WorkspaceId),
        ("Log intact", _ => log.ChainVerified),
        ("Exact time", static e => e.Timestamp),
        ("Action", static e => e.Action),
        ("About", static e => e.TargetId),
        ("Entry ID", static e => e.Id),
        ("Hash of the entry before", static e => e.PreviousHash),
        ("Hash", static e => e.EntryHash));

    public static string Controls(ComplianceSummary summary) => Table(
        summary.Controls.OrderBy(static c => c.Framework, StringComparer.Ordinal).ThenBy(static c => c.ControlId, StringComparer.Ordinal),
        ("Framework", c => summary.ByFramework.GetValueOrDefault(c.Framework)?.Label ?? c.Framework),
        ("Control", static c => c.ControlId),
        ("Section", static c => c.Section),
        ("Title", static c => c.Title),
        ("Result", static c => Names.Assurance(c.Status)),
        ("Open findings", static c => c.FindingCount),
        ("Items affected", static c => c.AffectedAssetCount),
        ("Highest severity", static c => c.HighestSeverity is { } severity ? Words.Sentence(severity) : null),
        ("Framework score (%)", c => summary.ByFramework.GetValueOrDefault(c.Framework)?.ReadinessPercent),
        ("What it asks for", static c => c.Obligation));

    /// <summary>Items whose label does not match what is in them.</summary>
    public static string Labels(LabellingAuditResponse audit) => Table(audit.MismatchedAssets,
        ("Item", static a => a.AssetName),
        ("Where", static a => a.RepositoryName),
        ("Source", static a => Names.Connector(a.ConnectorType)),
        ("Path", static a => a.AssetPath),
        ("Severity", static a => Words.Sentence(a.RiskSeverity)),
        ("Risk", static a => a.RiskScore),
        ("Problem", static a => Names.LabelProblem(a.AlignmentStatus)),
        ("Label now", static a => a.CurrentDeclaredLabel ?? "None"),
        ("Label it needs", static a => a.RecommendedPurviewLabel),
        ("Marking it needs", static a => a.RecommendedPspfLevel),
        ("Command to review and run", static a => a.RemediationCommand),
        ("Item ID", static a => a.AssetId));

    /// <summary>Sensitive items held outside the approved regions.</summary>
    public static string HeldOverseas(DataResidencyAuditResponse audit) => Table(audit.OffshoreAssets,
        ("Item", static a => a.AssetName),
        ("Where", static a => a.RepositoryName),
        ("Source", static a => Names.Connector(a.ConnectorType)),
        ("Path", static a => a.AssetPath),
        ("Held in", static a => Names.Place(a.Region)),
        ("Severity", static a => Words.Sentence(a.RiskSeverity)),
        ("Risk", static a => a.RiskScore),
        ("Marking", static a => a.HighestPspfLevel),
        ("Kinds of data", static a => List(a.DataClasses, Names.Data)),
        ("What to do", static a => a.MigrationGuidance),
        ("Item ID", static a => a.AssetId));

    /// <summary>What an exposure could mean for the people the data is about, for an assessment under Part IIIC of the Privacy Act.</summary>
    public static string BreachAssessment(NdbTriageReport report) => Table(report.ExposedIdentifiers,
        ("Kind of data", static i => Names.Data(i.RuleId)),
        ("Exposed items", static i => i.ExposedAssetCount),
        ("Matches in them", static i => i.TotalMatchHits),
        ("Open to anyone or to outsiders", static i => i.AnonymousOrPublicExposure),
        ("Held overseas", static i => i.OffshoreExposure),
        ("How it could cause serious harm", static i => i.SeriousHarmRationale),
        ("Assessment", _ => Names.BreachRisk(report.RiskTier)),
        ("Workspace", _ => report.WorkspaceId));

    public static string IrapChecks(IrapReadinessReport report) => Table(report.Checks,
        ("Check", static c => c.CheckId),
        ("Area", static c => c.Domain),
        ("Title", static c => c.Title),
        ("Result", static c => Words.Sentence(c.Status)),
        ("Evidence", static c => c.Evidence),
        ("What to do", static c => c.Recommendation),
        ("Control", static c => c.ControlReference),
        ("Weight", static c => c.Weight),
        ("Overall score (%)", _ => report.OverallScore),
        ("Overall", _ => Words.Sentence(report.ReadinessBand)),
        ("Workspace", _ => report.WorkspaceId));

    public static string Workspaces(FleetExecutiveSummaryResponse all) => Table(all.Workspaces,
        ("Workspace", static w => w.WorkspaceId),
        ("Posture score", static w => w.PostureScore),
        ("Sources", static w => w.SourcesConfigured),
        ("Items", static w => w.AssetsScanned),
        ("Sensitive items", static w => w.SensitiveAssets),
        ("Exposed items", static w => w.ExposedAssets),
        ("Open findings", static w => w.OpenFindings),
        ("Critical", static w => w.CriticalFindings),
        ("High", static w => w.HighFindings),
        ("Overdue", static w => w.BreachedSlaFindings),
        ("Breach assessment", static w => Names.BreachRisk(w.NdbRiskTier)),
        ("Audit log intact", static w => w.AuditChainVerified),
        ("Last scan (UTC)", static w => Words.Cell(w.LatestScanAt)));

    public static string WorkspacesIrap(FleetIrapSummaryResponse all) => Table(all.Workspaces,
        ("Workspace", static w => w.WorkspaceId),
        ("IRAP score (%)", static w => w.IrapScore),
        ("Overall", static w => Words.Sentence(w.ReadinessBand)),
        ("Passed", static w => w.PassedGates),
        ("Warnings", static w => w.WarningGates),
        ("Failed", static w => w.FailedGates),
        ("Labels that match (%)", static w => w.LabellingAlignmentPercent),
        ("Critical findings", static w => w.OpenCriticalFindings),
        ("High findings", static w => w.OpenHighFindings),
        ("Overdue", static w => w.BreachedSlaFindings),
        ("Last scan (UTC)", static w => Words.Cell(w.LatestScanAt)));

    public static string WorkspacesLocation(FleetResidencySummaryResponse all) => Table(all.Workspaces,
        ("Workspace", static w => w.WorkspaceId),
        ("Result", static w => Names.Assurance(w.ComplianceStatus)),
        ("Sensitive items in approved regions (%)", static w => w.SovereignResidencyPercent),
        ("Items", static w => w.TotalAssets),
        ("Sensitive items", static w => w.SensitiveAssets),
        ("In approved regions", static w => w.SovereignSensitiveAssets),
        ("Overseas", static w => w.OffshoreSensitiveAssets),
        ("Location not confirmed", static w => w.UnknownLocationSensitiveAssets),
        ("Overseas regions", static w => List(w.OffshoreRegions, Names.Place)),
        ("Approved regions", static w => List(w.AllowedRegions, Names.Place)),
        ("Last scan (UTC)", static w => Words.Cell(w.LatestScanAt)));

    private static string List(IEnumerable<string> values, Func<string, string>? name = null) => string.Join("; ", name is null ? values : values.Select(name));

    /// <summary>Excel only reads a name such as "Zoë" correctly when the file starts with this mark.</summary>
    private const char Utf8Mark = '\uFEFF';

    private static string Table<T>(IEnumerable<T> rows, params (string Heading, Func<T, object?> Value)[] columns) => Utf8Mark + SecurityHelpers.FormatCsv(
        [.. columns.Select(static c => c.Heading)],
        rows.Select(row => (IReadOnlyList<string?>)[.. columns.Select(c => c.Value(row) switch
        {
            null => string.Empty,
            true => "Yes",
            false => "No",
            IFormattable number => number.ToString(null, CultureInfo.InvariantCulture),
            var text => text.ToString(),
        })]));
}
