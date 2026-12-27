using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Works out what the next scan would report under a different policy, from what the last scan
/// found. Files are not read again, so rules that look for something new cannot be counted.
/// </summary>
internal static class PolicyPreview
{
    private const int MaxExamples = 20;

    private enum Hidden { No, Path, Kind, Rule, Risk }

    public static PolicyDryRunResult Run(
        string workspaceId,
        string? scanId,
        WorkspaceScanPolicy candidate,
        WorkspaceScanPolicy current,
        IReadOnlyList<ScannedAssetRecord> assets,
        IReadOnlyList<FindingRecord> findings,
        DateTimeOffset now)
    {
        var rules = (candidate.Suppressions ?? []).Where(rule => !PolicyFilters.HasEnded(rule, now)).ToList();
        var disabled = candidate.DisabledRuleIds.ToHashSet(StringComparer.Ordinal);
        var assetsById = assets.DistinctBy(static a => a.Id, StringComparer.Ordinal).ToDictionary(static a => a.Id, StringComparer.Ordinal);
        var open = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();

        var projected = new List<FindingRecord>();
        var counts = new Dictionary<Hidden, int>();
        var examples = new List<PolicyDryRunAffectedFinding>();
        foreach (var finding in open)
        {
            // An item the last scan did not cover keeps its finding.
            if (!assetsById.TryGetValue(finding.AssetId, out var asset))
            {
                projected.Add(finding);
                continue;
            }

            var (next, hidden) = Apply(asset);
            if (next is not null)
            {
                projected.Add(finding with { Severity = next.Severity, RiskScore = next.RiskScore, Exposures = next.Exposures });
                continue;
            }

            counts[hidden] = counts.GetValueOrDefault(hidden) + 1;
            if (examples.Count < MaxExamples)
            {
                examples.Add(new PolicyDryRunAffectedFinding(finding.Id, finding.AssetName, finding.AssetPath, finding.Severity, finding.RiskScore, Explain(hidden, candidate)));
            }
        }

        // A finding someone has already ruled on stays closed. Any other would open.
        var settled = findings
            .Where(static f => f.Status is not (FindingStatuses.Remediated or FindingStatuses.Ignored))
            .Select(static f => f.AssetId)
            .ToHashSet(StringComparer.Ordinal);
        var added = assetsById.Values
            .Where(asset => !settled.Contains(asset.Id))
            .Select(asset => Apply(asset).Finding)
            .OfType<FindingRecord>()
            .ToList();
        projected.AddRange(added);

        return new PolicyDryRunResult(
            WorkspaceId: workspaceId,
            ScanId: scanId,
            CurrentOpenFindings: open.Count,
            ProjectedOpenFindings: projected.Count,
            SuppressedByPathExclusions: counts.GetValueOrDefault(Hidden.Path),
            SuppressedByTimeBoundRules: counts.GetValueOrDefault(Hidden.Rule),
            SuppressedByDisabledRules: counts.GetValueOrDefault(Hidden.Kind),
            FilteredByMinRiskScore: counts.GetValueOrDefault(Hidden.Risk),
            ProjectedSlaBreaches: RiffleEngine.ComputeSlaSummary(projected, candidate, now).BreachedCount,
            ProjectedOffshoreRegionFindings: projected.Count(static f => f.Exposures.Contains(ExposureAnalyser.OffshoreRegion)),
            SampleImpactedFindings: examples,
            NewFindings: added.Count,
            NeedsScan: LooksForSomethingNew(candidate, current));

        (FindingRecord? Finding, Hidden Hidden) Apply(ScannedAssetRecord asset)
        {
            var item = ItemRef.Of(asset);
            if (PolicyFilters.IsSkipped(item, candidate.ExcludePathPatterns)) return (null, Hidden.Path);

            var kept = PolicyFilters.WithoutDataKinds(asset.Classification, disabled);
            if (kept.Hits.Count == 0) return (null, Hidden.Kind);
            kept = PolicyFilters.WithoutIgnored(item, kept, rules, out _);
            if (kept.Hits.Count == 0) return (null, Hidden.Rule);

            var exposures = asset.Exposures.Where(static e => e.Type != ExposureAnalyser.OffshoreRegion).ToList();
            if (ExposureAnalyser.Offshore(asset.RepositoryName, asset.Region, candidate.AllowedRegions) is { } offshore) exposures.Add(offshore);
            var signals = asset.ShadowSignals.Where(static s => s.Type != ShadowDataDetector.StaleData).ToList();
            if (ShadowDataDetector.Stale(asset.LastModifiedAt, now, candidate.StaleThresholdDays) is { } stale) signals.Add(stale);

            var (score, severity) = RiskScorer.ScoreAsset(kept, exposures, signals);
            var finding = RiskScorer.BuildFindingForAsset(
                asset with { Classification = kept, Exposures = exposures, ShadowSignals = signals, RiskScore = score, RiskSeverity = severity },
                [],
                now.ToString("O"),
                candidate.Frameworks);
            return finding is null || finding.RiskScore < candidate.MinFindingRiskScore ? (null, Hidden.Risk) : (finding, Hidden.No);
        }
    }

    private static string Explain(Hidden hidden, WorkspaceScanPolicy policy) => hidden switch
    {
        Hidden.Path => "In a path that would be skipped",
        Hidden.Kind => "Holds only kinds of data that would be turned off",
        Hidden.Rule => "Covered by a rule for files to ignore",
        _ => $"Its risk would be below {policy.MinFindingRiskScore}",
    };

    /// <summary>What was hidden or not looked for until now is not in the last scan's results.</summary>
    private static bool LooksForSomethingNew(WorkspaceScanPolicy candidate, WorkspaceScanPolicy current) =>
        candidate.CustomRules.Except(current.CustomRules).Any() ||
        current.DisabledRuleIds.Except(candidate.DisabledRuleIds, StringComparer.Ordinal).Any() ||
        current.ExcludePathPatterns.Except(candidate.ExcludePathPatterns, StringComparer.Ordinal).Any() ||
        (current.Suppressions ?? []).Select(static r => r.Id).Except((candidate.Suppressions ?? []).Select(static r => r.Id), StringComparer.Ordinal).Any() ||
        !SameLabels(candidate.PurviewLabelPspfMap, current.PurviewLabelPspfMap);

    private static bool SameLabels(IReadOnlyDictionary<string, string>? a, IReadOnlyDictionary<string, string>? b) =>
        (a?.Count ?? 0) == (b?.Count ?? 0) && (a is null || a.All(pair => b!.TryGetValue(pair.Key, out var level) && level == pair.Value));
}
