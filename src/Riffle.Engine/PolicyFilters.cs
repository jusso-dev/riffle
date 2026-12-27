using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>What the policy needs to know about an item to decide whether it applies.</summary>
internal readonly record struct ItemRef(string Id, string Name, string Path, string CanonicalUri, string FullPath)
{
    public static ItemRef Of(DiscoveredAsset asset) => new(asset.Id, asset.Name, asset.Path, asset.CanonicalUri, $"{asset.RepositoryName}/{asset.Path}");

    public static ItemRef Of(ScannedAssetRecord asset) => new(asset.Id, asset.Name, asset.Path, asset.CanonicalUri, $"{asset.RepositoryName}/{asset.Path}");
}

/// <summary>
/// Applies the parts of a policy that hide things. A scan and the preview of a policy both use
/// these, so a preview says what the next scan will do.
/// </summary>
internal static class PolicyFilters
{
    /// <summary>True when the policy skips the item, so it is never read.</summary>
    public static bool IsSkipped(ItemRef item, IReadOnlyList<string> patterns) =>
        patterns.Any(pattern => MatchesPath(item, pattern));

    private static bool MatchesPath(ItemRef item, string pattern) =>
        WildcardMatch(item.Path, pattern) || WildcardMatch(item.Name, pattern) ||
        WildcardMatch(item.CanonicalUri, pattern) || WildcardMatch(item.FullPath, pattern);

    /// <summary>True when an ignore rule has passed its end date and no longer applies.</summary>
    public static bool HasEnded(SuppressionRule rule, DateTimeOffset now) =>
        !string.IsNullOrWhiteSpace(rule.ExpiresAt) && DateTimeOffset.TryParse(rule.ExpiresAt, out var end) && end <= now;

    /// <summary>Removes the matches that an ignore rule covers.</summary>
    public static ClassificationResult WithoutIgnored(
        ItemRef item,
        ClassificationResult original,
        IReadOnlyList<SuppressionRule> activeSuppressions,
        out int suppressedCount)
    {
        suppressedCount = 0;
        var suppressAll = false;
        HashSet<string>? suppressedRules = null;

        foreach (var rule in activeSuppressions)
        {
            var matched = rule.AssetId is not null ? rule.AssetId == item.Id : MatchesPath(item, rule.PathPattern);
            if (!matched) continue;

            if (string.IsNullOrWhiteSpace(rule.RuleId))
            {
                suppressAll = true;
                break;
            }

            suppressedRules ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            suppressedRules.Add(rule.RuleId);
        }

        if (suppressAll)
        {
            suppressedCount = original.Hits.Count;
            return original with
            {
                Hits = [],
                UniqueRuleIds = [],
                CountsByRule = new Dictionary<string, int>(StringComparer.Ordinal),
                HighestSeverity = null,
                Pspf = new PspfMarkingSummary(null, 0, [], [], []),
                FoundIn = null,
                FoundInCount = 0,
            };
        }

        if (suppressedRules is null || suppressedRules.Count == 0)
        {
            return original;
        }

        var filtered = WithoutDataKinds(original, suppressedRules);
        suppressedCount = Math.Max(0, original.Hits.Count - filtered.Hits.Count);
        return filtered;
    }

    /// <summary>Removes the matches of kinds of data that are turned off.</summary>
    public static ClassificationResult WithoutDataKinds(ClassificationResult original, HashSet<string> disabledRules)
    {
        var keptHits = original.Hits.Where(h => !disabledRules.Contains(h.RuleId)).ToList();
        string? highestSeverity = null;
        var highestRank = 0;
        foreach (var hit in keptHits)
        {
            var r = Severities.Rank(hit.Severity);
            if (r > highestRank)
            {
                highestRank = r;
                highestSeverity = hit.Severity;
            }
        }

        var kinds = keptHits.Select(static h => h.RuleId).ToHashSet(StringComparer.Ordinal);
        var pspf = disabledRules.Contains(ClassifierRuleIds.PspfMarking)
            ? new PspfMarkingSummary(null, 0, [], [], [])
            : original.Pspf;

        var parts = original.FoundIn?
            .Select(p => p with { Counts = p.Counts.Where(c => kinds.Contains(c.Key)).ToDictionary(StringComparer.Ordinal) })
            .Where(static p => p.Counts.Count > 0)
            .ToList();

        return original with
        {
            FoundIn = parts is { Count: > 0 } ? parts : null,
            FoundInCount = parts is { Count: > 0 } ? original.FoundInCount - (original.FoundIn!.Count - parts.Count) : 0,
            Hits = keptHits,
            UniqueRuleIds = original.UniqueRuleIds.Where(kinds.Contains).ToList(),
            CountsByRule = original.CountsByRule.Where(c => kinds.Contains(c.Key)).ToDictionary(StringComparer.Ordinal),
            HighestSeverity = highestSeverity,
            Pspf = pspf,
        };
    }

    /// <summary>Matches '*' and '?' in linear time, so no pattern can stall a scan.</summary>
    private static bool WildcardMatch(string input, string pattern)
    {
        int i = 0, p = 0, starIdx = -1, matchIdx = 0;
        while (i < input.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || char.ToLowerInvariant(pattern[p]) == char.ToLowerInvariant(input[i])))
            {
                i++;
                p++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                starIdx = p++;
                matchIdx = i;
            }
            else if (starIdx != -1)
            {
                p = starIdx + 1;
                i = ++matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }
}
