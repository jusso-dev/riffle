using Riffle.Core.Models;

namespace Riffle.Engine;

/// <param name="Status">One status, or "active" for those that still need something done.</param>
/// <param name="DueOnly">Only findings that are overdue or due soon, by the times the policy sets.</param>
public sealed record FindingQuery(
    string? Search = null, string? Severity = null, string? Status = null, string? ConnectorType = null, bool ShadowOnly = false, bool DueOnly = false,
    string SortBy = "riskScore", bool Ascending = false, int Offset = 0, int Limit = ResultSearch.UsualPage)
{
    public const string Active = "active";
}

/// <param name="OrUnread">With <paramref name="SensitiveOnly"/>, keeps items that could not be read, because they might be sensitive.</param>
public sealed record AssetQuery(
    string? Search = null, string? ConnectorType = null, bool SensitiveOnly = false, bool OrUnread = false, bool ShadowOnly = false, bool ExposedOnly = false,
    string SortBy = "riskScore", bool Ascending = false, int Offset = 0, int Limit = ResultSearch.UsualPage);

/// <param name="ExposedOnly">Only files with a copy that too many people can reach.</param>
public sealed record CopiesQuery(string? Search = null, string? ConnectorType = null, bool ExposedOnly = false, int Offset = 0, int Limit = ResultSearch.UsualPage);

/// <summary>Finds the findings and items a person asked for, one page at a time, so that no screen has to hold them all.</summary>
public static class ResultSearch
{
    public const int UsualPage = 100;
    public const int LargestPage = 1_000;

    /// <summary>How many copies of one file a list shows. A file can have thousands.</summary>
    public const int CopiesShown = 50;

    public static List<FindingRecord> Match(IReadOnlyList<FindingRecord> all, FindingQuery query, FindingSlaPolicy times, DateTimeOffset now)
    {
        var words = Words(query.Search);
        var soon = now.AddDays(FindingSlaPolicy.DueSoonDays);
        return Sort(all.Where(f =>
            Is(query.Severity, f.Severity) &&
            (query.Status == FindingQuery.Active ? IsActive(f) : Is(query.Status, f.Status)) &&
            Is(query.ConnectorType, f.ConnectorType) &&
            (!query.ShadowOnly || f.ShadowSignals.Count > 0) &&
            (!query.DueOnly || (IsActive(f) && DueAt(f, times) is { } due && due <= soon)) &&
            Mentions(words, [f.Title, f.AssetName, f.RepositoryName, f.AssetPath, f.PspfLevel, f.Assignee, .. f.DataClasses, .. f.DataClasses.Select(ClassifierRuleIds.Label), .. f.ComplianceControls.Select(static c => c.ControlId)])), query);
    }

    public static List<ScannedAssetRecord> Match(IReadOnlyList<ScannedAssetRecord> all, AssetQuery query)
    {
        var words = Words(query.Search);
        return Sort(all.Where(a =>
            Is(query.ConnectorType, a.ConnectorType) &&
            (!query.SensitiveOnly || a.IsSensitive || (query.OrUnread && a.InspectionStatus is InspectionStatuses.Unreadable or InspectionStatuses.NotInspected)) &&
            (!query.ShadowOnly || a.IsShadowData) &&
            (!query.ExposedOnly || a.IsExposed) &&
            Mentions(words, [a.Name, a.Path, a.RepositoryName, a.Classification.Pspf.HighestLevel, .. a.Exposures.Select(static e => e.Label), .. a.Classification.UniqueRuleIds, .. a.Classification.UniqueRuleIds.Select(ClassifierRuleIds.Label)])), query);
    }

    public static List<DuplicateClusterSummary> Match(IReadOnlyList<DuplicateClusterSummary> all, CopiesQuery query)
    {
        var words = Words(query.Search);
        return all.Where(c =>
            (string.IsNullOrWhiteSpace(query.ConnectorType) || c.ConnectorsInvolved.Contains(query.ConnectorType, StringComparer.OrdinalIgnoreCase)) &&
            (!query.ExposedOnly || c.Copies.Any(static copy => copy.Exposures.Count > 0)) &&
            Mentions(words, [c.HighestPspfLevel, .. c.DataClasses, .. c.DataClasses.Select(ClassifierRuleIds.Label), .. c.Copies.SelectMany(static copy => new[] { copy.Name, copy.RepositoryName, copy.Path })])).ToList();
    }

    /// <summary>The kinds of source there are results from, for a list to filter by.</summary>
    public static List<string> ConnectorTypes(IEnumerable<string> types) => types.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

    public static bool IsActive(FindingRecord finding) => finding.Status is FindingStatuses.Open or FindingStatuses.InReview;

    /// <summary>When the policy says a finding should be fixed by.</summary>
    public static DateTimeOffset? DueAt(FindingRecord finding, FindingSlaPolicy times) =>
        DateTimeOffset.TryParse(finding.FirstSeenAt, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var seen) ? seen.AddDays(times.DaysFor(finding.Severity)) : null;

    private static bool Is(string? wanted, string actual) => string.IsNullOrWhiteSpace(wanted) || actual.Equals(wanted, StringComparison.OrdinalIgnoreCase);

    private static string[] Words(string? search) => (search ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Every word has to appear, but they can be in different places, so "payroll tax" finds a tax file number in the payroll folder.</summary>
    private static bool Mentions(string[] words, ReadOnlySpan<string?> places)
    {
        foreach (var word in words)
        {
            var isFound = false;
            foreach (var place in places)
            {
                if (place?.Contains(word, StringComparison.OrdinalIgnoreCase) != true) continue;
                isFound = true;
                break;
            }

            if (!isFound) return false;
        }

        return true;
    }

    private static List<FindingRecord> Sort(IEnumerable<FindingRecord> found, FindingQuery query)
    {
        var byRisk = Order(found, static f => f.RiskScore, query.Ascending);
        return (query.SortBy.ToLowerInvariant() switch
        {
            "severity" => Order(found, static f => Severities.Rank(f.Severity), query.Ascending).ThenByDescending(static f => f.RiskScore),
            "lastseenat" => Order(found, static f => f.LastSeenAt, query.Ascending, StringComparer.Ordinal),
            "firstseenat" => Order(found, static f => f.FirstSeenAt, query.Ascending, StringComparer.Ordinal),
            "assetname" => Order(found, static f => f.AssetName, query.Ascending, StringComparer.OrdinalIgnoreCase),
            "repositoryname" => Order(found, static f => f.RepositoryName, query.Ascending, StringComparer.OrdinalIgnoreCase),
            _ => byRisk.ThenByDescending(static f => f.LastSeenAt, StringComparer.Ordinal),
        }).ThenBy(static f => f.AssetName, StringComparer.OrdinalIgnoreCase).ThenBy(static f => f.Id, StringComparer.Ordinal).ToList(); // Without a last word on the order, an item could be on two pages or on none.
    }

    private static List<ScannedAssetRecord> Sort(IEnumerable<ScannedAssetRecord> found, AssetQuery query) => (query.SortBy.ToLowerInvariant() switch
    {
        "sizebytes" => Order(found, static a => a.SizeBytes, query.Ascending),
        "lastmodifiedat" => Order(found, static a => a.LastModifiedAt, query.Ascending, StringComparer.Ordinal),
        "name" => Order(found, static a => a.Name, query.Ascending, StringComparer.OrdinalIgnoreCase),
        "repositoryname" => Order(found, static a => a.RepositoryName, query.Ascending, StringComparer.OrdinalIgnoreCase),
        _ => Order(found, static a => a.RiskScore, query.Ascending).ThenBy(static a => a.Name, StringComparer.OrdinalIgnoreCase),
    }).ThenBy(static a => a.Id, StringComparer.Ordinal).ToList();

    private static IOrderedEnumerable<T> Order<T, TKey>(IEnumerable<T> items, Func<T, TKey> key, bool ascending, IComparer<TKey>? comparer = null) =>
        ascending ? items.OrderBy(key, comparer) : items.OrderByDescending(key, comparer);
}
