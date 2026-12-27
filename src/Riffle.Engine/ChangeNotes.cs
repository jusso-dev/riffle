using System.Text.Json;
using Riffle.Core;
using Riffle.Core.Models;
using Riffle.Core.Serialization;

namespace Riffle.Engine;

/// <summary>Says what somebody changed, for the audit log. A count of rules would not show which one was switched off.</summary>
internal static class ChangeNotes
{
    private const int Longest = 2_000;

    public static string Policy(WorkspaceScanPolicy before, WorkspaceScanPolicy after)
    {
        var notes = new List<string>();
        Compare(before.DisabledRuleIds, after.DisabledRuleIds, static id => id, static id => $"switched off {Data(id)}", static id => $"switched on {Data(id)}");
        Compare(before.CustomRules, after.CustomRules, static r => r.Id, static r => $"added the rule \"{r.Name}\"", static r => $"removed the rule \"{r.Name}\"", static r => $"changed the rule \"{r.Name}\"");
        Compare(before.ExcludePathPatterns, after.ExcludePathPatterns, static p => p, static p => $"skip {p}", static p => $"stopped skipping {p}");
        Compare(before.Suppressions, after.Suppressions, static r => r.Id, static r => $"ignore {Rule(r)}", static r => $"stopped ignoring {r.PathPattern}", static r => $"now ignore {Rule(r)}");
        Compare(before.PurviewLabelPspfMap, after.PurviewLabelPspfMap, static m => m.Key, static m => $"the label \"{m.Key}\" means {m.Value}", static m => $"the label \"{m.Key}\" has no set meaning", static m => $"the label \"{m.Key}\" now means {m.Value}");
        Compare(before.AllowedRegions, after.AllowedRegions, static r => r, static r => $"approved the region {Names.Place(r)}", static r => $"no longer approve the region {Names.Place(r)}");
        Compare(before.Frameworks, after.Frameworks, static f => f, static f => $"show {f}", static f => $"hide {f}");

        var (was, now) = (before.SlaPolicy ?? FindingSlaPolicy.Default(), after.SlaPolicy ?? FindingSlaPolicy.Default());
        Number("days to fix a critical finding", was.CriticalDays, now.CriticalDays);
        Number("days to fix a high finding", was.HighDays, now.HighDays);
        Number("days to fix a medium finding", was.MediumDays, now.MediumDays);
        Number("days to fix a low finding", was.LowDays, now.LowDays);
        Number("days until data counts as old", before.StaleThresholdDays, after.StaleThresholdDays);
        Number("lowest risk score that opens a finding", before.MinFindingRiskScore, after.MinFindingRiskScore);
        Number("scans to keep", before.RetainLastNScans, after.RetainLastNScans);

        var (then, next) = (before.Schedule is { } old ? ScanTimes.Describe(old) : null, after.Schedule is { } set ? ScanTimes.Describe(set) : null);
        if (then != next) notes.Add(next is null ? "stopped scanning on a schedule" : $"scan {next}");
        if (before.AlertWebhookUrl != after.AlertWebhookUrl) notes.Add(after.AlertWebhookUrl is null ? "stopped sending alerts" : $"send alerts to {Host(after.AlertWebhookUrl)}");
        if (before.AlertFormat != after.AlertFormat) notes.Add(after.AlertFormat switch { AlertFormats.Slack => "send alerts as Slack messages", AlertFormats.Teams => "send alerts as Microsoft Teams messages", _ => "send alerts as JSON" });
        if (before.AlertMinSeverity != after.AlertMinSeverity) notes.Add($"alert from {after.AlertMinSeverity} severity");
        if (before.AlertOnExposureDrift != after.AlertOnExposureDrift) notes.Add(after.AlertOnExposureDrift ? "alert when access to an item changes" : "no alert when access to an item changes");
        if (before.AlertSecretEnvVar != after.AlertSecretEnvVar) notes.Add(after.AlertSecretEnvVar is null ? "stopped signing alerts" : $"sign alerts with {after.AlertSecretEnvVar}");
        return notes.Count == 0 ? "Saved the policy with no changes." : $"Changed the policy: {Join(notes)}.";

        void Compare<T>(IEnumerable<T>? old, IEnumerable<T>? next, Func<T, string> key, Func<T, string> added, Func<T, string> removed, Func<T, string>? changed = null)
        {
            var had = (old ?? []).GroupBy(key).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
            var has = (next ?? []).GroupBy(key).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
            foreach (var (id, item) in has)
            {
                if (!had.TryGetValue(id, out var prior)) notes.Add(added(item));
                else if (changed is not null && !Equals(prior, item)) notes.Add(changed(item));
            }

            notes.AddRange(had.Where(h => !has.ContainsKey(h.Key)).Select(h => removed(h.Value)));
        }

        void Number(string what, int from, int to)
        {
            if (from != to) notes.Add($"{what} from {from} to {to}");
        }
    }

    /// <summary>Settings hold names of variables and never a secret, but their values can be long, so only what changed is named.</summary>
    public static string Source(DataSourceConfig before, DataSourceConfig after)
    {
        var notes = new List<string>();
        if (before.Name != after.Name) notes.Add($"name from '{before.Name}'");
        if (before.Enabled != after.Enabled) notes.Add(after.Enabled ? "switched on" : "switched off");
        var (was, now) = (Settings(before), Settings(after));
        var changed = was.Keys.Union(now.Keys).Where(k => was.GetValueOrDefault(k) != now.GetValueOrDefault(k)).Order(StringComparer.Ordinal).ToList();
        if (changed.Count > 0) notes.Add($"settings {string.Join(", ", changed)}");
        return notes.Count == 0 ? $"Saved '{after.Name}' with no changes." : $"Changed '{after.Name}': {Join(notes)}.";

        static Dictionary<string, string> Settings(DataSourceConfig source) =>
            JsonSerializer.SerializeToElement(source.Settings, RiffleJsonContext.Default.SourceSettings).EnumerateObject().ToDictionary(static p => p.Name, static p => p.Value.GetRawText(), StringComparer.Ordinal);
    }

    public static string Rule(SuppressionRule rule) =>
        $"{(rule.RuleId is null ? "all data" : Data(rule.RuleId))} in {rule.PathPattern} {(rule.ExpiresAt is null ? "with no end date" : $"until {Words.Day(rule.ExpiresAt)}")} ({rule.Reason})";

    private static string Data(string ruleId) => ClassifierRuleIds.Label(ruleId);

    private static string Host(string address) => WebhookAlertDispatcher.IsValidEnvVarName(address) ? $"the address in {address}" : Uri.TryCreate(address, UriKind.Absolute, out var uri) ? uri.Host : "a new address";

    private static string Join(List<string> notes)
    {
        var text = string.Join("; ", notes);
        if (text.Length <= Longest) return text;
        var kept = notes.TakeWhile((_, i) => notes.Take(i + 1).Sum(static n => n.Length + 2) < Longest).ToList();
        return $"{string.Join("; ", kept)}; and {Words.Count(notes.Count - kept.Count, "more change")}";
    }
}
