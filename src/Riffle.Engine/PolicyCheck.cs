using System.Text.RegularExpressions;
using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Finds what is wrong with a policy, and tidies one that is right. The console, the API and the command
/// line all use it, so a policy that passes a check can be saved. Nothing is quietly changed or dropped.
/// </summary>
public static class PolicyCheck
{
    private const int LongestPattern = 256;
    private const int LongestReason = 300;

    public static List<string> Problems(WorkspaceScanPolicy policy)
    {
        var problems = new List<string>();
        void When(bool wrong, string problem)
        {
            if (wrong) problems.Add(problem);
        }

        void Within(string setting, int value, int lowest, int highest) => When(value < lowest || value > highest, $"'{setting}' must be from {lowest} to {highest}.");
        void AtMost(string setting, int? count, int most) => When(count > most, $"'{setting}' can hold at most {most} entries.");

        if (Text(policy.AlertWebhookUrl) is { } address && WebhookAlertDispatcher.SettingProblem(address) is { } why) problems.Add(why);
        When(!AlertFormats.IsKnown(Text(policy.AlertFormat)?.ToLowerInvariant()), $"Alerts cannot be sent as '{policy.AlertFormat}'. Use riffle, slack or teams.");
        When(Text(policy.AlertSecretEnvVar) is { } variable && !WebhookAlertDispatcher.IsValidEnvVarName(variable), "'alertSecretEnvVar' must be the name of an environment variable, not the secret itself. It was not saved.");
        When(Severities.Rank(policy.AlertMinSeverity) == 0, $"'{policy.AlertMinSeverity}' is not a severity. Use critical, high, medium or low.");

        AtMost("customRules", policy.CustomRules?.Count, 50);
        foreach (var rule in policy.CustomRules ?? [])
        {
            var name = Text(rule.Name) ?? Text(rule.Id) ?? "with no name";
            When(Text(rule.Id) is null, $"The rule {name} needs an 'id'.");
            When(Severities.Rank(rule.Severity) == 0, $"'{rule.Severity}' is not a severity, so the rule {name} cannot use it. Use critical, high, medium or low.");
            if (Text(rule.Pattern) is null) problems.Add($"The rule {name} needs a pattern.");
            else if (rule.Pattern.Length > LongestPattern) problems.Add($"The pattern of the rule {name} is longer than {LongestPattern} characters.");
            else if (PatternProblem(rule.Pattern) is { } wrong) problems.Add($"The pattern of the rule {name} is not a valid regular expression. {wrong}");
        }

        foreach (var twice in (policy.CustomRules ?? []).GroupBy(static r => r.Id, StringComparer.Ordinal).Where(static g => g.Count() > 1)) problems.Add($"Two rules have the id '{twice.Key}'.");
        foreach (var unknown in (policy.DisabledRuleIds ?? []).Where(static id => Text(id) is not null && ClassifierRuleIds.Label(id.Trim()) == id.Trim())) problems.Add($"There is no kind of data '{unknown}' to switch off.");

        AtMost("excludePathPatterns", policy.ExcludePathPatterns?.Count, 100);
        AtMost("purviewLabelPspfMap", policy.PurviewLabelPspfMap?.Count, 100);
        foreach (var (label, level) in policy.PurviewLabelPspfMap ?? [])
        {
            When(Text(label) is not { Length: <= 128 }, "A Purview label must have a name of up to 128 characters.");
            When(PspfLevels.TryParseExact(level) is null, $"'{level}' is not a PSPF level, so the label '{label}' cannot mean it. Use OFFICIAL, OFFICIAL: Sensitive, PROTECTED, SECRET or TOP SECRET.");
        }

        AtMost("suppressions", policy.Suppressions?.Count, 100);
        foreach (var rule in policy.Suppressions ?? [])
        {
            When(Text(rule.PathPattern) is not { Length: <= LongestPattern }, $"An ignore rule needs a path of up to {LongestPattern} characters.");
            When(Text(rule.Reason) is not { Length: <= LongestReason }, $"The ignore rule for '{rule.PathPattern}' needs a reason of up to {LongestReason} characters.");
            When(Text(rule.ExpiresAt) is { } date && !DateTimeOffset.TryParse(date, out _), $"'{rule.ExpiresAt}' is not a date Riffle can read. Use one like 2027-06-30.");
        }

        var times = policy.SlaPolicy ?? FindingSlaPolicy.Default();
        Within("slaPolicy.criticalDays", times.CriticalDays, 1, 365);
        Within("slaPolicy.highDays", times.HighDays, 1, 365);
        Within("slaPolicy.mediumDays", times.MediumDays, 1, 730);
        Within("slaPolicy.lowDays", times.LowDays, 1, 1095);
        Within("staleThresholdDays", policy.StaleThresholdDays, 14, 3650);
        Within("minFindingRiskScore", policy.MinFindingRiskScore, 0, 100);
        Within("retainLastNScans", policy.RetainLastNScans, 5, 500);

        if (policy.Schedule is { } schedule && ScanTimes.Problem(schedule) is { } late) problems.Add(late);
        AtMost("allowedRegions", policy.AllowedRegions?.Count, 50);
        var frameworks = (policy.Frameworks ?? []).Where(static f => !ComplianceCatalogue.FrameworkLabels.ContainsKey(f)).ToList();
        When(frameworks.Count > 0, $"There is no framework {string.Join(" or ", frameworks)}. Choose from {string.Join(", ", ComplianceCatalogue.FrameworkLabels.Keys)}.");
        return problems;
    }

    /// <summary>Things that are allowed, and may not be meant.</summary>
    public static List<string> Notes(WorkspaceScanPolicy policy) =>
        (policy.Suppressions ?? []).Where(static r => DateTimeOffset.TryParse(r.ExpiresAt, out var end) && end < DateTimeOffset.UtcNow)
            .Select(static r => $"The ignore rule for '{r.PathPattern}' ended on {Words.Day(r.ExpiresAt)}, so it does nothing.").ToList();

    /// <summary>The policy as it is stored, or an error that lists everything wrong with it.</summary>
    public static WorkspaceScanPolicy Tidy(WorkspaceScanPolicy policy)
    {
        if (Problems(policy) is { Count: > 0 } problems) throw new ArgumentException(string.Join(" ", problems));
        return policy with
        {
            CustomRules = [.. policy.CustomRules ?? []],
            DisabledRuleIds = Each(policy.DisabledRuleIds, StringComparer.Ordinal),
            ExcludePathPatterns = Each(policy.ExcludePathPatterns, StringComparer.Ordinal),
            UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
            AlertWebhookUrl = Text(policy.AlertWebhookUrl),
            AlertMinSeverity = policy.AlertMinSeverity.ToLowerInvariant(),
            AlertSecretEnvVar = Text(policy.AlertSecretEnvVar),
            AlertFormat = Text(policy.AlertFormat)?.ToLowerInvariant() is { } format and not AlertFormats.Riffle ? format : null,
            PurviewLabelPspfMap = policy.PurviewLabelPspfMap is { Count: > 0 } labels
                ? labels.ToDictionary(static l => l.Key.Trim(), static l => PspfLevels.TryParseExact(l.Value)!, StringComparer.OrdinalIgnoreCase)
                : null,
            Suppressions = (policy.Suppressions ?? []).Select(static rule => new SuppressionRule(
                Id: Cut(Text(rule.Id) ?? $"sup-{Guid.NewGuid().ToString("N")[..8]}", 64),
                PathPattern: rule.PathPattern.Trim(),
                RuleId: Text(rule.RuleId) is { } id && id != "*" ? id : null,
                Reason: rule.Reason.Trim(),
                CreatedBy: Cut(Text(rule.CreatedBy) ?? "operator", 96),
                ExpiresAt: Text(rule.ExpiresAt) is { } date ? DateTimeOffset.Parse(date).ToUniversalTime().ToString("O") : null,
                AssetId: Text(rule.AssetId))).ToList(),
            SlaPolicy = policy.SlaPolicy ?? FindingSlaPolicy.Default(),
            AllowedRegions = policy.AllowedRegions is { Count: > 0 } ? Each(policy.AllowedRegions, StringComparer.OrdinalIgnoreCase) : null,
            Frameworks = policy.Frameworks is { Count: > 0 } ? Each(policy.Frameworks, StringComparer.Ordinal) : null,
            Schedule = policy.Schedule is { } schedule ? ScanTimes.Tidy(schedule) : null,
        };
    }

    private static string? PatternProblem(string pattern)
    {
        try
        {
            _ = new Regex(pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
            return null;
        }
        catch (ArgumentException ex)
        {
            return ex.Message;
        }
    }

    private static List<string> Each(IEnumerable<string>? items, StringComparer comparer) =>
        (items ?? []).Where(static i => !string.IsNullOrWhiteSpace(i)).Select(static i => i.Trim()).Distinct(comparer).ToList();

    private static string? Text(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string Cut(string value, int length) => value.Length <= length ? value : value[..length];
}
