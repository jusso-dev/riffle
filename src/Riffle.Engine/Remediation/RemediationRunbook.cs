using Riffle.Core;
using Riffle.Core.Models;

namespace Riffle.Engine.Remediation;

/// <summary>Turns the suggestions for many findings into one fix list, or one finding into a ticket.</summary>
public static class RemediationRunbook
{
    public static RemediationPlanResponse BuildConsolidatedPlan(
        string workspaceId,
        string organisationName,
        string? scanId,
        IReadOnlyList<FindingRecord> findings,
        string? severityFilter = null,
        string? connectorFilter = null)
    {
        IEnumerable<FindingRecord> open = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview);
        if (!string.IsNullOrWhiteSpace(severityFilter))
        {
            open = open.Where(f => f.Severity.Equals(severityFilter.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(connectorFilter))
        {
            open = open.Where(f => f.ConnectorType.Equals(connectorFilter.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        var openList = open.ToList();
        var grouped = new Dictionary<string, (
            string Connector,
            string Repo,
            string Platform,
            string Title,
            string Command,
            string Notes,
            string Language,
            string? Warning,
            string HighestSev,
            int PeakScore,
            HashSet<string> FindingIds,
            HashSet<string> Assets,
            HashSet<string> Controls)>(StringComparer.Ordinal);

        foreach (var f in openList)
        {
            var pb = RemediationPlaybookBuilder.Build(f);
            foreach (var cmd in pb.Commands)
            {
                var key = $"{f.ConnectorType}|{f.RepositoryName}|{cmd.Platform}|{cmd.Title}|{cmd.Command}";
                if (!grouped.TryGetValue(key, out var acc))
                {
                    acc = (
                        f.ConnectorType,
                        f.RepositoryName,
                        cmd.Platform,
                        cmd.Title,
                        cmd.Command,
                        cmd.Notes,
                        cmd.Language,
                        cmd.Warning,
                        f.Severity,
                        f.RiskScore,
                        new HashSet<string>(StringComparer.Ordinal),
                        new HashSet<string>(StringComparer.Ordinal),
                        new HashSet<string>(StringComparer.Ordinal));
                }
                else
                {
                    if (Severities.Rank(f.Severity) > Severities.Rank(acc.HighestSev))
                    {
                        acc.HighestSev = f.Severity;
                    }

                    if (f.RiskScore > acc.PeakScore)
                    {
                        acc.PeakScore = f.RiskScore;
                    }
                }

                acc.FindingIds.Add(f.Id);
                acc.Assets.Add(f.AssetPath);
                foreach (var c in f.ComplianceControls)
                {
                    acc.Controls.Add($"{c.Framework}:{c.ControlId}");
                }

                grouped[key] = acc;
            }
        }

        var ordered = grouped.Values
            .OrderByDescending(static a => a.PeakScore)
            .ThenByDescending(static a => Severities.Rank(a.HighestSev))
            .ThenByDescending(static a => a.FindingIds.Count)
            .ThenBy(static a => a.Repo, StringComparer.Ordinal)
            .Select((a, idx) => new RemediationPlanAction(
                Priority: idx + 1,
                ConnectorType: a.Connector,
                RepositoryName: a.Repo,
                Platform: a.Platform,
                Title: a.Title,
                Command: a.Command,
                Notes: a.Notes,
                HighestSeverity: a.HighestSev,
                PeakRiskScore: a.PeakScore,
                AffectedFindingsCount: a.FindingIds.Count,
                AffectedAssets: a.Assets.OrderBy(static x => x, StringComparer.Ordinal).Take(25).ToList(),
                ComplianceControls: a.Controls.OrderBy(static x => x, StringComparer.Ordinal).ToList(),
                Language: a.Language,
                Warning: a.Warning))
            .ToList();

        return new RemediationPlanResponse(
            SchemaVersion: "riffle.remediation-plan.v1",
            WorkspaceId: workspaceId,
            OrganisationName: organisationName,
            ScanId: scanId,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalOpenFindings: openList.Count,
            UniqueActionsCount: ordered.Count,
            Actions: ordered);
    }

    public static string RenderPlanMarkdown(RemediationPlanResponse plan)
    {
        var sb = new System.Text.StringBuilder(4096);
        sb.AppendLine("# Fix list");
        sb.AppendLine();
        sb.AppendLine($"{ShellText.Printable(plan.OrganisationName)}, workspace {ShellText.MarkdownCode(plan.WorkspaceId)}, {plan.GeneratedAt}");
        sb.AppendLine();
        sb.AppendLine($"{plan.TotalOpenFindings} open findings, {plan.UniqueActionsCount} actions, most urgent first. Riffle has changed nothing. Have someone who knows the system check each step before running it.");
        sb.AppendLine();
        if (plan.Actions.Count == 0)
        {
            sb.AppendLine("Nothing needs fixing.");
            return sb.ToString();
        }

        foreach (var act in plan.Actions)
        {
            sb.AppendLine($"## {act.Priority}. {act.Title}");
            sb.AppendLine();
            sb.AppendLine($"- Where: {ShellText.MarkdownCode(act.RepositoryName)} ({act.Platform})");
            sb.AppendLine($"- Severity: {act.HighestSeverity}, risk {act.PeakRiskScore} of 100");
            sb.AppendLine($"- Findings: {act.AffectedFindingsCount}");
            sb.AppendLine($"- Items: {string.Join(", ", act.AffectedAssets.Select(ShellText.MarkdownCode))}");
            if (act.ComplianceControls.Count > 0) sb.AppendLine($"- Controls: {string.Join(", ", act.ComplianceControls.Select(static c => c[(c.IndexOf(':') + 1)..]))}");
            sb.AppendLine();
            if (act.Language == RemediationLanguages.Words)
            {
                sb.AppendLine(act.Command);
            }
            else
            {
                if (act.Warning is not null)
                {
                    sb.AppendLine($"**Warning:** {act.Warning}");
                    sb.AppendLine();
                }

                sb.AppendLine($"```{act.Language}");
                sb.AppendLine(act.Command);
                sb.AppendLine("```");
            }

            if (!string.IsNullOrWhiteSpace(act.Notes))
            {
                sb.AppendLine();
                sb.AppendLine(act.Notes);
            }

            sb.AppendLine();
        }

        return sb.ToString();
    }

    /// <summary>
    /// Generates a anonymous ITSM remediation ticket payload draft (Jira, ServiceNow, or Generic)
    /// containing only masked sample references, compliance obligations, SLA due date, and human-reviewed commands.
    /// </summary>
    public static FindingTicketDraftResponse BuildTicketDraft(
        FindingRecord finding,
        string workspaceId,
        WorkspaceScanPolicy policy,
        string format = "jira")
    {
        var normFormat = (format ?? "jira").Trim().ToLowerInvariant();
        if (normFormat is not ("jira" or "servicenow" or "generic"))
        {
            throw new ArgumentException($"There is no ticket format '{format}'. Use jira, servicenow or generic.", nameof(format));
        }

        var sla = policy.SlaPolicy ?? FindingSlaPolicy.Default();
        var slaDays = sla.DaysFor(finding.Severity);

        string? dueDate = null;
        if (DateTimeOffset.TryParse(finding.FirstSeenAt, out var firstSeen))
        {
            dueDate = firstSeen.AddDays(slaDays).UtcDateTime.ToString("yyyy-MM-dd");
        }

        var priority = finding.Severity switch
        {
            Severities.Critical => normFormat == "servicenow" ? "1 - Critical" : "Highest",
            Severities.High => normFormat == "servicenow" ? "2 - High" : "High",
            Severities.Medium => normFormat == "servicenow" ? "3 - Moderate" : "Medium",
            _ => normFormat == "servicenow" ? "4 - Low" : "Low",
        };

        var controls = finding.ComplianceControls
            .Select(static c => c.ControlId)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(static c => c, StringComparer.Ordinal)
            .ToList();

        var labels = new List<string>
        {
            "riffle",
            $"severity-{finding.Severity}",
            $"connector-{finding.ConnectorType}",
        };
        if (finding.PspfLevel is not null)
        {
            labels.Add("pspf-" + finding.PspfLevel.ToLowerInvariant().Replace(':', '-').Replace(' ', '-'));
        }

        foreach (var ctrl in controls.Take(6))
        {
            labels.Add(ctrl.ToLowerInvariant());
        }

        var playbook = RemediationPlaybookBuilder.Build(finding);
        var summary = $"{Words.Sentence(finding.Severity)}: {finding.Title}";

        var desc = new System.Text.StringBuilder(2048);
        desc.AppendLine(finding.Summary);
        desc.AppendLine();
        desc.AppendLine($"Where: {finding.RepositoryName}, {finding.AssetPath}");
        desc.AppendLine($"Address: {finding.CanonicalUri}");
        desc.AppendLine($"Severity: {finding.Severity}, risk {finding.RiskScore} of 100");
        if (dueDate is not null) desc.AppendLine($"Fix by: {Words.Day(dueDate)}, which is {Words.Count(slaDays, "day")} after it was first seen");
        if (finding.PspfLevel is not null) desc.AppendLine($"Protective marking: {finding.PspfLevel}");
        desc.AppendLine($"It holds: {string.Join(", ", finding.DataClasses.Select(ClassifierRuleIds.Label))}");
        if (finding.Exposures.Count > 0) desc.AppendLine($"How it is exposed: {Names.Join(finding.Exposures.Select(Names.Exposure))}");
        if (controls.Count > 0) desc.AppendLine($"Obligations: {string.Join(", ", controls)}");
        desc.AppendLine($"In Riffle: finding {finding.Id}, workspace {workspaceId}");
        desc.AppendLine();

        if (finding.FoundIn is { Count: > 0 } parts)
        {
            const int Most = 10;
            desc.AppendLine("Where in the file:");
            foreach (var part in parts.Take(Most))
            {
                desc.AppendLine($"- {part.Name}: {string.Join(", ", part.Counts.Select(static c => c.Value > 1 ? $"{ClassifierRuleIds.Label(c.Key)} ({c.Value:N0})" : ClassifierRuleIds.Label(c.Key)))}");
            }

            if (finding.FoundInCount > Most) desc.AppendLine($"- And {finding.FoundInCount - Math.Min(Most, parts.Count):N0} more");
            desc.AppendLine();
        }

        if (finding.MaskedSamples.Count > 0)
        {
            desc.AppendLine("Samples, with the values masked:");
            foreach (var sample in finding.MaskedSamples.Take(5)) desc.AppendLine($"- {ClassifierRuleIds.Label(sample.RuleId)}: {sample.MaskedValue}");
            desc.AppendLine();
        }

        if (playbook.Commands.Count > 0)
        {
            desc.AppendLine("How to fix it (check each step before running it):");
            foreach (var cmd in playbook.Commands.Take(6))
            {
                desc.AppendLine($"* {cmd.Title} ({cmd.Platform})");
                desc.AppendLine(cmd.Command);
                if (!string.IsNullOrWhiteSpace(cmd.Notes)) desc.AppendLine(cmd.Notes);
                desc.AppendLine();
            }
        }

        var platformFields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (normFormat == "jira")
        {
            platformFields["projectKey"] = "SECOPS";
            platformFields["issuetype"] = "Security Finding";
            platformFields["priority"] = priority;
            platformFields["summary"] = summary;
            if (dueDate is not null) platformFields["duedate"] = dueDate;
        }
        else if (normFormat == "servicenow")
        {
            var impact = finding.Severity == Severities.Critical ? "1" : finding.Severity == Severities.High ? "2" : "3";
            platformFields["table"] = "incident";
            platformFields["impact"] = impact;
            platformFields["urgency"] = impact;
            platformFields["category"] = "Security";
            platformFields["subcategory"] = "Data Exposure";
            platformFields["short_description"] = summary;
            if (dueDate is not null) platformFields["due_date"] = dueDate;
        }
        else
        {
            platformFields["title"] = summary;
            platformFields["riskScore"] = finding.RiskScore.ToString();
            platformFields["connectorType"] = finding.ConnectorType;
            platformFields["repositoryName"] = finding.RepositoryName;
            platformFields["canonicalUri"] = finding.CanonicalUri;
            if (dueDate is not null) platformFields["slaDueDate"] = dueDate;
        }

        return new FindingTicketDraftResponse(
            SchemaVersion: "riffle.itsm-ticket-draft.v1",
            Format: normFormat,
            FindingId: finding.Id,
            WorkspaceId: workspaceId,
            Priority: priority,
            Severity: finding.Severity,
            Summary: summary,
            Description: desc.ToString().TrimEnd(),
            SlaDueDate: dueDate,
            Labels: labels,
            ComplianceControls: controls,
            PlatformFields: platformFields);
    }
}
