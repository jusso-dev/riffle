using System.Text.RegularExpressions;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

public sealed class ComplianceCatalogueTests
{
    private static HashSet<string> Match(string[] rules, string[]? exposures = null, string[]? shadow = null, string? marking = null, string[]? frameworks = null) =>
        ComplianceCatalogue.ControlsFor(FindingFacts.From(rules, exposures ?? [], shadow ?? [], marking), frameworks)
            .Select(static c => c.ControlId)
            .ToHashSet(StringComparer.Ordinal);

    [Fact]
    public void EveryControl_IsUniqueCitedAndReachable()
    {
        Assert.Equal(ComplianceCatalogue.Controls.Count, ComplianceCatalogue.Controls.Select(static c => c.ControlId).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(ComplianceCatalogue.Frameworks, static f =>
        {
            Assert.NotEmpty(f.Edition);
            Assert.StartsWith("https://", f.Source, StringComparison.Ordinal);
            Assert.Contains(ComplianceCatalogue.Controls, c => c.Framework == f.Id);
        });

        // A control that no finding can trigger would always read as "No issues found".
        var everything = Match(
            [ClassifierRuleIds.AuTfn, ClassifierRuleIds.AuIhi, ClassifierRuleIds.AuNdis, ClassifierRuleIds.AuStudentId, ClassifierRuleIds.AuPassport, ClassifierRuleIds.AuBsbAccount, ClassifierRuleIds.SecretAwsAccessKey, ClassifierRuleIds.SecretPemPrivateKey],
            ["public-bucket", "external-share", "overly-broad-group", "offshore-region", "unencrypted-storage", "open-network"],
            ["duplicate-sensitive-copy", "classification-mismatch", "unlabelled-high-sensitivity"],
            PspfLevels.Protected);
        Assert.Equal(ComplianceCatalogue.Controls.Select(static c => c.ControlId).Order(), everything.Order());
    }

    [Fact]
    public void Controls_AreCitedOnlyWhenTheFindingBearsOnThem()
    {
        // A tax file number that only the right people can open breaks nothing by itself.
        Assert.Empty(Match([ClassifierRuleIds.AuTfn]));

        var publicTfn = Match([ClassifierRuleIds.AuTfn], ["public-bucket"]);
        Assert.Superset(new HashSet<string> { "APP-11.1", "APP-8.1", "NDB-PART-IIIC", "TFN-RULE-11", "ISM-1852", "CPS-234-35" }, publicTfn);
        Assert.DoesNotContain(publicTfn, static id => id.StartsWith("PSPF-", StringComparison.Ordinal) || id.StartsWith("DSPF-", StringComparison.Ordinal));

        // Where data is held is a question about location, not about who can open it.
        var overseas = Match([ClassifierRuleIds.AuTfn], ["offshore-region"]);
        Assert.Contains("APP-8.1", overseas);
        Assert.DoesNotContain("APP-11.1", overseas);
        Assert.DoesNotContain("NDB-PART-IIIC", overseas);

        // An exposed file with nothing sensitive in it is not a compliance issue.
        Assert.Empty(Match([ClassifierRuleIds.AuAbn], ["public-bucket", "offshore-region"]));

        var secret = Match([ClassifierRuleIds.SecretGithubToken]);
        Assert.Superset(new HashSet<string> { "ISM-1402", "ISM-2144", "ESSENTIALS-PRO-13" }, secret);
        Assert.DoesNotContain("APP-11.1", secret);

        var spill = Match([ClassifierRuleIds.PspfMarking], shadow: ["classification-mismatch"], marking: PspfLevels.Protected);
        Assert.Superset(new HashSet<string> { "ISM-0133", "PSPF-0088" }, spill);
    }

    [Fact]
    public async Task ChosenFrameworks_ApplyAtOnceAndUnknownOnesAreRefused()
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        await engine.BootstrapDemoTenancyAsync();
        Assert.Equal(ComplianceCatalogue.Frameworks.Count, engine.GetComplianceSummary().ByFramework.Count);

        engine.SavePolicy(engine.GetPolicy() with { Frameworks = [ComplianceCatalogue.PrivacyAct1988, ComplianceCatalogue.AsdIsm] });

        var summary = engine.GetComplianceSummary();
        Assert.Equal([ComplianceCatalogue.PrivacyAct1988, ComplianceCatalogue.AsdIsm], summary.ByFramework.Keys);
        Assert.All(summary.Controls, static c => Assert.True(c.Framework is ComplianceCatalogue.PrivacyAct1988 or ComplianceCatalogue.AsdIsm));
        Assert.Throws<ArgumentException>(() => engine.SavePolicy(engine.GetPolicy() with { Frameworks = ["ISO_9000"] }));

        engine.ApplyPolicyPreset(new ApplyPolicyPresetRequest("au-defence-disp"));
        Assert.Contains(ComplianceCatalogue.DefenceDisp, engine.GetComplianceSummary().ByFramework.Keys);
        Assert.DoesNotContain(ComplianceCatalogue.CdrOpenBanking, engine.GetComplianceSummary().ByFramework.Keys);
    }

    [Fact]
    public async Task PromptsToCheck_NeverReadAsFailures()
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        await engine.BootstrapDemoTenancyAsync();
        var prompts = ComplianceCatalogue.Controls.Where(static c => c.NeedsJudgement).Select(static c => c.ControlId).ToHashSet(StringComparer.Ordinal);

        var controls = engine.GetComplianceSummary().Controls;

        Assert.Contains(controls, c => prompts.Contains(c.ControlId) && c.FindingCount > 0);
        Assert.All(controls.Where(c => prompts.Contains(c.ControlId)), static c => Assert.NotEqual(AssuranceStatuses.NonCompliant, c.Status));
        Assert.Contains(controls, static c => c.Status == AssuranceStatuses.NonCompliant);
        Assert.All(controls, c => Assert.Equal(c.Status, engine.GetComplianceControlDrilldown(c.ControlId)!.Status));
    }

    /// <summary>
    /// The control numbers this product used to cite for something else entirely. ISM-1552, for
    /// example, is about HTTPS. They must not creep back in from an old example.
    /// </summary>
    [Fact]
    public void RetiredCitations_DoNotReturn()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "README.md"))) root = root.Parent;
        Assert.NotNull(root);
        var retired = new Regex(@"ISM-(0271|0401|0457|0459|0580|0974|1187|1447|1552|1565)|PSPF Policy \d|PSPF-INFOSEC|\bTDIF\b", RegexOptions.CultureInvariant);

        var offenders = new[] { "src", "docs", "scripts", Path.Combine("frontend", "src") }
            .SelectMany(folder => Directory.EnumerateFiles(Path.Combine(root.FullName, folder), "*", SearchOption.AllDirectories))
            .Append(Path.Combine(root.FullName, "README.md"))
            .Where(static path => Path.GetExtension(path) is ".cs" or ".md" or ".sh" or ".ts" or ".tsx")
            .Where(static path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) && !path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(path => retired.IsMatch(File.ReadAllText(path)))
            .Select(path => Path.GetRelativePath(root.FullName, path));

        Assert.Empty(offenders);
    }

    [Fact]
    public void Documentation_ListsEveryControl()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "README.md"))) root = root.Parent;
        var doc = File.ReadAllText(Path.Combine(root!.FullName, "docs", "COMPLIANCE_MAPPING.md"));

        Assert.All(ComplianceCatalogue.Controls, c => Assert.Contains($"| `{c.ControlId}` | {c.Section} | {c.Obligation}", doc, StringComparison.Ordinal));
    }
}
