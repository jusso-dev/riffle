using Riffle.Core;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Evaluates active DSPM findings against Part IIIC of the Privacy Act 1988 (Cth)
/// Notifiable Data Breaches (NDB) scheme (s.26WE, s.26WF, s.26WG, s.26WH) to produce
/// a anonymous Eligible Data Breach triage draft and 30-day statutory assessment checklist.
/// </summary>
public static class NdbTriageEvaluator
{
    private static readonly Dictionary<string, (string Category, string Rationale, bool HighHarm)> PersonalInfoRules = new(StringComparer.Ordinal)
    {
        [ClassifierRuleIds.AuTfn] = ("Tax file number", "Can be used to impersonate someone to the ATO. The Privacy (Tax File Number) Rule 2015 also applies.", true),
        [ClassifierRuleIds.AuMedicare] = ("Medicare number", "An identity document, and a way to claim or look up health services in someone else's name.", true),
        [ClassifierRuleIds.AuIhi] = ("Healthcare identifier", "Identifies one person across the health system. The Healthcare Identifiers Act 2010 also applies.", true),
        [ClassifierRuleIds.AuHpi] = ("Healthcare provider ID", "Identifies a healthcare provider. The Healthcare Identifiers Act 2010 also applies.", false),
        [ClassifierRuleIds.AuNdis] = ("NDIS number", "Shows that someone has a disability and receives support.", true),
        [ClassifierRuleIds.AuDva] = ("DVA file number", "Shows that someone is a veteran or a dependant, and can be used to claim entitlements.", true),
        [ClassifierRuleIds.AuDriverLicence] = ("Driver licence", "An identity document that is widely accepted as proof of who someone is.", true),
        [ClassifierRuleIds.AuPassport] = ("Passport number", "An identity document accepted here and overseas.", true),
        [ClassifierRuleIds.AuVisaGrant] = ("Visa grant number", "Shows someone's migration status, and can be used to check their visa conditions.", true),
        [ClassifierRuleIds.AuCrn] = ("Centrelink number", "Shows that someone deals with Centrelink, and can be used to redirect payments.", true),
        [ClassifierRuleIds.AuDin] = ("Director ID", "Identifies a company director, and can help someone impersonate them.", false),
        [ClassifierRuleIds.AuBsbAccount] = ("Bank account", "Can be used for direct debits and payment redirection scams.", true),
        [ClassifierRuleIds.AuSuperUsi] = ("Super fund USI", "Points to a person's super fund, and can help target rollover fraud.", false),
        [ClassifierRuleIds.PaymentCardLuhn] = ("Payment card", "Can be used for fraudulent purchases.", true),
        [ClassifierRuleIds.HealthInformation] = ("Health information", "Sensitive information under the Privacy Act. It can lead to distress or discrimination, and cannot be changed once it is known.", true),
        [ClassifierRuleIds.SensitiveInformation] = ("Ethnicity, religion or similar", "Sensitive information under the Privacy Act. It can lead to discrimination, threats or distress, and cannot be changed once it is known.", true),
        [ClassifierRuleIds.AuStudentId] = ("Student identifier", "Opens a person's record of training and study. The Student Identifiers Act 2014 also applies.", false),
        [ClassifierRuleIds.ContactDetails] = ("Contact details", "Can be used for scams, and can put someone at risk who does not want to be found.", false),
    };

    private static readonly HashSet<string> ExternalOrPublicExposures = new(StringComparer.Ordinal)
    {
        "public-bucket",
        "public-container",
        "public-repository",
        "anonymous-link",
        "external-share",
        "external-principal",
        "cross-account-access",
    };

    private static readonly HashSet<string> BroadInternalExposures = new(StringComparer.Ordinal)
    {
        "tenant-wide-link",
        "overly-broad-group",
        "world-readable",
    };

    public static NdbTriageReport Evaluate(
        string workspaceId,
        string organisationName,
        string? scanId,
        IReadOnlyList<ScannedAssetRecord> assets,
        IReadOnlyList<FindingRecord> findings,
        IReadOnlyList<ScanSourceOutcome>? outcomes = null)
    {
        var unresolved = outcomes?.Where(static o => SourceCoverageStatuses.IsUnresolved(o.Status)).Select(static o => o.SourceName).ToList() ?? [];
        // What to report when nothing was found: only a scan that saw every source supports "clear".
        var clear = scanId is null ? AssuranceStatuses.NotAssessed : unresolved.Count > 0 ? AssuranceStatuses.Unverified : "clear";
        var openFindings = findings
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .ToList();

        var assetById = assets.ToDictionary(static a => a.Id, StringComparer.Ordinal);
        var personalOpenFindings = openFindings
            .Where(f => f.DataClasses.Any(PersonalInfoRules.ContainsKey))
            .ToList();

        var exposedPersonalFindings = personalOpenFindings
            .Where(f => f.Exposures.Any(e => ExternalOrPublicExposures.Contains(e) || BroadInternalExposures.Contains(e)))
            .ToList();

        var externalExposed = exposedPersonalFindings
            .Where(f => f.Exposures.Any(ExternalOrPublicExposures.Contains))
            .ToList();

        // Where data is held is an APP 8.1 question for all personal information, exposed or not.
        var offshoreExposed = personalOpenFindings
            .Any(f => f.Exposures.Contains("offshore-region", StringComparer.Ordinal));

        var hasHighHarmExternal = externalExposed
            .Any(f => f.DataClasses.Any(r => PersonalInfoRules.TryGetValue(r, out var meta) && meta.HighHarm));

        var hasHighHarmInternal = exposedPersonalFindings
            .Any(f => f.DataClasses.Any(r => PersonalInfoRules.TryGetValue(r, out var meta) && meta.HighHarm));

        var identifierSummaries = new List<NdbExposedIdentifierSummary>();
        foreach (var (ruleId, meta) in PersonalInfoRules)
        {
            var matchingFindings = exposedPersonalFindings
                .Where(f => f.DataClasses.Contains(ruleId, StringComparer.Ordinal))
                .ToList();

            if (matchingFindings.Count == 0) continue;

            var hitCount = 0;
            foreach (var f in matchingFindings)
            {
                if (assetById.TryGetValue(f.AssetId, out var asset) &&
                    asset.Classification.CountsByRule.TryGetValue(ruleId, out var c))
                {
                    hitCount += c;
                }
                else
                {
                    hitCount += Math.Max(1, f.MaskedSamples.Count(s => s.RuleId.Equals(ruleId, StringComparison.Ordinal)));
                }
            }

            identifierSummaries.Add(new NdbExposedIdentifierSummary(
                RuleId: ruleId,
                Category: meta.Category,
                SeriousHarmRationale: meta.Rationale,
                ExposedAssetCount: matchingFindings.Select(static f => f.AssetId).Distinct(StringComparer.Ordinal).Count(),
                TotalMatchHits: hitCount,
                AnonymousOrPublicExposure: matchingFindings.Any(f => f.Exposures.Any(e => ExternalOrPublicExposures.Contains(e))),
                OffshoreExposure: matchingFindings.Any(f => f.Exposures.Contains("offshore-region", StringComparer.Ordinal))));
        }

        identifierSummaries = identifierSummaries
            .OrderByDescending(static s => s.AnonymousOrPublicExposure)
            .ThenByDescending(static s => s.TotalMatchHits)
            .ThenBy(static s => s.RuleId, StringComparer.Ordinal)
            .ToList();

        var affectedRepos = exposedPersonalFindings
            .GroupBy(static f => (f.RepositoryName, f.ConnectorType))
            .Select(g => new NdbAffectedRepository(
                RepositoryName: g.Key.RepositoryName,
                ConnectorType: g.Key.ConnectorType,
                ExposedSensitiveAssets: g.Select(static f => f.AssetId).Distinct(StringComparer.Ordinal).Count(),
                IdentifierClasses: g.SelectMany(static f => f.DataClasses).Where(PersonalInfoRules.ContainsKey).Distinct(StringComparer.Ordinal).OrderBy(static r => r, StringComparer.Ordinal).ToList(),
                ExposureVectors: g.SelectMany(static f => f.Exposures).Distinct(StringComparer.Ordinal).OrderBy(static e => e, StringComparer.Ordinal).ToList()))
            .OrderByDescending(static r => r.ExposedSensitiveAssets)
            .ThenBy(static r => r.RepositoryName, StringComparer.Ordinal)
            .ToList();

        // One person's record usually holds several identifiers, and copies of a file hold the same
        // people, so take the commonest identifier in each distinct file. This is an estimate.
        var estimatedRecords = (int)Math.Min(int.MaxValue, exposedPersonalFindings
            .DistinctBy(static f => f.AssetId, StringComparer.Ordinal)
            .Select(f => (Finding: f, Asset: assetById.GetValueOrDefault(f.AssetId)))
            .DistinctBy(static x => x.Asset?.ContentSha256 ?? x.Finding.AssetId, StringComparer.Ordinal)
            .Sum(static x => x.Finding.DataClasses
                .Where(PersonalInfoRules.ContainsKey)
                .Max(r => Math.Max(1L, x.Asset?.Estimate(r) ?? 0))));

        string riskTier;
        string summary;
        bool likelyEligible;
        if (hasHighHarmExternal)
        {
            riskTier = "likely-eligible";
            likelyEligible = true;
            summary = $"{Words.Count(externalExposed.Count, "open finding shows", "open findings show")} personal information that the public, or people outside the organisation, can reach, including identifiers that can cause serious harm. Contain the exposure now, and assess it within 30 days under the Privacy Act, s.26WH. Whether it is an eligible data breach depends on whether anyone gained access and whether serious harm is likely.";
        }
        else if (hasHighHarmInternal || externalExposed.Count > 0)
        {
            riskTier = "expedited-assessment";
            likelyEligible = false;
            summary = $"{Words.Count(exposedPersonalFindings.Count, "open finding shows", "open findings show")} personal information shared more widely than it should be. Assess promptly under s.26WH. Remedial action under s.26WF that prevents serious harm can remove the need to notify.";
        }
        else if (personalOpenFindings.Count > 0)
        {
            riskTier = "containment-monitoring";
            likelyEligible = false;
            summary = $"{Words.Count(personalOpenFindings.Count, "open finding holds", "open findings hold")} personal information, none of it exposed to the public or people outside the organisation. Remove stray copies and apply APP 11.1 and APP 11.2 controls.";
        }
        else if (scanId is null)
        {
            riskTier = AssuranceStatuses.NotAssessed;
            likelyEligible = false;
            summary = "No scan has inspected any data yet, so breach indicators have not been assessed.";
        }
        else
        {
            riskTier = "no-current-indicators";
            likelyEligible = false;
            summary = "No open finding shows exposed Australian personal information.";
        }

        var partly = exposedPersonalFindings.Select(static f => f.AssetId).Distinct(StringComparer.Ordinal).Select(assetById.GetValueOrDefault).Where(static a => a?.InspectionStatus == InspectionStatuses.PartlyInspected).ToList();
        var sampled = partly.Count(static a => a!.HasSampledRows);
        if (sampled > 0)
        {
            summary += $" Riffle read some rows of {Words.Count(sampled, "exposed table")}, and the estimate takes the other rows to be like them.";
        }

        var readInPart = partly.Count - sampled;
        if (readInPart > 0)
        {
            summary += $" {Words.Count(readInPart, "exposed item was", "exposed items were")} only read in part, so more people may be affected than the estimate says.";
        }

        if (unresolved.Count > 0)
        {
            summary += $" {Words.Count(unresolved.Count, "source has", "sources have")} not been fully checked ({string.Join(", ", unresolved)}), so there may be more.";
        }

        var checklist = new List<NdbChecklistItem>
        {
            new(
                "NDB-1",
                "Contain it (Privacy Act, s.26WF)",
                "Remove public access, open links and access for people who do not need it. Action taken before serious harm happens can mean you do not have to notify.",
                exposedPersonalFindings.Count == 0 ? clear : "action-required"),
            new(
                "NDB-2",
                "Assess it within 30 days (Privacy Act, s.26WH)",
                "Keep the access logs of each affected service, and use them to find out whether anyone opened or downloaded the files.",
                likelyEligible || riskTier == "expedited-assessment" ? "action-required" : clear),
            new(
                "NDB-3",
                "Decide whether serious harm is likely (Privacy Act, s.26WG)",
                "Consider how sensitive the information is, who may have it and what they could do with it. Record who decided and why.",
                identifierSummaries.Count > 0 ? "action-required" : clear),
            new(
                "NDB-4",
                "Notify, if it is an eligible data breach (Privacy Act, s.26WK and s.26WL)",
                "Give the OAIC a statement and tell the people affected as soon as practicable. If you already have reasonable grounds to believe a breach happened, do not wait for the assessment.",
                "standby"),
            new(
                "NDB-5",
                "Check overseas hosting (APP 8.1)",
                "Check whether personal information held in an overseas region is an overseas disclosure, and move it to an Australian region if it should not be there.",
                offshoreExposed
                    ? "action-required"
                    : personalOpenFindings.Any(f => string.IsNullOrWhiteSpace(assetById.GetValueOrDefault(f.AssetId)?.Region)) ? AssuranceStatuses.Unverified : clear),
        };

        var containmentActions = new List<string>();
        if (externalExposed.Count > 0)
        {
            var externalRepos = externalExposed.Select(static f => (f.RepositoryName, f.ConnectorType)).Distinct().Count();
            containmentActions.Add($"Close public and external access to {Words.Count(externalRepos, "place")} now, using the remediation steps on each finding.");
        }
        if (offshoreExposed)
        {
            containmentActions.Add("Check whether personal information held overseas should be there, and move it if not.");
        }
        if (identifierSummaries.Any(static i => i.RuleId == ClassifierRuleIds.AuTfn))
        {
            containmentActions.Add("Tell your privacy officer that tax file numbers are involved, and consider asking the ATO to protect the people affected.");
        }
        if (identifierSummaries.Any(static i => i.RuleId is ClassifierRuleIds.AuMedicare or ClassifierRuleIds.AuIhi or ClassifierRuleIds.AuNdis))
        {
            containmentActions.Add("Check whether Services Australia or the NDIA also needs to be told. A breach involving the My Health Record system is reported under section 75 of the My Health Records Act instead.");
        }
        if (containmentActions.Count == 0)
        {
            containmentActions.Add("Keep scanning regularly and keep the exported evidence as part of your APP 11.1 records.");
        }

        return new NdbTriageReport(
            SchemaVersion: "riffle.oaic-ndb-triage.v1",
            WorkspaceId: workspaceId,
            OrganisationName: organisationName,
            ScanId: scanId,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            RiskTier: riskTier,
            AssessmentSummary: summary,
            StatutoryAssessmentWindowDays: 30,
            LikelyEligibleDataBreach: likelyEligible,
            ExternalOrAnonymousExposureDetected: externalExposed.Count > 0,
            OffshoreExposureDetected: offshoreExposed,
            ExposedPersonalInfoAssets: exposedPersonalFindings.Select(static f => f.AssetId).Distinct(StringComparer.Ordinal).Count(),
            EstimatedAffectedRecords: estimatedRecords,
            OpenHighRiskPrivacyFindings: exposedPersonalFindings.Count,
            ExposedIdentifiers: identifierSummaries,
            AffectedRepositories: affectedRepos,
            StatutoryChecklist: checklist,
            ImmediateContainmentActions: containmentActions);
    }
}
