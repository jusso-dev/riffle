using Riffle.Core;
using Riffle.Core.Compliance;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Engine;

/// <summary>
/// Deterministic 0-100 DSPM risk scorer, finding generator, and posture score calculator.
/// </summary>
public static class RiskScorer
{
    public static (int Score, string Severity) ScoreAsset(
        ClassificationResult classification,
        IReadOnlyList<ExposureFindingDetail> exposures,
        IReadOnlyList<ShadowSignal> shadowSignals)
    {
        if (classification.Hits.Count == 0 && exposures.Count == 0)
        {
            return (0, Severities.Info);
        }

        // 1. Base data sensitivity score (0-45)
        var dataScore = 0;
        foreach (var rule in classification.UniqueRuleIds)
        {
            var weight = rule switch
            {
                ClassifierRuleIds.SecretPemPrivateKey => 42,
                ClassifierRuleIds.SecretGcpServiceAccount => 41,
                ClassifierRuleIds.SecretAwsAccessKey => 40,
                ClassifierRuleIds.SecretAwsSecretKey => 40,
                ClassifierRuleIds.SecretAzureCredential => 40,
                ClassifierRuleIds.SecretDbConnectionString => 40,
                ClassifierRuleIds.SecretGithubToken => 38,
                ClassifierRuleIds.SecretSaasApiToken => 38,
                ClassifierRuleIds.SecretPassword => 36,
                ClassifierRuleIds.AuTfn => 38,
                ClassifierRuleIds.AuMedicare => 36,
                ClassifierRuleIds.AuIhi => 36,
                ClassifierRuleIds.AuNdis => 34,
                ClassifierRuleIds.AuHpi => 32,
                ClassifierRuleIds.AuDva => 34,
                ClassifierRuleIds.AuCrn => 32,
                ClassifierRuleIds.AuVisaGrant => 30,
                ClassifierRuleIds.SecretJwt => 32,
                ClassifierRuleIds.PaymentCardLuhn => 30,
                ClassifierRuleIds.AuDriverLicence => 28,
                ClassifierRuleIds.AuPassport => 28,
                ClassifierRuleIds.AuBsbAccount => 26,
                ClassifierRuleIds.HealthInformation => 34,
                ClassifierRuleIds.SensitiveInformation => 32,
                ClassifierRuleIds.AuStudentId => 24,

                // A customer list is a different matter from a team's phone list.
                ClassifierRuleIds.ContactDetails => classification.CountsByRule.GetValueOrDefault(rule) >= 1_000 ? 26 : 18,
                ClassifierRuleIds.AuSuperUsi => 22,
                ClassifierRuleIds.AuDin => 24,
                ClassifierRuleIds.CustomRule => 24,
                ClassifierRuleIds.PspfMarking => classification.Pspf.HighestLevel switch
                {
                    PspfLevels.TopSecret or PspfLevels.Secret => 45,
                    PspfLevels.Protected => 34,
                    PspfLevels.OfficialSensitive => 22,
                    _ => 8,
                },
                ClassifierRuleIds.AuAbn or ClassifierRuleIds.AuAcn => 10,
                _ => 12,
            };
            dataScore = Math.Max(dataScore, weight);
        }

        // Bonus for combining multiple high-value sensitive classes in a single file
        if (classification.UniqueRuleIds.Count >= 3) dataScore = Math.Min(48, dataScore + 8);
        else if (classification.UniqueRuleIds.Count == 2) dataScore = Math.Min(48, dataScore + 4);

        // 2. Exposure score (0-42)
        var exposureScore = exposures.Count == 0
            ? 0
            : Math.Min(42, exposures.Max(static e => e.SeverityWeight) + Math.Max(0, exposures.Count - 1) * 5);

        // 3. Shadow data score (0-24)
        var shadowScore = shadowSignals.Count == 0
            ? 0
            : Math.Min(24, shadowSignals.Max(static s => s.SeverityWeight) + Math.Max(0, shadowSignals.Count - 1) * 4);

        // Unexposed benign files with only public ABN or OFFICIAL markings stay low
        var total = Math.Clamp(dataScore + exposureScore + shadowScore, 0, 100);
        if (classification.Hits.Count == 0)
        {
            // Exposure without sensitive data is capped at low/medium hygiene notice
            total = Math.Min(total, 30);
        }

        var severity = total switch
        {
            >= 80 => Severities.Critical,
            >= 60 => Severities.High,
            >= 35 => Severities.Medium,
            >= 15 => Severities.Low,
            _ => Severities.Info,
        };

        return (total, severity);
    }

    public static FindingRecord? BuildFindingForAsset(
        ScannedAssetRecord asset,
        IReadOnlyList<ReachablePrincipalRef> reachablePrincipals,
        string nowIso,
        IReadOnlyList<string>? frameworks = null)
    {
        if (!asset.IsSensitive) return null;

        // Every organisation keeps lists of people, and an ABN is public. They matter where they are exposed or astray.
        var onlyLowNoise = asset.Classification.UniqueRuleIds.All(static r => r is ClassifierRuleIds.AuAbn or ClassifierRuleIds.AuAcn or ClassifierRuleIds.ContactDetails) ||
                           (asset.Classification.UniqueRuleIds.Count == 1 &&
                            asset.Classification.UniqueRuleIds[0] == ClassifierRuleIds.PspfMarking &&
                            asset.Classification.Pspf.HighestLevel == PspfLevels.Official);

        if (onlyLowNoise && asset.Exposures.Count == 0 && asset.ShadowSignals.Count == 0)
        {
            return null;
        }

        var primaryRule = SelectHighestImpactRule(asset.Classification);
        var category = DetermineCategory(asset);
        var fingerprint = SecurityHelpers.BuildFindingFingerprint(
            asset.ConnectorType,
            asset.CanonicalUri,
            "dspm-asset",
            primaryRule);

        var exposureTypes = asset.Exposures.Select(static e => e.Type).ToList();
        var shadowTypes = asset.ShadowSignals.Select(static s => s.Type).ToList();
        var controls = ComplianceCatalogue
            .ControlsFor(FindingFacts.From(asset.Classification.UniqueRuleIds, exposureTypes, shadowTypes, asset.Classification.Pspf.HighestLevel), frameworks)
            .Select(static c => new ComplianceControlRef(c.Framework, c.ControlId, c.Title))
            .ToList();

        // One of each kind before a second of any, so a long list of one kind does not crowd out the rest.
        var maskedSamples = asset.Classification.Hits
            .GroupBy(static h => h.RuleId, StringComparer.Ordinal)
            .SelectMany(static kind => kind.DistinctBy(static h => h.MaskedValue).Select(static (hit, place) => (hit, place)))
            .OrderBy(static x => x.place)
            .Take(8)
            .Select(static x => x.hit)
            .Select(static h => new MaskedSampleRef(h.RuleId, h.RuleName, h.MaskedValue, h.SourceSegment))
            .ToList();

        var title = BuildFindingTitle(asset, primaryRule);
        var summary = BuildFindingSummary(asset);
        var remediationSteps = BuildRemediationSteps(asset, exposureTypes, shadowTypes);

        return new FindingRecord(
            Id: $"fnd-{fingerprint[..12]}",
            Fingerprint: fingerprint,
            ScanId: asset.ScanId,
            SourceId: asset.SourceId,
            ConnectorType: asset.ConnectorType,
            RepositoryId: asset.RepositoryId,
            RepositoryName: asset.RepositoryName,
            AssetId: asset.Id,
            AssetName: asset.Name,
            AssetPath: asset.Path,
            CanonicalUri: asset.CanonicalUri,
            Title: title,
            Summary: summary,
            Category: category,
            Severity: asset.RiskSeverity,
            RiskScore: asset.RiskScore,
            Status: FindingStatuses.Open,
            Assignee: null,
            Notes: null,
            DataClasses: asset.Classification.UniqueRuleIds,
            PspfLevel: asset.Classification.Pspf.HighestLevel,
            Caveats: asset.Classification.Pspf.Caveats,
            Exposures: exposureTypes,
            ShadowSignals: shadowTypes,
            MaskedSamples: maskedSamples,
            ReachablePrincipals: reachablePrincipals,
            ComplianceControls: controls,
            RemediationSteps: remediationSteps,
            FirstSeenAt: nowIso,
            LastSeenAt: nowIso,
            OccurrenceCount: 1,
            DataCounts: asset.Classification.CountsByRule,
            FoundIn: asset.Classification.FoundIn,
            FoundInCount: asset.Classification.FoundInCount);
    }

    /// <summary>
    /// Summarises open findings as a score out of 100, where higher is better. Each finding takes a
    /// share of what is left, so the score keeps moving however many findings there are. One open
    /// critical finding gives 79, three give 56, and ten give 27.
    /// </summary>
    public static int ComputePostureScore(IReadOnlyList<FindingRecord> findings, int totalAssetsScanned)
    {
        var active = findings
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .ToList();

        if (active.Count == 0)
        {
            return totalAssetsScanned > 0 ? 100 : 0;
        }

        var penalty = 0;
        foreach (var f in active)
        {
            penalty += f.Severity switch
            {
                Severities.Critical => 16,
                Severities.High => 9,
                Severities.Medium => 4,
                Severities.Low => 2,
                _ => 0,
            };
        }

        const double HalfwayPenalty = 60;
        return penalty == 0
            ? 100
            : Math.Clamp((int)Math.Round(100 * HalfwayPenalty / (HalfwayPenalty + penalty)), 1, 99);
    }

    /// <summary>The score once every open finding of the highest severity present is dealt with, or null when none is open.</summary>
    public static int? ScoreWithoutWorst(IReadOnlyList<FindingRecord> findings, int totalAssetsScanned)
    {
        var active = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
        if (active.Count == 0) return null;
        var worst = active.Max(static f => Severities.Rank(f.Severity));
        return ComputePostureScore(active.Where(f => Severities.Rank(f.Severity) < worst).ToList(), totalAssetsScanned);
    }

    private static string SelectHighestImpactRule(ClassificationResult classification)
    {
        if (classification.UniqueRuleIds.Count == 0) return ClassifierRuleIds.PspfMarking;

        static int ImpactRank(string ruleId, PspfMarkingSummary pspf) => ruleId switch
        {
            ClassifierRuleIds.SecretPemPrivateKey => 100,
            ClassifierRuleIds.SecretGcpServiceAccount => 97,
            ClassifierRuleIds.SecretAwsAccessKey => 96,
            ClassifierRuleIds.SecretAwsSecretKey => 95,
            ClassifierRuleIds.SecretAzureCredential => 94,
            ClassifierRuleIds.SecretDbConnectionString => 93,
            ClassifierRuleIds.SecretGithubToken => 92,
            ClassifierRuleIds.SecretSaasApiToken => 91,
            ClassifierRuleIds.SecretPassword => 89,
            ClassifierRuleIds.AuTfn => 90,
            ClassifierRuleIds.AuMedicare => 88,
            ClassifierRuleIds.AuIhi => 87,
            ClassifierRuleIds.PspfMarking => pspf.HighestRank >= PspfLevels.Rank(PspfLevels.Protected) ? 86 : 40,
            ClassifierRuleIds.AuNdis => 85,
            ClassifierRuleIds.AuDva => 84,
            ClassifierRuleIds.AuHpi => 84,
            ClassifierRuleIds.AuCrn => 83,
            ClassifierRuleIds.AuVisaGrant => 81,
            ClassifierRuleIds.SecretJwt => 82,
            ClassifierRuleIds.PaymentCardLuhn => 80,
            ClassifierRuleIds.AuDriverLicence => 76,
            ClassifierRuleIds.AuPassport => 74,
            ClassifierRuleIds.AuBsbAccount => 70,
            ClassifierRuleIds.AuSuperUsi => 66,
            ClassifierRuleIds.AuDin => 67,
            ClassifierRuleIds.CustomRule => 65,
            ClassifierRuleIds.AuStudentId => 64,
            ClassifierRuleIds.HealthInformation or ClassifierRuleIds.SensitiveInformation => 39,
            ClassifierRuleIds.ContactDetails => 38,
            ClassifierRuleIds.AuAbn => 20,
            ClassifierRuleIds.AuAcn => 18,
            _ => 10,
        };

        return classification.UniqueRuleIds
            .OrderByDescending(r => ImpactRank(r, classification.Pspf))
            .ThenBy(static r => r, StringComparer.Ordinal)
            .First();
    }

    private static string DetermineCategory(ScannedAssetRecord asset)
    {
        if (asset.ShadowSignals.Any(static s => s.Type == "classification-mismatch"))
        {
            return "pspf-spillage";
        }

        if (asset.Classification.UniqueRuleIds.Any(static r => r.StartsWith("SECRET-", StringComparison.Ordinal)))
        {
            return "exposed-secrets";
        }

        if (asset.AnonymousReachable || asset.Exposures.Any(static e => PublicExposures.Contains(e.Type)))
        {
            return "public-sensitive-exposure";
        }

        if (asset.IsShadowData)
        {
            return "shadow-sensitive-data";
        }

        return "sensitive-data-access";
    }

    private static string BuildFindingTitle(ScannedAssetRecord asset, string primaryRule)
    {
        var level = asset.Classification.Pspf.HighestLevel;
        var label = level is not null && PspfLevels.Rank(level) >= PspfLevels.Rank(PspfLevels.Protected) ? $"{level} document" : ClassifierRuleIds.Label(primaryRule);
        bool Exposed(string type) => asset.Exposures.Any(e => e.Type == type);
        bool Signalled(string type) => asset.ShadowSignals.Any(s => s.Type == type);

        var problem = Exposed("public-bucket") ? $"{label} in a public {(asset.ConnectorType == ConnectorTypes.GcsBucket ? "Google Cloud" : "Amazon S3")} bucket"
            : Exposed("public-container") ? $"{label} in a public Azure container"
            : Exposed(PublicExposures.PublicRepository) || Exposed("anonymous-link") ? $"{label} that anyone can read"
            : Signalled("classification-mismatch") ? $"{level} content in a place not marked for it"
            : Signalled("git-history-leak") ? $"{label} still in Git history"
            : Exposed("offshore-region") ? $"{label} held outside the approved regions"
            : Exposed("external-share") || Exposed("cross-account-access") ? $"{label} open to someone outside the organisation"
            : Signalled("personal-drive-sensitive-data") ? $"{label} copied to a personal drive"
            : Exposed("overly-broad-group") || Exposed("tenant-wide-link") || Exposed("world-readable") ? $"{label} open to too many people"
            : Exposed(PublicExposures.OpenNetwork) ? $"{label} on a server that anyone on the internet can connect to"
            : Exposed("unencrypted-storage") ? $"{label} kept without encryption"
            : Signalled("unmanaged-location") ? $"{label} in a place that nobody manages"
            : Signalled("duplicate-sensitive-copy") ? $"{label} in more than one place"
            : $"{label} found";
        return $"{problem} ({asset.Name})";
    }

    private static string BuildFindingSummary(ScannedAssetRecord asset)
    {
        var counts = asset.Classification.CountsByRule;
        var classes = string.Join(", ", asset.Classification.UniqueRuleIds.Select(r =>
            r != ClassifierRuleIds.PspfMarking && counts.GetValueOrDefault(r) > 1 ? $"{ClassifierRuleIds.Label(r)} ({counts[r]:N0})" : ClassifierRuleIds.Label(r)));
        var more = asset is { RowsRead: { } read, RowsHeld: { } held } ? $" {read:N0} of its {held:N0} rows were read, so there may be more."
            : asset.InspectionStatus == InspectionStatuses.PartlyInspected ? " Only part of it was read, so there may be more." : string.Empty;
        var why = asset.Exposures.Select(static e => e.Label).Concat(asset.ShadowSignals.Select(static s => s.Label)).ToList();
        return $"{asset.Path} in {asset.RepositoryName} holds {classes}.{more}{(why.Count > 0 ? $" Why it is reported: {Names.Join(why)}." : string.Empty)}";
    }

    /// <summary>What to do, in order, in words that fit any source. The commands for each product are in its playbook.</summary>
    private static List<string> BuildRemediationSteps(
        ScannedAssetRecord asset,
        List<string> exposures,
        List<string> shadowTypes)
    {
        var steps = new List<string>();
        void When(bool applies, string step)
        {
            if (applies) steps.Add(step);
        }

        When(asset.Classification.UniqueRuleIds.Any(static r => r.StartsWith("SECRET-", StringComparison.Ordinal)),
            "Change every exposed credential now, check the access logs for misuse, and move secrets to a secrets manager.");
        When(exposures.Contains("public-bucket") || exposures.Contains("public-container"), "Turn off public access to the storage, and treat anything sensitive it held as disclosed.");
        When(exposures.Contains(PublicExposures.PublicRepository), "Make the repository private, and treat anything sensitive it held as disclosed.");
        When(exposures.Contains("anonymous-link"), "Stop people opening it without signing in, and treat what it held as disclosed.");
        When(shadowTypes.Contains("classification-mismatch"), "Restrict access to the document, tell its owner, and move it to a system authorised for its marking.");
        When(exposures.Contains("external-share") || exposures.Contains("cross-account-access"), "Remove people and accounts outside the organisation that do not need access. If any are overseas, check your duties under the Privacy Act, APP 8.");
        When(exposures.Contains("overly-broad-group") || exposures.Contains("tenant-wide-link"), "Replace organisation-wide access with a group that holds only the people who need it.");
        When(exposures.Contains("world-readable"), "Let only the accounts that need the file read it.");
        When(exposures.Contains(PublicExposures.OpenNetwork), "Let only the networks that need it connect, through a private endpoint or a firewall rule for each one.");
        When(exposures.Contains(ExposureAnalyser.OffshoreRegion), "Move it to a region your policy approves, or record why it may stay overseas (Privacy Act, APP 8.1).");
        When(exposures.Contains("unencrypted-storage"), "Turn on encryption for this storage, using an ASD-approved algorithm such as AES-256.");
        When(shadowTypes.Contains("git-history-leak"), "Remove the file from the repository's history, and ask everyone to clone it again.");
        When(shadowTypes.Contains("duplicate-sensitive-copy") || shadowTypes.Contains("personal-drive-sensitive-data") || shadowTypes.Contains("stale-sensitive-data"),
            "Remove copies that are no longer needed, after checking that no law requires them to be kept.");
        When(steps.Count == 0, "Apply the right sensitivity label, and review who has access.");
        return steps;
    }
}
