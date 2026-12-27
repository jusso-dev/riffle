using Riffle.Core.Models;

namespace Riffle.Core.Compliance;

/// <summary>What a finding shows, in the terms that obligations are written in.</summary>
public readonly record struct FindingFacts(
    IReadOnlySet<string> Rules,
    IReadOnlySet<string> Exposures,
    IReadOnlySet<string> ShadowSignals,
    string? Marking)
{
    private static readonly string[] PersonalRules =
    [
        ClassifierRuleIds.AuTfn, ClassifierRuleIds.AuMedicare, ClassifierRuleIds.AuIhi, ClassifierRuleIds.AuHpi, ClassifierRuleIds.AuCrn,
        ClassifierRuleIds.AuDva, ClassifierRuleIds.AuVisaGrant, ClassifierRuleIds.AuNdis, ClassifierRuleIds.AuDriverLicence,
        ClassifierRuleIds.AuPassport, ClassifierRuleIds.AuBsbAccount, ClassifierRuleIds.AuSuperUsi, ClassifierRuleIds.AuDin,
        ClassifierRuleIds.PaymentCardLuhn, ClassifierRuleIds.HealthInformation, ClassifierRuleIds.SensitiveInformation, ClassifierRuleIds.ContactDetails,
        ClassifierRuleIds.AuStudentId,
    ];

    // Enough on their own to make serious harm likely if the wrong person has them.
    private static readonly string[] HighHarmRules =
    [
        ClassifierRuleIds.AuTfn, ClassifierRuleIds.AuMedicare, ClassifierRuleIds.AuIhi, ClassifierRuleIds.AuCrn, ClassifierRuleIds.AuDva,
        ClassifierRuleIds.AuVisaGrant, ClassifierRuleIds.AuNdis, ClassifierRuleIds.AuDriverLicence, ClassifierRuleIds.AuPassport,
        ClassifierRuleIds.AuBsbAccount, ClassifierRuleIds.PaymentCardLuhn, ClassifierRuleIds.HealthInformation, ClassifierRuleIds.SensitiveInformation,
    ];

    private static readonly string[] HealthRules =
    [
        ClassifierRuleIds.AuMedicare, ClassifierRuleIds.AuIhi, ClassifierRuleIds.AuHpi, ClassifierRuleIds.AuNdis, ClassifierRuleIds.AuDva,
        ClassifierRuleIds.HealthInformation,
    ];

    private static readonly string[] IdentityDocumentRules =
    [
        ClassifierRuleIds.AuDriverLicence, ClassifierRuleIds.AuPassport, ClassifierRuleIds.AuMedicare, ClassifierRuleIds.AuVisaGrant,
    ];

    private static readonly string[] BankingRules = [ClassifierRuleIds.AuBsbAccount, ClassifierRuleIds.PaymentCardLuhn];

    // Credentials that sign in a service or an administrator, as opposed to a person.
    private static readonly string[] ServiceCredentialRules =
    [
        ClassifierRuleIds.SecretAwsAccessKey, ClassifierRuleIds.SecretAwsSecretKey, ClassifierRuleIds.SecretAzureCredential,
        ClassifierRuleIds.SecretGcpServiceAccount, ClassifierRuleIds.SecretDbConnectionString,
    ];

    public static FindingFacts From(IEnumerable<string> rules, IEnumerable<string> exposures, IEnumerable<string> shadowSignals, string? marking) =>
        new(Set(rules), Set(exposures), Set(shadowSignals), marking);

    public bool PersonalInformation => Rules.Overlaps(PersonalRules);
    public bool HighHarmInformation => Rules.Overlaps(HighHarmRules);
    public bool HealthInformation => Rules.Overlaps(HealthRules);
    public bool HealthcareIdentifier => Rules.Contains(ClassifierRuleIds.AuIhi) || Rules.Contains(ClassifierRuleIds.AuHpi);
    public bool NdisNumber => Rules.Contains(ClassifierRuleIds.AuNdis);
    public bool StudentIdentifier => Rules.Contains(ClassifierRuleIds.AuStudentId);
    public bool TaxFileNumber => Rules.Contains(ClassifierRuleIds.AuTfn);
    public bool IdentityDocument => Rules.Overlaps(IdentityDocumentRules);
    public bool BankingDetails => Rules.Overlaps(BankingRules);

    public bool Secret => Rules.Any(static r => r.StartsWith("SECRET-", StringComparison.Ordinal));
    public bool ServiceCredential => Rules.Overlaps(ServiceCredentialRules);
    public bool PrivateKey => Rules.Contains(ClassifierRuleIds.SecretPemPrivateKey);

    /// <summary>Marked OFFICIAL: Sensitive or higher, which the PSPF calls security classified.</summary>
    public bool Marked => PspfLevels.Rank(Marking) >= PspfLevels.Rank(PspfLevels.OfficialSensitive);
    public bool ProtectedOrAbove => PspfLevels.Rank(Marking) >= PspfLevels.Rank(PspfLevels.Protected);

    public bool Sensitive => PersonalInformation || Secret || Marked;

    /// <summary>Anyone can open it, without signing in.</summary>
    public bool Public => Exposures.Any(PublicExposures.Contains);

    /// <summary>Named people or accounts outside the organisation can open it.</summary>
    public bool Outsiders => Exposures.Contains("external-share") || Exposures.Contains("cross-account-access");

    /// <summary>Far more people inside the organisation can open it than are likely to need to.</summary>
    public bool TooManyInsiders => Exposures.Contains("tenant-wide-link") || Exposures.Contains("overly-broad-group") || Exposures.Contains("world-readable");

    public bool TooWidelyShared => Public || Outsiders || TooManyInsiders;
    public bool Overseas => Exposures.Contains("offshore-region");
    public bool Unencrypted => Exposures.Contains("unencrypted-storage");

    /// <summary>Anyone on the internet can connect, and is then only asked to sign in.</summary>
    public bool OpenNetwork => Exposures.Contains(PublicExposures.OpenNetwork);

    public bool PoorlyProtected => Unencrypted || OpenNetwork;

    /// <summary>A copy, or an item somewhere it is unlikely to be looked after.</summary>
    public bool StrayCopy =>
        ShadowSignals.Contains("duplicate-sensitive-copy") || ShadowSignals.Contains("unmanaged-location") || ShadowSignals.Contains("stale-sensitive-data") ||
        ShadowSignals.Contains("personal-drive-sensitive-data") || ShadowSignals.Contains("git-history-leak");

    /// <summary>Marked higher than the place that holds it.</summary>
    public bool MarkedAboveLocation => ShadowSignals.Contains("classification-mismatch");

    public bool Unlabelled => ShadowSignals.Contains("unlabelled-high-sensitivity");

    private static HashSet<string> Set(IEnumerable<string> values) => new(values, StringComparer.Ordinal);
}
