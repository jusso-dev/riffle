using Riffle.Core.Models;

namespace Riffle.Core.Compliance;

/// <summary>One obligation, and the findings that bear on it.</summary>
/// <param name="Section">The exact place in the instrument, so a reader can look it up.</param>
/// <param name="Obligation">What it asks for, in plain words. It must not claim more than the instrument does.</param>
/// <param name="NeedsJudgement">
/// True when a scan can only suggest a question, for example whether an overseas store is allowed.
/// These never read as a failure.
/// </param>
public sealed record ComplianceControlDefinition(
    string Framework,
    string ControlId,
    string Section,
    string Title,
    string Obligation,
    Func<FindingFacts, bool> Applies,
    bool NeedsJudgement = false);

/// <summary>An instrument, and the edition its controls were checked against.</summary>
public sealed record ComplianceFrameworkDefinition(string Id, string Label, string Edition, string Source);

/// <summary>
/// Australian obligations that findings can bear on. Every citation was read in the published
/// instrument on <see cref="CheckedOn"/>. Check the source again before changing one: a wrong
/// control number discredits the whole report.
/// </summary>
public static class ComplianceCatalogue
{
    public const string CheckedOn = "26 December 2026";

    public const string PrivacyAct1988 = "PRIVACY_ACT_1988";
    public const string Pspf = "PSPF";
    public const string AsdIsm = "ASD_ISM";
    public const string ApraCps234 = "APRA_CPS_234";
    public const string SociCirmp = "SOCI_CIRMP";
    public const string EssentialEight = "ESSENTIAL_EIGHT";
    public const string StateCyberAu = "STATE_CYBER_AU";
    public const string HealthRecordsAu = "HEALTH_RECORDS_AU";
    public const string DefenceDisp = "DEFENCE_DISP";
    public const string CdrOpenBanking = "CDR_OPEN_BANKING";
    public const string ApraCps230 = "APRA_CPS_230";
    public const string DigitalId = "DIGITAL_ID";

    public static readonly IReadOnlyList<ComplianceFrameworkDefinition> Frameworks =
    [
        new(PrivacyAct1988, "Privacy Act 1988 (Cth)", "Compilation 105, 10 December 2026", "https://www.legislation.gov.au/C2004A03712/latest/text"),
        new(Pspf, "Protective Security Policy Framework (PSPF)", "Release 2026", "https://www.protectivesecurity.gov.au/pspf-annual-release"),
        new(AsdIsm, "ASD Information Security Manual (ISM)", "December 2026", "https://www.cyber.gov.au/ism"),
        new(ApraCps234, "APRA CPS 234 Information Security", "In force since 1 July 2019", "https://www.apra.gov.au/standards/cps-234"),
        new(SociCirmp, "Critical infrastructure risk management program (SOCI Act)", "CIRMP Rules, compilation 2, 10 June 2026", "https://www.legislation.gov.au/F2023L00112/latest/text"),
        new(EssentialEight, "ASD Essential Eight and ASD Essentials", "Essential Eight, November 2023, and ASD Essentials, October 2026", "https://www.cyber.gov.au/essentials"),
        new(StateCyberAu, "State policies (NSW, Victoria, Queensland)", "NSW CSP 2026-2027, VPDSS 2.0, IS18 v10.0.0", "https://www.digital.nsw.gov.au/policy/cyber-security-policy"),
        new(HealthRecordsAu, "Health and NDIS records", "Healthcare Identifiers Act, HRIP Act (NSW), Health Records Act (Vic), NDIS Practice Standards", "https://www.legislation.gov.au/C2010A00072/latest/text"),
        new(DefenceDisp, "Defence Industry Security Program (DISP)", "DSPF Control 16.1, January 2026", "https://www.defence.gov.au/business-industry/industry-governance/industry-regulators/defence-industry-security-program"),
        new(CdrOpenBanking, "Consumer Data Right (CDR)", "CDR Rules, compilation 10", "https://www.legislation.gov.au/F2020L00094/latest/text"),
        new(ApraCps230, "APRA CPS 230 Operational Risk Management", "In force since 1 July 2026", "https://www.apra.gov.au/standards/cps-230"),
        new(DigitalId, "Digital ID Act 2024 and Accreditation Rules", "Accreditation Rules, compilation 1", "https://www.legislation.gov.au/F2024L01438/latest/text"),
    ];

    public static readonly IReadOnlyDictionary<string, string> FrameworkLabels =
        Frameworks.ToDictionary(static f => f.Id, static f => f.Label, StringComparer.Ordinal);

    public static readonly IReadOnlyList<ComplianceControlDefinition> Controls =
    [
        // Privacy Act 1988
        new(PrivacyAct1988, "APP-11.1", "Australian Privacy Principles 11.1 and 11.3",
            "Security of personal information",
            "Take reasonable technical and organisational steps to protect the personal information you hold from misuse, loss and unauthorised access.",
            static f => f.PersonalInformation && (f.TooWidelyShared || f.PoorlyProtected)),
        new(PrivacyAct1988, "APP-11.2", "Australian Privacy Principle 11.2",
            "Destroying or de-identifying personal information no longer needed",
            "Take reasonable steps to destroy or de-identify personal information you no longer need, unless it is a Commonwealth record or the law requires you to keep it.",
            static f => f.PersonalInformation && f.StrayCopy, NeedsJudgement: true),
        new(PrivacyAct1988, "APP-8.1", "Australian Privacy Principle 8.1",
            "Cross-border disclosure of personal information",
            "Before disclosing personal information to someone overseas, take reasonable steps to make sure they will handle it in line with the privacy principles. Publishing it where people overseas can open it counts as disclosure.",
            static f => f.PersonalInformation && (f.Public || f.Overseas), NeedsJudgement: true),
        new(PrivacyAct1988, "NDB-PART-IIIC", "Privacy Act 1988, Part IIIC",
            "Assessing and notifying eligible data breaches",
            "If you suspect a breach likely to cause serious harm, assess it within 30 days, and notify the OAIC and the people affected if it is confirmed.",
            static f => f.HighHarmInformation && (f.Public || f.Outsiders)),
        new(PrivacyAct1988, "TFN-RULE-11", "Privacy (Tax File Number) Rule 2015, rule 11",
            "Storage, security and destruction of tax file numbers",
            "Take reasonable steps to secure tax file numbers, limit them to people who need them for tax, personal assistance or superannuation law, and securely destroy them when no longer needed.",
            static f => f.TaxFileNumber && (f.TooWidelyShared || f.PoorlyProtected || f.StrayCopy)),

        // Read in compilation 9, of 10 June 2025. Section 23 makes a breach of it a breach of the Privacy Act.
        new(PrivacyAct1988, "STUDENT-ID-ACT-16", "Student Identifiers Act 2014, section 16(2)",
            "Protection of student identifiers",
            "Take reasonable steps to protect records of student identifiers from misuse, loss and unauthorised access.",
            static f => f.StudentIdentifier && (f.TooWidelyShared || f.PoorlyProtected)),

        // PSPF Release 2026
        new(Pspf, "PSPF-0061", "PSPF Requirement 0061 (Information)",
            "Mark security classified information",
            "Mark security classified information clearly with its classification and any caveat.",
            static f => f.Unlabelled, NeedsJudgement: true),
        new(Pspf, "PSPF-0075", "PSPF Requirement 0075 (Information)",
            "Sharing classified information outside the entity",
            "Give classified information to people outside the entity only if they need to know it and hold any clearance it requires.",
            static f => f.Marked && (f.Public || f.Outsiders)),
        new(Pspf, "PSPF-0088", "PSPF Requirement 0088 (Technology)",
            "Hold classified information on systems authorised for it",
            "Hold classified information only on systems authorised to its classification.",
            static f => f.Marked && (f.MarkedAboveLocation || f.Public)),
        new(Pspf, "PSPF-0111", "PSPF Requirement 0111 (Technology)",
            "Certified hosting for classified information",
            "Host classified information with a provider certified under the Hosting Certification Framework.",
            static f => f.Marked && f.Overseas, NeedsJudgement: true),
        new(Pspf, "PSPF-0131", "PSPF Requirement 0131 (Personnel)",
            "Limit classified information to people who need to know",
            "Give staff access to classified information only if they need to know it.",
            static f => f.Marked && f.TooWidelyShared),
        new(Pspf, "PSPF-0028", "PSPF Requirement 0028 (Governance)",
            "Report significant security incidents",
            "Report significant or externally reportable security incidents to the right authority in time.",
            static f => f.ProtectedOrAbove && f.Public, NeedsJudgement: true),

        // ASD ISM, December 2026
        new(AsdIsm, "ISM-0133", "ISM-0133, Guidelines for cyber security incidents",
            "Contain data spills",
            "When data ends up somewhere it should not be, tell its owner and restrict access to it.",
            static f => f.Marked && (f.MarkedAboveLocation || f.Public || f.Outsiders)),
        new(AsdIsm, "ISM-1080", "ISM-1080, Guidelines for cryptography",
            "Approved encryption for stored data",
            "Use an ASD-approved algorithm when encrypting stored data. This storage reported no encryption at all.",
            static f => f.Sensitive && f.Unencrypted, NeedsJudgement: true),
        new(AsdIsm, "ISM-1271", "ISM-1271, Guidelines for database systems",
            "Limit what can connect to a database",
            "Use network access controls so that only the systems that need a database server can connect to it.",
            static f => f.Sensitive && f.OpenNetwork),
        new(AsdIsm, "ISM-1402", "ISM-1402, Guidelines for system access",
            "Protect stored credentials",
            "Keep credentials in a password manager or hardware security module, or store them only as salted hashes.",
            static f => f.Secret),
        new(AsdIsm, "ISM-1572", "ISM-1572, Guidelines for procurement and outsourcing",
            "Agree where data will be held",
            "Record in the contract with each service provider the regions where your data will be processed and stored.",
            static f => f.Sensitive && f.Overseas, NeedsJudgement: true),
        new(AsdIsm, "ISM-1852", "ISM-1852, Guidelines for system access",
            "Limit access to what each person needs",
            "Limit each user's access to what they need for their duties.",
            static f => f.Sensitive && f.TooWidelyShared),
        new(AsdIsm, "ISM-2144", "ISM-2144, Guidelines for system access",
            "Change credentials found in the clear",
            "Change the static credentials an application uses when they are found stored in the clear.",
            static f => f.Secret),

        // APRA CPS 234
        new(ApraCps234, "CPS-234-20", "CPS 234, paragraph 20",
            "Classify information assets by criticality and sensitivity",
            "Classify information assets, including those others manage for you, by how critical and sensitive they are.",
            static f => f.Sensitive && (f.Unlabelled || f.MarkedAboveLocation || f.StrayCopy), NeedsJudgement: true),
        new(ApraCps234, "CPS-234-21", "CPS 234, paragraph 21",
            "Controls that match how sensitive the information is",
            "Protect information assets with timely controls that match their sensitivity, the threats to them and their stage of life, through to disposal.",
            static f => f.Secret || (f.Sensitive && (f.TooWidelyShared || f.PoorlyProtected || f.StrayCopy))),
        new(ApraCps234, "CPS-234-22", "CPS 234, paragraphs 16 and 22",
            "Check the security of parties that manage your information",
            "If a third party manages your information assets, assess its security capability and the design of its controls.",
            static f => f.Sensitive && f.Outsiders, NeedsJudgement: true),
        new(ApraCps234, "CPS-234-35", "CPS 234, paragraph 35",
            "Notify APRA of material incidents",
            "Tell APRA within 72 hours of becoming aware of an information security incident that is material, or that another regulator has been told about.",
            static f => f.Sensitive && f.Public, NeedsJudgement: true),

        // SOCI Act and CIRMP Rules
        new(SociCirmp, "CIRMP-6D", "CIRMP Rules, section 6(d)",
            "Sensitive operational information held overseas",
            "Treat storing or processing sensitive operational information outside Australia as a material risk in your program.",
            static f => f.Sensitive && f.Overseas, NeedsJudgement: true),
        new(SociCirmp, "CIRMP-6F", "SOCI Act, section 9(7), and CIRMP Rules, section 6(f)",
            "Systems that hold business critical data",
            "If a data store counts as part of your critical infrastructure asset, cover the risks to it in your program. Personal information about 20,000 people or more is one thing that can make it count.",
            static f => f.PersonalInformation && (f.TooWidelyShared || f.PoorlyProtected), NeedsJudgement: true),
        new(SociCirmp, "CIRMP-8", "CIRMP Rules, section 8(2)",
            "Reduce cyber and information security risks to the asset",
            "Reduce, as far as is reasonably practicable, the risk of someone improperly reaching information or systems related to the asset.",
            static f => f.Secret || (f.Sensitive && f.TooWidelyShared)),

        // ASD Essential Eight and ASD Essentials
        new(EssentialEight, "E8-ADMIN-PRIV", "Essential Eight, Restrict administrative privileges, Maturity Level Two",
            "Manage service and administrator credentials",
            "Keep the credentials of service and administrator accounts long, unique, unpredictable and managed.",
            static f => f.ServiceCredential, NeedsJudgement: true),
        new(EssentialEight, "ESSENTIALS-PRO-13", "ASD Essentials for enterprise IT, PRO-13",
            "Find exposed secrets and store them securely",
            "Scan file shares, code and collaboration tools for keys and passwords, and keep them in an approved secure store.",
            static f => f.Secret),

        // State policies
        new(StateCyberAu, "NSW-CSP-1.8", "NSW Cyber Security Policy 2026-2027, requirement 1.8",
            "NSW: know what sensitive data you hold, and dispose of it",
            "Keep an inventory of sensitive data, decide how long to keep it, and dispose of it securely.",
            static f => (f.PersonalInformation || f.Marked) && f.StrayCopy, NeedsJudgement: true),
        new(StateCyberAu, "NSW-CSP-3.2", "NSW Cyber Security Policy 2026-2027, requirement 3.2",
            "NSW: authorised access only",
            "Use access controls so that only authorised people have access.",
            static f => f.Sensitive && f.TooWidelyShared),
        new(StateCyberAu, "NSW-CSP-3.12", "NSW Cyber Security Policy 2026-2027, requirement 3.12.2",
            "NSW: encrypt stored data",
            "Encrypt stored data with an ASD-approved algorithm.",
            static f => f.Sensitive && f.Unencrypted),
        new(StateCyberAu, "VIC-VPDSS-4", "Victorian Protective Data Security Standards 2.0, Standard 4",
            "Victoria: control access to public sector information",
            "Run an access process that limits people to the information their role needs.",
            static f => (f.PersonalInformation || f.Marked) && f.TooWidelyShared),
        new(StateCyberAu, "QLD-IS18", "Queensland IS18 v10.0.0, reporting requirement 3",
            "Queensland: report plans to store information overseas",
            "Tell the Cyber Security Unit before storing medium or high impact information outside Australia.",
            static f => (f.PersonalInformation || f.Marked) && f.Overseas, NeedsJudgement: true),

        // Health and NDIS
        new(HealthRecordsAu, "HI-ACT-27", "Healthcare Identifiers Act 2010, section 27",
            "Protection of healthcare identifiers",
            "Take reasonable steps to protect healthcare identifiers from misuse, loss and unauthorised access.",
            static f => f.HealthcareIdentifier && (f.TooWidelyShared || f.PoorlyProtected)),
        new(HealthRecordsAu, "NSW-HPP-5", "Health Records and Information Privacy Act 2002 (NSW), Health Privacy Principle 5",
            "NSW: retention and security of health information",
            "Protect health information with reasonable safeguards, keep it no longer than necessary, and dispose of it securely.",
            static f => f.HealthInformation && (f.TooWidelyShared || f.PoorlyProtected || f.StrayCopy)),
        new(HealthRecordsAu, "VIC-HPP-4", "Health Records Act 2001 (Vic), Health Privacy Principle 4",
            "Victoria: security and retention of health information",
            "Take reasonable steps to protect health information, and delete it only when the retention rules allow.",
            static f => f.HealthInformation && (f.TooWidelyShared || f.PoorlyProtected)),
        new(HealthRecordsAu, "NDIS-PS-INFO", "NDIS Practice Standards, Core module, Information management",
            "Keep participant information confidential",
            "Keep each participant's information accurate, current and confidential.",
            static f => f.NdisNumber && (f.TooWidelyShared || f.StrayCopy)),

        // Defence industry
        new(DefenceDisp, "DSPF-10.1", "Defence Security Principles Framework, Control 10.1",
            "Protect Defence information according to its marking",
            "Protect Defence information with controls that match its marking.",
            static f => f.Marked && (f.TooWidelyShared || f.MarkedAboveLocation || f.StrayCopy), NeedsJudgement: true),
        new(DefenceDisp, "DSPF-16.1", "Defence Security Principles Framework, Control 16.1, paragraph 61",
            "Limit Defence information to people who need to know",
            "Apply the need-to-know principle to Defence information, including among cleared staff.",
            static f => f.Marked && f.TooWidelyShared),
        new(DefenceDisp, "DSPF-23.1", "Defence Security Principles Framework, Control 23.1",
            "Use accredited systems for PROTECTED information and above",
            "Keep Defence information marked PROTECTED or higher only on accredited systems.",
            static f => f.ProtectedOrAbove && (f.MarkedAboveLocation || f.Public || f.Overseas), NeedsJudgement: true),

        // Consumer Data Right
        new(CdrOpenBanking, "CDR-2.2-ACCESS", "CDR Rules, Schedule 2, clause 2.2, item 1",
            "Limit access to CDR data",
            "Accredited data recipients must limit access to CDR data to people who need it.",
            static f => f.BankingDetails && f.TooWidelyShared),
        new(CdrOpenBanking, "CDR-2.2-ENCRYPTION", "CDR Rules, Schedule 2, clause 2.2, item 2",
            "Encrypt CDR data and protect its keys",
            "Accredited data recipients must encrypt stored CDR data and keep cryptographic keys securely.",
            static f => (f.BankingDetails && f.Unencrypted) || f.PrivateKey),
        new(CdrOpenBanking, "CDR-PS-8", "Competition and Consumer Act 2010, section 56EK (Privacy Safeguard 8)",
            "Overseas disclosure of CDR data",
            "Do not disclose CDR data overseas unless one of the listed conditions is met.",
            static f => f.BankingDetails && (f.Overseas || f.Public), NeedsJudgement: true),
        new(CdrOpenBanking, "CDR-PS-12", "Competition and Consumer Act 2010, section 56EO(2) (Privacy Safeguard 12)",
            "Delete CDR data no longer needed",
            "Destroy or de-identify CDR data you no longer need, unless the law requires you to keep it.",
            static f => f.BankingDetails && f.StrayCopy, NeedsJudgement: true),

        // APRA CPS 230
        new(ApraCps230, "CPS-230-28", "CPS 230, paragraphs 24 and 28",
            "Control technology and data risks",
            "Put working internal controls in place for operational risks, including technology and data risks, and meet CPS 234.",
            static f => f.Secret || (f.Sensitive && (f.TooWidelyShared || f.PoorlyProtected))),
        new(ApraCps230, "CPS-230-60", "CPS 230, paragraphs 52(b) and 60",
            "Tell APRA before a material offshoring arrangement",
            "Assess the risks of where a service provider operates, and notify APRA before entering a material offshoring arrangement.",
            static f => f.Sensitive && f.Overseas, NeedsJudgement: true),

        // Digital ID
        new(DigitalId, "DIGITAL-ID-4.1", "Digital ID (Accreditation) Rules 2024, rule 4.1",
            "Prevent and detect cyber security incidents",
            "Accredited entities must take reasonable steps to prevent, detect and deal with cyber security incidents.",
            static f => f.Secret || (f.IdentityDocument && f.TooWidelyShared)),
        new(DigitalId, "DIGITAL-ID-4.21", "Digital ID (Accreditation) Rules 2024, rule 4.21",
            "Encrypt personal information",
            "Accredited entities must protect personal information with approved cryptography when it is stored and sent.",
            static f => f.IdentityDocument && f.Unencrypted),
        new(DigitalId, "DIGITAL-ID-4.23", "Digital ID (Accreditation) Rules 2024, rule 4.23",
            "Manage cryptographic keys",
            "Accredited entities must have and follow secure processes for managing cryptographic keys throughout their life.",
            static f => f.PrivateKey),
        new(DigitalId, "DIGITAL-ID-S136", "Digital ID Act 2024, section 136",
            "Destroy personal information no longer required",
            "Entities in the government system must destroy or de-identify personal information they no longer have a legal basis to keep.",
            static f => f.IdentityDocument && f.StrayCopy, NeedsJudgement: true),
    ];

    /// <summary>The frameworks a workspace has said apply to it, or all of them if it has not said.</summary>
    public static IReadOnlySet<string> Applicable(IReadOnlyList<string>? chosen) =>
        chosen is { Count: > 0 }
            ? new HashSet<string>(chosen.Where(FrameworkLabels.ContainsKey), StringComparer.Ordinal)
            : new HashSet<string>(FrameworkLabels.Keys, StringComparer.Ordinal);

    public static IReadOnlyList<ComplianceControlDefinition> ControlsFor(FindingFacts facts, IReadOnlyList<string>? frameworks = null)
    {
        var applicable = Applicable(frameworks);
        return Controls.Where(c => applicable.Contains(c.Framework) && c.Applies(facts)).ToList();
    }
}
