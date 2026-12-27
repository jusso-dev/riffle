using System.Collections.Concurrent;
using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Classifiers;

public sealed record ClassifyOptions(
    int MaxBytes = DocumentExtractor.DefaultMaxBytes,
    int MaxHitsPerRule = 50,
    IReadOnlyList<CustomClassifierRule>? CustomRules = null,
    IReadOnlyDictionary<string, string>? PurviewLabelPspfMap = null,
    FileParts? Parts = null,
    RangedFile? Ranged = null,
    IPictureReader? Pictures = null);

/// <summary>
/// High-precision Australian sensitive data, credential, and PSPF protective marking
/// classifier using .NET 11 [GeneratedRegex] source generators (100% Native AOT compatible).
/// </summary>
public static partial class AustralianClassifierEngine
{
    private static readonly HashSet<string> AwsDocExampleKeys = new(StringComparer.Ordinal)
    {
        "AKIAIOSFODNN7EXAMPLE",
        "AKIAI44QH8DHBEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    };

    private static readonly Dictionary<string, int> RulePriority = new(StringComparer.Ordinal)
    {
        [ClassifierRuleIds.SecretPemPrivateKey] = 100,
        [ClassifierRuleIds.SecretGcpServiceAccount] = 96,
        [ClassifierRuleIds.SecretAzureCredential] = 95,
        [ClassifierRuleIds.SecretDbConnectionString] = 94,
        [ClassifierRuleIds.SecretJwt] = 92,
        [ClassifierRuleIds.SecretGithubToken] = 90,
        [ClassifierRuleIds.SecretSaasApiToken] = 89,
        [ClassifierRuleIds.SecretAwsAccessKey] = 88,
        [ClassifierRuleIds.SecretAwsSecretKey] = 86,
        [ClassifierRuleIds.SecretPassword] = 85, // After every kind that says what the password is for.
        [ClassifierRuleIds.AuIhi] = 84,
        [ClassifierRuleIds.AuHpi] = 83,
        [ClassifierRuleIds.PaymentCardLuhn] = 82,
        [ClassifierRuleIds.AuMedicare] = 80,
        [ClassifierRuleIds.AuSuperUsi] = 79,
        [ClassifierRuleIds.AuAbn] = 78,
        [ClassifierRuleIds.AuDin] = 77,
        [ClassifierRuleIds.AuBsbAccount] = 75,
        [ClassifierRuleIds.AuNdis] = 73,
        [ClassifierRuleIds.AuTfn] = 72,
        [ClassifierRuleIds.AuAcn] = 70,
        [ClassifierRuleIds.AuDva] = 69,
        [ClassifierRuleIds.AuCrn] = 69,
        [ClassifierRuleIds.AuVisaGrant] = 68,
        [ClassifierRuleIds.AuDriverLicence] = 68,
        [ClassifierRuleIds.AuPassport] = 66,
        [ClassifierRuleIds.PspfMarking] = 60,
        [ClassifierRuleIds.CustomRule] = 50,
        [ClassifierRuleIds.HealthInformation] = 21,
        [ClassifierRuleIds.SensitiveInformation] = 21,
        [ClassifierRuleIds.AuStudentId] = 60,
        [ClassifierRuleIds.ContactDetails] = 20,
    };

    private static readonly (string Code, string[] Tokens)[] JurisdictionTokens =
    [
        ("NSW", ["nsw", "new south wales"]),
        ("VIC", ["vic", "victoria"]),
        ("QLD", ["qld", "queensland"]),
        ("WA", ["wa", "western australia"]),
        ("SA", ["sa", "south australia"]),
        ("TAS", ["tas", "tasmania"]),
        ("ACT", ["act", "australian capital territory"]),
        ("NT", ["nt", "northern territory"]),
    ];

    public static ClassificationResult ClassifyText(
        string text,
        string filename = "input.txt",
        string? mimeType = null,
        ClassifyOptions? options = null)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        return ClassifyBuffer(bytes, filename, mimeType, options);
    }

    public static ClassificationResult ClassifyBuffer(
        ReadOnlyMemory<byte> rawBytes,
        string filename,
        string? mimeType = null,
        ClassifyOptions? options = null)
    {
        var opts = options ?? new ClassifyOptions();
        var extraction = opts.Ranged is { } ranged ? DocumentExtractor.Extract(ranged, opts.Pictures)
            : opts.Parts is { } parts ? DocumentExtractor.Extract(parts, filename, opts.MaxBytes, opts.Pictures)
            : DocumentExtractor.Extract(rawBytes, filename, mimeType, opts.MaxBytes, opts.Pictures);

        var pspfResult = PspfDetector.Detect(extraction.Segments, extraction.MipLabels, filename, opts.PurviewLabelPspfMap);
        var allHits = new List<ClassifierHit>(pspfResult.Hits);
        var warnings = new List<string>(extraction.Warnings);
        var missed = extraction.Truncated;

        var forms = extraction.Segments
            .Where(static s => s.Source.EndsWith("csv:rows", StringComparison.Ordinal))
            .Select(static s => new ExtractedSegment($"{s.Source}:structured:kv", TableText.LabelledValues(s.Text), s.Place));
        var places = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var segment in extraction.Segments.Concat(forms))
        {
            places[segment.Source] = segment.Place;
            if (string.IsNullOrEmpty(segment.Text)) continue;
            if (segment.Source == "kv:pspf-comments" ||
                segment.Source.EndsWith(":kv:pspf-comments", StringComparison.Ordinal)) continue;
            var isStructuredRow = segment.Source is "csv:rows" or "structured:kv" ||
                                  segment.Source.EndsWith(":csv:rows", StringComparison.Ordinal) ||
                                  segment.Source.EndsWith(":structured:kv", StringComparison.Ordinal) ||
                                  segment.Source.StartsWith("xml:cdata:", StringComparison.Ordinal) ||
                                  segment.Source.Contains(":xml:cdata:", StringComparison.Ordinal);
            missed |= ScanSegment(segment.Text, segment.Source, isStructuredRow, opts, allHits, warnings, filename);
        }

        var (resolved, counts, foundIn) = Resolve(allHits, opts.MaxHitsPerRule, places);
        var textLength = extraction.Segments.Sum(static s => s.Text.Length);

        return BuildResult(
            extraction.Format,
            extraction.BytesInspected,
            textLength,
            missed,
            resolved,
            counts,
            pspfResult.Summary,
            warnings) with { FoundIn = foundIn.Count == 0 ? null : foundIn.Take(MostParts).ToList(), FoundInCount = foundIn.Count };
    }

    /// <summary>How many parts of a file to name.</summary>
    private const int MostParts = 20;

    /// <summary>The result for a file that is listed and not opened. Its name can still carry a marking.</summary>
    public static ClassificationResult NotOpened(string filename, string kind, IReadOnlyDictionary<string, string>? purviewLabels = null)
    {
        var pspf = PspfDetector.Detect([], [], filename, purviewLabels);
        var (hits, counts, _) = Resolve([.. pspf.Hits], new ClassifyOptions().MaxHitsPerRule);
        return BuildResult($"binary-skipped:{kind}", 0, 0, false, hits, counts, pspf.Summary, [$"Riffle does not open {kind}, so nothing in the file has been checked"]);
    }

    internal static ClassificationResult BuildResult(
        string format,
        int bytesInspected,
        int textLength,
        bool truncated,
        IReadOnlyList<ClassifierHit> hits,
        Dictionary<string, int> counts,
        PspfMarkingSummary pspf,
        IReadOnlyList<string> warnings)
    {
        string? highestSeverity = null;
        var highestRank = 0;

        foreach (var hit in hits)
        {
            var rank = Severities.Rank(hit.Severity);
            if (rank > highestRank)
            {
                highestRank = rank;
                highestSeverity = hit.Severity;
            }
        }

        var uniqueRuleIds = counts.Keys
            .OrderByDescending(static k => RulePriority.GetValueOrDefault(k, 10))
            .ThenBy(static k => k, StringComparer.Ordinal)
            .ToList();

        return new ClassificationResult(
            FormatInspected: format,
            BytesInspected: bytesInspected,
            TextLength: textLength,
            Truncated: truncated,
            Hits: hits,
            UniqueRuleIds: uniqueRuleIds,
            CountsByRule: counts,
            HighestSeverity: highestSeverity,
            Pspf: pspf,
            Warnings: warnings);
    }

    /// <summary>Runs every rule over one piece of text. True when a rule could not finish.</summary>
    private static bool ScanSegment(
        string text,
        string source,
        bool isCsvRow,
        ClassifyOptions opts,
        List<ClassifierHit> hits,
        List<string> warnings,
        string filename = "")
    {
        // 1. Secrets & Cryptographic Material (highest priority)
        ScanPemPrivateKeys(text, source, hits);
        ScanGcpServiceAccountKeys(text, source, hits);
        ScanAzureCredentials(text, source, hits);
        ScanDatabaseConnectionStrings(text, source, hits);
        ScanGithubTokens(text, source, hits);
        ScanSaasApiTokens(text, source, isCsvRow, hits);
        ScanDevOpsConfigCredentials(text, source, hits, filename);
        ScanJwtTokens(text, source, hits);
        ScanAwsAccessKeys(text, source, hits);
        ScanAwsSecretKeys(text, source, isCsvRow, hits);
        PasswordRule.Scan(text, source, hits);

        // 2. Australian Identifiers & Financial Data
        ScanAuIhiNumbers(text, source, hits);
        ScanAuHpiNumbers(text, source, hits);
        ScanAuMedicareProviderNumbers(text, source, isCsvRow, hits);
        ScanAuPbsPrescriberNumbers(text, source, isCsvRow, hits);
        ScanPaymentCards(text, source, isCsvRow, hits);
        ScanMedicareNumbers(text, source, isCsvRow, hits);
        ScanAuSuperUsiNumbers(text, source, isCsvRow, hits);
        ScanAbnNumbers(text, source, isCsvRow, hits);
        ScanAuDinNumbers(text, source, isCsvRow, hits);
        ScanAuNdisNumbers(text, source, isCsvRow, hits);
        ScanStudentIdentifiers(text, source, isCsvRow, hits);
        ScanBsbAndBankAccounts(text, source, hits);
        ScanTfnNumbers(text, source, isCsvRow, hits);
        ScanTfnInBoxes(text, source, hits);
        ScanAcnNumbers(text, source, isCsvRow, hits);
        ScanAuCrnNumbers(text, source, isCsvRow, hits);
        ScanAuDvaNumbers(text, source, isCsvRow, hits);
        ScanAuVisaGrantNumbers(text, source, isCsvRow, hits);
        ScanDriverLicences(text, source, isCsvRow, hits);
        if (isCsvRow) PeopleRule.Scan(text, source, hits);
        else HealthRecordRule.Scan(text, source, hits);
        ScanAustralianPassports(text, source, isCsvRow, hits);

        // 3. Optional Custom Organisational Rules
        if (opts.CustomRules is { Count: > 0 })
        {
            return ScanCustomRules(text, source, opts.CustomRules, hits, warnings);
        }

        return false;
    }

    private static void ScanPemPrivateKeys(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in PemPrivateKeyRegex().Matches(text))
        {
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        // Also detect base64-encoded PEM/PGP private keys (e.g. kubeconfig client-key-data, K8s Secrets, Terraform state)
        Span<byte> decoded = stackalloc byte[72];
        foreach (Match m in Base64PemHeaderRegex().Matches(text))
        {
            var token = m.Value;
            var decodeLen = Math.Min(token.Length, 96);
            decodeLen -= decodeLen % 4;
            if (decodeLen < 32) continue;

            if (!Convert.TryFromBase64String(token[..decodeLen], decoded, out var bytesWritten) || bytesWritten < 24)
            {
                continue;
            }

            var headerText = Encoding.ASCII.GetString(decoded[..bytesWritten]);
            if (!headerText.StartsWith("-----BEGIN ", StringComparison.Ordinal) ||
                (!headerText.Contains("PRIVATE KEY-----", StringComparison.Ordinal) &&
                 !headerText.Contains("PGP PRIVATE KEY BLOCK-----", StringComparison.Ordinal)))
            {
                continue;
            }

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: "[REDACTED PRIVATE KEY]",
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"b64:{token}"),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        // Detect verified binary keystores (KeePass .kdbx, Java KeyStore .jks, PKCS#12 .p12/.pfx)
        const string keystorePrefix = "RIFFLE_BINARY_KEYSTORE_DETECTED:";
        if (source == "keystore:binary-magic" && text.StartsWith(keystorePrefix, StringComparison.Ordinal))
        {
            var kind = text[keystorePrefix.Length..].Trim().ToUpperInvariant();
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: $"[REDACTED BINARY KEYSTORE ({kind})]",
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"keystore:{kind}"),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: 0,
                OffsetEnd: text.Length));
            return;
        }

        // Also detect Windows / Defence PuTTY .ppk v2/v3 private key files
        if (text.Contains("PuTTY-User-Key-File-", StringComparison.Ordinal) &&
            text.Contains("Private-Lines:", StringComparison.Ordinal))
        {
            foreach (Match m in PuttyPrivateKeyRegex().Matches(text))
            {
                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED PRIVATE KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"ppk:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // Detect OpenVPN Static / TLS-Auth / TLS-Crypt shared keys (.ovpn profiles)
        if (text.Holds("OpenVPN Static key") ||
            text.Holds("<tls-auth>") ||
            text.Holds("<tls-crypt"))
        {
            foreach (Match m in OpenVpnStaticKeyRegex().Matches(text))
            {
                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED OPENVPN STATIC KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"ovpn:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // Detect WireGuard VPN PrivateKey / PresharedKey (exact 32-byte Base64 Curve25519 key; PublicKey strictly ignored)
        if (text.Holds("PrivateKey") ||
            text.Holds("PresharedKey"))
        {
            Span<byte> wgBytes = stackalloc byte[32];
            foreach (Match m in WireGuardPrivateKeyRegex().Matches(text))
            {
                var keyVal = m.Groups["key"].Value;
                if (!Convert.TryFromBase64String(keyVal, wgBytes, out var written) || written != 32)
                {
                    continue;
                }

                if (AustralianChecksums.IsLikelyPlaceholderSecret(keyVal) ||
                    AustralianChecksums.ShannonEntropy(keyVal) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED WIREGUARD KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"wg:{keyVal}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // Detect age / SOPS Bech32 private keys (AGE-SECRET-KEY-1...; public age1... keys strictly ignored)
        if (text.Contains("AGE-SECRET-KEY-1", StringComparison.Ordinal))
        {
            foreach (Match m in AgeSecretKeyRegex().Matches(text))
            {
                if (AustralianChecksums.ShannonEntropy(m.Value[16..]) < 3.2) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AGE PRIVATE KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"age:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }
    }

    private static void ScanGcpServiceAccountKeys(string text, string source, List<ClassifierHit> hits)
    {
        if (!text.Holds("service_account") ||
            !text.Holds("gserviceaccount.com"))
        {
            return;
        }

        // Confirm private key material or private_key_id is present alongside the service account email
        var hasKeyIndicator = text.Contains("BEGIN PRIVATE KEY", StringComparison.Ordinal) ||
                              text.Contains("BEGIN RSA PRIVATE KEY", StringComparison.Ordinal) ||
                              text.Holds("private_key_id") ||
                              text.Holds("private key id");
        if (!hasKeyIndicator) return;

        var emailMatch = GcpServiceAccountEmailRegex().Match(text);
        if (!emailMatch.Success) return;

        hits.Add(new ClassifierHit(
            RuleId: ClassifierRuleIds.SecretGcpServiceAccount,
            RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretGcpServiceAccount),
            Category: "secret",
            Severity: Severities.Critical,
            Confidence: "high",
            MaskedValue: "[REDACTED GCP SERVICE ACCOUNT KEY]",
            ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretGcpServiceAccount, emailMatch.Value),
            ChecksumVerified: false,
            ContextMatched: true,
            Jurisdiction: null,
            SourceSegment: source,
            OffsetStart: emailMatch.Index,
            OffsetEnd: emailMatch.Index + emailMatch.Length));
    }

    private static void ScanAzureCredentials(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in AzureConnectionStringRegex().Matches(text))
        {
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretAzureCredential,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        foreach (Match m in AzureSasTokenRegex().Matches(text))
        {
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretAzureCredential,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: "[REDACTED AZURE CREDENTIAL]",
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        foreach (Match m in AzureEntraSecretRegex().Matches(text))
        {
            var secretVal = m.Groups["secret"].Value;
            if (AustralianChecksums.ShannonEntropy(secretVal) < 3.4) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretAzureCredential,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(secretVal),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, secretVal),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        if (text.Holds("SharedAccessKey="))
        {
            foreach (Match m in AzureServiceBusConnectionRegex().Matches(text))
            {
                var key = m.Groups["key"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(key) ||
                    AustralianChecksums.ShannonEntropy(key) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretAzureCredential,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AZURE SERVICE BUS CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, $"az-sb:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        if (text.Holds("AccountEndpoint=") &&
            text.Holds("AccountKey="))
        {
            foreach (Match m in AzureCosmosConnectionRegex().Matches(text))
            {
                var key = m.Groups["key"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(key) ||
                    AustralianChecksums.ShannonEntropy(key) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretAzureCredential,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AZURE COSMOS DB CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, $"az-cosmos:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }
    }

    private static void ScanDatabaseConnectionStrings(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in DbUriConnectionRegex().Matches(text))
        {
            var password = m.Groups["pwd"].Value;
            if (AustralianChecksums.IsLikelyPlaceholderSecret(password)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretDbConnectionString,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: "[REDACTED DB CONNECTION STRING]",
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        foreach (Match m in AdoNetConnectionRegex().Matches(text))
        {
            var password = m.Groups["pwd"].Value;
            if (AustralianChecksums.IsLikelyPlaceholderSecret(password)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretDbConnectionString,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: "[REDACTED DB CONNECTION STRING]",
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        if (text.Holds("jdbc:") && text.Contains('?'))
        {
            foreach (Match m in JdbcQueryConnectionRegex().Matches(text))
            {
                var password = m.Groups["pwd"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(password)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretDbConnectionString,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED DB CONNECTION STRING]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, m.Value),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        if (text.Contains("://", StringComparison.Ordinal) && text.Contains('@'))
        {
            foreach (Match m in ServiceCredentialUriRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value;
                var host = m.Groups["host"].Value.ToLowerInvariant();
                if (host is "localhost" or "127.0.0.1" or "example.com" or "example.org" or "example.net" ||
                    host.EndsWith(".example", StringComparison.Ordinal) ||
                    host.EndsWith(".example.com", StringComparison.Ordinal))
                {
                    continue;
                }

                if (AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretDbConnectionString,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED SERVICE CREDENTIAL URI]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, $"svc-uri:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }
    }

    private static void ScanAuIhiNumbers(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in AuIhiRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuIhi(digits)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuIhi,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuIhi),
                Category: "pii",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuIhi, digits),
                ChecksumVerified: true,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAuHpiNumbers(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in AuHpiRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuHpi(digits)) continue;

            var kind = digits.StartsWith("800361", StringComparison.Ordinal) ? "HPI-I" : "HPI-O";
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuHpi,
                RuleName: $"{ClassifierRuleIds.Label(ClassifierRuleIds.AuHpi)} ({kind})",
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuHpi, digits),
                ChecksumVerified: true,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAuMedicareProviderNumbers(string text, string source, bool isStructuredRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AuMedicareProviderRegex().Matches(text))
        {
            if (!AustralianChecksums.ValidateAuMedicareProviderNumber(m.Value)) continue;

            var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isStructuredRow);
            if (!AuMedicareProviderContextRegex().IsMatch(ctx)) continue;

            var norm = m.Value.ToUpperInvariant();
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuHpi,
                RuleName: "Australian Medicare Provider Number",
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(norm),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuHpi, $"mpn:{norm}"),
                ChecksumVerified: true,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAuPbsPrescriberNumbers(string text, string source, bool isStructuredRow, List<ClassifierHit> hits)
    {
        if (!text.Holds("prescriber") &&
            !text.Holds("pbs"))
        {
            return;
        }

        foreach (Match m in AuPbsPrescriberRegex().Matches(text))
        {
            var digits = m.Value;
            if (AustralianChecksums.IsAllSameDigit(digits) || digits is "1234567" or "7654321" or "0123456")
            {
                continue;
            }

            var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isStructuredRow);
            if (!AuPbsPrescriberContextRegex().IsMatch(ctx)) continue;
            if (NegativeNumericContextRegex().IsMatch(ctx)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuHpi,
                RuleName: "Australian PBS Prescriber Number",
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuHpi, $"pbs:{digits}"),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAuVisaGrantNumbers(string text, string source, bool isStructuredRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AuVisaGrantRegex().Matches(text))
        {
            if (m.Index > 0 && text[m.Index - 1] == '.') continue;
            var endIdx = m.Index + m.Length;
            if (endIdx < text.Length && text[endIdx] == '.') continue;

            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (digits.Length != 13 || AustralianChecksums.IsAllSameDigit(digits)) continue;

            var ctx = GetLocalContext(text, m.Index, endIdx, isStructuredRow);
            if (!AuVisaGrantContextRegex().IsMatch(ctx)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuVisaGrant,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuVisaGrant),
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuVisaGrant, digits),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanAuSuperUsiNumbers(string text, string source, bool isStructuredRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AuSuperUsiRegex().Matches(text))
        {
            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isStructuredRow);
            if (!AuSuperUsiContextRegex().IsMatch(ctx)) continue;

            if (!AustralianChecksums.ValidateAuSuperUsi(m.Value)) continue;

            var norm = m.Value.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant();
            var isAbnBased = norm.Length == 14;
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuSuperUsi,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuSuperUsi),
                Category: "financial",
                Severity: Severities.Medium,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(norm),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuSuperUsi, norm),
                ChecksumVerified: isAbnBased,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanAuCrnNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AuCrnRegex().Matches(text))
        {
            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            if (!AuCrnContextRegex().IsMatch(ctx)) continue;

            var norm = m.Value.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant();
            if (AustralianChecksums.IsAllSameDigit(norm.AsSpan(0, 9))) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuCrn,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuCrn),
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(norm),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuCrn, norm),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanAuDvaNumbers(string text, string source, bool isStructuredRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AuDvaRegex().Matches(text))
        {
            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isStructuredRow);
            if (!AuDvaContextRegex().IsMatch(ctx)) continue;

            var norm = m.Value.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant();
            if (norm.Length is < 6 or > 9) continue;

            var digits = AustralianChecksums.DigitsOnly(norm);
            if (digits.Length is < 4 or > 7 || AustralianChecksums.IsAllSameDigit(digits)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuDva,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuDva),
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(norm),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuDva, norm),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanGithubTokens(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in GithubTokenRegex().Matches(text))
        {
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretGithubToken,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretGithubToken),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretGithubToken, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    // Every character a vendor token can contain, and the length of the shortest one.
    private static readonly SearchValues<char> TokenCharacters = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-./:$+=");
    private const int ShortestToken = 20;

    /// <summary>
    /// Applies a token pattern only where a token could be. A token is one long unbroken run of
    /// characters, which ordinary text rarely contains, so most of a document can be passed over.
    /// </summary>
    private static List<(string Value, int Index, int Length)> MatchesInLongRuns(Regex pattern, string text)
    {
        var matches = new List<(string, int, int)>();
        var span = text.AsSpan();
        for (var at = 0; at < span.Length;)
        {
            var start = span[at..].IndexOfAny(TokenCharacters);
            if (start < 0) break;
            start += at;
            var length = span[start..].IndexOfAnyExcept(TokenCharacters);
            if (length < 0) length = span.Length - start;
            if (length >= ShortestToken)
            {
                foreach (var match in pattern.EnumerateMatches(span.Slice(start, length))) matches.Add((text.Substring(start + match.Index, match.Length), start + match.Index, match.Length));
            }

            at = start + length;
        }

        return matches;
    }

    private static void ScanSaasApiTokens(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (var m in MatchesInLongRuns(SaasApiTokenRegex(), text))
        {
            if (AustralianChecksums.IsLikelyPlaceholderSecret(m.Value)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretSaasApiToken,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        foreach (var m in MatchesInLongRuns(SlackWebhookRegex(), text))
        {
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretSaasApiToken,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        foreach (Match m in CloudflareApiTokenRegex().Matches(text))
        {
            var token = m.Groups["token"].Value;
            if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.5)
            {
                continue;
            }

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretSaasApiToken,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, token),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        foreach (Match m in TwilioApiKeyRegex().Matches(text))
        {
            var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isCsvRow);
            if (!ctx.Contains("twilio", StringComparison.OrdinalIgnoreCase)) continue;
            if (AustralianChecksums.IsLikelyPlaceholderSecret(m.Value)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretSaasApiToken,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        if (text.Holds("datadog") ||
            text.Holds("dd_api") ||
            text.Holds("dd_app") ||
            text.Holds("dd api") ||
            text.Holds("dd app"))
        {
            foreach (Match m in DatadogApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.2) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"dd:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        if (text.Holds("SSWS") ||
            text.Holds("okta"))
        {
            foreach (Match m in OktaApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED OKTA API TOKEN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"okta:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        if (text.Holds("mailgun"))
        {
            foreach (Match m in MailgunApiKeyRegex().Matches(text))
            {
                var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isCsvRow);
                if (!ctx.Contains("mailgun", StringComparison.OrdinalIgnoreCase)) continue;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(m.Value) || AustralianChecksums.ShannonEntropy(m.Value[4..]) < 3.0) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"mg:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        if (text.Holds("telegram") ||
            text.Holds("bot"))
        {
            foreach (Match m in TelegramBotTokenRegex().Matches(text))
            {
                var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isCsvRow);
                if (!ctx.Contains("telegram", StringComparison.OrdinalIgnoreCase) && !ctx.Contains("bot", StringComparison.OrdinalIgnoreCase)) continue;
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED TELEGRAM BOT TOKEN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"tg:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }
    }

    private static void ScanDevOpsConfigCredentials(string text, string source, List<ClassifierHit> hits, string filename = "")
    {
        // 1. Docker config.json & Kubernetes .dockerconfigjson Base64 registry auth ("user:password")
        if (text.Holds("auths"))
        {
            foreach (Match m in DockerConfigAuthRegex().Matches(text))
            {
                var b64 = m.Groups["b64"].Value;
                if (!TryVerifyBase64UserPass(b64)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED DOCKER REGISTRY CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"docker-auth:{b64}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 2. .npmrc registry auth tokens (//registry.npmjs.org/:_authToken=...)
        if (text.Contains("_authToken", StringComparison.Ordinal))
        {
            foreach (Match m in NpmrcAuthTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (token.StartsWith("${", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(token) ||
                    AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"npmrc:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 3. .netrc / _netrc plaintext machine passwords
        if (text.Holds("machine") &&
            text.Holds("password"))
        {
            foreach (Match m in NetrcPasswordRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(pwd) || AustralianChecksums.ShannonEntropy(pwd) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED NETRC CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"netrc:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 4. Embedded HTTP/HTTPS URL credentials (.git-credentials, curl scripts)
        if (text.Contains("://", StringComparison.Ordinal) && text.Contains('@'))
        {
            foreach (Match m in HttpCredentialUrlRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value;
                var host = m.Groups["host"].Value.ToLowerInvariant();
                if (host is "localhost" or "127.0.0.1" or "example.com" or "example.org" or "example.net" ||
                    host.EndsWith(".example", StringComparison.Ordinal) ||
                    host.EndsWith(".example.com", StringComparison.Ordinal))
                {
                    continue;
                }

                if (AustralianChecksums.IsLikelyPlaceholderSecret(pwd) || AustralianChecksums.ShannonEntropy(pwd) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED CREDENTIAL URL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"urlcred:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 5. HTTP Authorization: Basic <base64(user:password)> header leaks (.har, .log, .eml, OpenSearch logs)
        if (text.Contains("Basic ", StringComparison.Ordinal) &&
            text.Holds("Authorization"))
        {
            foreach (Match m in HttpBasicAuthHeaderRegex().Matches(text))
            {
                var b64 = m.Groups["b64"].Value;
                if (!TryVerifyBase64UserPass(b64, minEntropy: 3.0)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED HTTP BASIC CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"http-basic:{b64}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 6. Maven settings.xml (<server><password>...</password>) & .pypirc plaintext passwords
        if (text.Holds("password"))
        {
            foreach (Match m in MavenOrPypiPasswordRegex().Matches(text))
            {
                var kind = m.Groups["kind"].Value.ToLowerInvariant();
                var pwd = m.Groups["pwd"].Value.Trim();
                if (pwd.StartsWith("${", StringComparison.Ordinal) ||
                    pwd.StartsWith('<') ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.2)
                {
                    continue;
                }

                var label = kind is "pypi" or "testpypi" or "distutils"
                    ? "[REDACTED PYPIRC CREDENTIAL]"
                    : "[REDACTED MAVEN CREDENTIAL]";

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: label,
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"{kind}-pwd:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 7. Sentry DSN credentials (https://<32-hex>@...sentry.../<project-id>)
        if (text.Holds("sentry") && text.Contains('@'))
        {
            foreach (Match m in SentryDsnRegex().Matches(text))
            {
                var key = m.Groups["key"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(key) ||
                    AustralianChecksums.ShannonEntropy(key) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED SENTRY DSN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"sentry:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 8. Yarn Berry (.yarnrc.yml) npmAuthToken credentials (skipping ${ENV_VAR} templates)
        if (text.Holds("npmAuthToken"))
        {
            foreach (Match m in YarnNpmAuthTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (token.StartsWith("${", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(token) ||
                    AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"yarnrc:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 9. Kubernetes kubeconfig plaintext user token / password credentials
        if ((text.Holds("clusters") && text.Holds("users")) ||
            text.Holds("current-context") ||
            text.Holds("current context") ||
            text.Holds("kubeconfig"))
        {
            foreach (Match m in KubeconfigTokenOrPasswordRegex().Matches(text))
            {
                var val = m.Groups["val"].Value;
                if (val.StartsWith("${", StringComparison.Ordinal) ||
                    val.StartsWith("eyJ", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(val) ||
                    AustralianChecksums.ShannonEntropy(val) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED KUBECONFIG CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"kubeconfig:{val}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 10. Splunk HTTP Event Collector (HEC) tokens (requires explicit Splunk/HEC context)
        if (text.Holds("splunk") ||
            text.Holds("hec_token") ||
            text.Holds("hec token"))
        {
            foreach (Match m in SplunkHecTokenRegex().Matches(text))
            {
                var uuid = m.Groups["token"].Value;
                if (uuid.Equals("00000000-0000-0000-0000-000000000000", StringComparison.OrdinalIgnoreCase) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(uuid))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED SPLUNK HEC TOKEN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"splunk:{uuid.ToLowerInvariant()}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 11. Apache / NGINX .htpasswd credential hashes ($apr1$, {SHA}, bcrypt)
        if (text.Contains("$apr1$", StringComparison.Ordinal) ||
            text.Contains("{SHA}", StringComparison.Ordinal) ||
            text.Contains("$2y$", StringComparison.Ordinal) ||
            text.Contains("$2b$", StringComparison.Ordinal))
        {
            foreach (Match m in HtpasswdLineRegex().Matches(text))
            {
                var hash = m.Groups["hash"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(hash)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.High,
                    Confidence: "high",
                    MaskedValue: "[REDACTED HTPASSWD CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"htpasswd:{hash}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 12. Classic 52-char base32 Azure DevOps Personal Access Token (requires explicit ADO/VSTS context)
        if (text.Holds("devops") ||
            text.Holds("azdo") ||
            text.Holds("vsts") ||
            text.Holds("dev.azure.com") ||
            text.Holds("system_accesstoken"))
        {
            foreach (Match m in ClassicAzureDevOpsPatRegex().Matches(text))
            {
                var pat = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(pat) || AustralianChecksums.ShannonEntropy(pat) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(pat),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"azdo:{pat}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 13. PowerShell ConvertTo-SecureString plaintext credentials (Windows / Exchange / M365 / Entra scripts)
        if (text.Holds("ConvertTo-SecureString") &&
            text.Holds("AsPlainText"))
        {
            foreach (Match m in PowerShellSecureStringRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value.Trim();
                if (pwd.Length < 8 ||
                    pwd.StartsWith('$') ||
                    pwd.StartsWith('<') ||
                    pwd.StartsWith("${", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretAzureCredential,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED POWERSHELL PLAINTEXT CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, $"ps-secstr:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 14. Twilio Auth Token (32-hex, requires explicit Twilio Auth Token context)
        if (text.Holds("twilio") &&
            text.Holds("auth"))
        {
            foreach (Match m in TwilioAuthTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"twilio-auth:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 15. Ansible plaintext inventory / group_vars credentials (skips Jinja2 {{ ... }} and !vault encrypted strings)
        if (text.Holds("ansible") &&
            text.Holds("pass"))
        {
            foreach (Match m in AnsiblePasswordRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value.Trim();
                if (pwd.Length < 8 ||
                    pwd.StartsWith("{{", StringComparison.Ordinal) ||
                    pwd.StartsWith("!vault", StringComparison.OrdinalIgnoreCase) ||
                    pwd.StartsWith("$ANSIBLE_VAULT", StringComparison.OrdinalIgnoreCase) ||
                    pwd.StartsWith("${", StringComparison.Ordinal) ||
                    pwd.StartsWith('<') ||
                    pwd.Contains("lookup(", StringComparison.OrdinalIgnoreCase) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED ANSIBLE CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"ansible:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 16. Mailchimp API keys (<32-hex>-us<dc>, requires explicit mailchimp context)
        if (text.Holds("mailchimp"))
        {
            foreach (Match m in MailchimpApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token[..32]) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"mailchimp:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 17. PostgreSQL .pgpass / pgpass.conf plaintext credential lines (host:port:db:user:password)
        if (filename.Contains("pgpass", StringComparison.OrdinalIgnoreCase) ||
            text.Holds("pgpass"))
        {
            foreach (Match m in PgpassLineRegex().Matches(text))
            {
                var host = m.Groups["host"].Value.Trim().ToLowerInvariant();
                var pwd = m.Groups["pwd"].Value.Trim();
                if (host is "localhost" or "127.0.0.1" or "example.com" or "example.org" ||
                    host.EndsWith(".example", StringComparison.Ordinal) ||
                    host.EndsWith(".example.com", StringComparison.Ordinal) ||
                    pwd.StartsWith("${", StringComparison.Ordinal) ||
                    pwd.StartsWith('<') ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretDbConnectionString,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED PGPASS CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, $"pgpass:{host}:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 18. MySQL .my.cnf client credentials ([client] / [mysql] / [mysqldump] password=...)
        if (text.Holds("password") &&
            (text.Holds("[client]") ||
             text.Holds("[mysql]") ||
             text.Holds("[mysqldump]")))
        {
            foreach (Match m in MySqlCnfPasswordRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value.Trim();
                if (pwd.StartsWith("${", StringComparison.Ordinal) ||
                    pwd.StartsWith('<') ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretDbConnectionString,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED MYSQL CLIENT CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, $"mycnf:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 19. Resend API keys (re_..., requires explicit resend context)
        if (text.Holds("resend"))
        {
            foreach (Match m in ResendApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token[3..]) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"resend:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 20. Fastly API tokens (32-char, requires explicit fastly context)
        if (text.Holds("fastly"))
        {
            foreach (Match m in FastlyApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"fastly:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 21. Elastic Cloud / Elasticsearch API keys (Authorization: ApiKey <base64(id:api_key)> or ES_API_KEY)
        if (text.Holds("ApiKey") ||
            text.Holds("elastic") ||
            text.Holds("es_api_key") ||
            text.Holds("es api key"))
        {
            foreach (Match m in ElasticApiKeyRegex().Matches(text))
            {
                var b64 = m.Groups["b64"].Value;
                if (!TryVerifyBase64UserPass(b64, minEntropy: 3.2)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED ELASTIC API KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"elastic-apikey:{b64}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 22. 1Password Service Account tokens (ops_eyJ..., Base64 JSON object structurally verified)
        if (text.Contains("ops_eyJ", StringComparison.Ordinal))
        {
            foreach (Match m in OnePasswordServiceAccountRegex().Matches(text))
            {
                var full = m.Value;
                var payload = full["ops_".Length..];
                if (!TryVerifyBase64JsonObject(payload)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED 1PASSWORD SERVICE ACCOUNT]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"1password-sa:{full}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 23. Linode / Akamai Cloud Personal Access Tokens (64-hex, requires explicit linode/akamai context)
        if (text.Holds("linode") ||
            text.Holds("akamai"))
        {
            foreach (Match m in LinodeApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"linode:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 24. Kafka SASL / Confluent Cloud plaintext credentials (sasl.password, sasl.jaas.config, CONFLUENT_CLOUD_API_SECRET)
        if (text.Holds("sasl") ||
            text.Holds("confluent"))
        {
            foreach (Match m in KafkaSaslCredentialRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value.Trim();
                if (pwd.Length < 10 ||
                    pwd.StartsWith("${", StringComparison.Ordinal) ||
                    pwd.StartsWith("{{", StringComparison.Ordinal) ||
                    pwd.StartsWith('<') ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED KAFKA SASL CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"kafka-sasl:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 25. Algolia Admin API keys (32-hex, strictly requires algolia + admin context; ignores public search-only keys)
        if (text.Holds("algolia") &&
            text.Holds("admin"))
        {
            foreach (Match m in AlgoliaAdminKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"algolia-admin:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 26. Microsoft Teams Incoming Webhooks & Power Automate Logic App Workflow Webhook URLs
        if (text.Holds("webhook.office.com") ||
            text.Holds(".logic.azure.com"))
        {
            foreach (Match m in TeamsOrWorkflowWebhookRegex().Matches(text))
            {
                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED TEAMS/WORKFLOW WEBHOOK]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"teams-wh:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 27. Discord Incoming Webhook URLs
        if (text.Holds("discord") &&
            text.Holds("/api/webhooks/"))
        {
            foreach (Match m in DiscordWebhookRegex().Matches(text))
            {
                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED DISCORD WEBHOOK]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"discord-wh:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 28. PagerDuty Events / Integration Routing Key (32-hex, requires explicit pagerduty context)
        if (text.Holds("pagerduty"))
        {
            foreach (Match m in PagerDutyRoutingKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"pagerduty:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 29. Laravel / PHP APP_KEY=base64:... (structurally verifies exact 16-byte AES-128 or 32-byte AES-256 raw key)
        if (text.Holds("base64:"))
        {
            foreach (Match m in LaravelAppKeyRegex().Matches(text))
            {
                var b64 = m.Groups["b64"].Value;
                if (!TryVerifyBase64AesKey(b64)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED LARAVEL APP KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"laravel-app-key:{b64}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 30. Django SECRET_KEY (distinguishes django-insecure- dev leaks from production 40+ char high-entropy keys)
        if (text.Holds("SECRET_KEY") ||
            text.Holds("SECRET KEY") ||
            text.Holds("django-insecure-"))
        {
            foreach (Match m in DjangoSecretKeyRegex().Matches(text))
            {
                var val = m.Groups["val"].Value.Trim();
                if (val.StartsWith("${", StringComparison.Ordinal) ||
                    val.StartsWith("$(", StringComparison.Ordinal) ||
                    val.StartsWith("os.environ", StringComparison.OrdinalIgnoreCase) ||
                    val.StartsWith("env(", StringComparison.OrdinalIgnoreCase) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(val))
                {
                    continue;
                }

                var isInsecureDev = val.StartsWith("django-insecure-", StringComparison.OrdinalIgnoreCase);
                if (!isInsecureDev && (val.Length < 40 || AustralianChecksums.ShannonEntropy(val) < 3.8))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: isInsecureDev ? Severities.Medium : Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED DJANGO SECRET KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"django-secret:{val}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 31. Auth0 Client / Management API Secret (contextualised high-entropy token)
        if (text.Holds("auth0"))
        {
            foreach (Match m in Auth0ClientSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"auth0:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 32. MongoDB Atlas Programmatic Private Key (UUID, strictly requires private key context; ignores public keys)
        if (text.Holds("atlas") &&
            text.Holds("private"))
        {
            foreach (Match m in MongoDbAtlasPrivateKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) ||
                    token.StartsWith("00000000-", StringComparison.Ordinal) ||
                    token.StartsWith("11111111-", StringComparison.Ordinal) ||
                    token.StartsWith("12345678-", StringComparison.Ordinal))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"mongodb-atlas:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 33. Azure App Configuration (.azconfig.io) & Azure SignalR (.service.signalr.net) Connection Strings
        if (text.Holds(".azconfig.io") ||
            text.Holds(".service.signalr.net"))
        {
            foreach (Match m in AzureAppConfigOrSignalRRegex().Matches(text))
            {
                var key = m.Groups["key"].Value.Trim();
                if (AustralianChecksums.IsLikelyPlaceholderSecret(key) || AustralianChecksums.ShannonEntropy(key) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretAzureCredential,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAzureCredential),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AZURE APPCONFIG/SIGNALR CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAzureCredential, $"azure-appcfg-sig:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 34. Postmark Server / Account API Tokens (UUID, requires explicit postmark context)
        if (text.Holds("postmark"))
        {
            foreach (Match m in PostmarkApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) ||
                    token.StartsWith("00000000-", StringComparison.Ordinal) ||
                    token.StartsWith("11111111-", StringComparison.Ordinal) ||
                    token.StartsWith("12345678-", StringComparison.Ordinal))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"postmark:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 35. Metabase API Keys (mb_..., requires metabase context)
        if (text.Holds("metabase"))
        {
            foreach (Match m in MetabaseApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token[3..]) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"metabase:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 36. ClickHouse Cloud API Secret / HTTP Key (requires clickhouse context)
        if (text.Holds("clickhouse"))
        {
            foreach (Match m in ClickHouseApiSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"clickhouse:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 37. NATS Ed25519 NKey Private Seeds (56-char base32 starting with SA/SU/SC/SO; strictly ignores public keys)
        if (text.Contains('S'))
        {
            foreach (Match m in NatsNKeySeedRegex().Matches(text))
            {
                var seed = m.Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(seed) || AustralianChecksums.ShannonEntropy(seed) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretPemPrivateKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretPemPrivateKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED NATS NKEY SEED]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretPemPrivateKey, $"nats-nkey:{seed}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 38. Cohere & Mistral AI API Keys (contextualised high-entropy keys)
        if (text.Holds("cohere") ||
            text.Holds("mistral"))
        {
            foreach (Match m in CohereOrMistralApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"llm-key:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 39. HashiCorp Consul ACL & Nomad Secret Tokens (UUID, requires consul/nomad token context)
        if (text.Holds("consul") ||
            text.Holds("nomad"))
        {
            foreach (Match m in ConsulOrNomadTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) ||
                    token.StartsWith("00000000-", StringComparison.Ordinal) ||
                    token.StartsWith("11111111-", StringComparison.Ordinal) ||
                    token.StartsWith("12345678-", StringComparison.Ordinal))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"hashicorp-uuid:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 40. Jenkins 2.129+ API Tokens (34-hex starting with "11", requires jenkins context)
        if (text.Holds("jenkins"))
        {
            foreach (Match m in JenkinsApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"jenkins:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 41. Apache Airflow Fernet Key (structurally decoded 32-byte URL-safe Base64 key)
        if (text.Holds("fernet"))
        {
            foreach (Match m in AirflowFernetKeyRegex().Matches(text))
            {
                var b64Url = m.Groups["b64"].Value;
                if (!TryVerifyUrlSafeBase64Aes32Key(b64Url)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AIRFLOW FERNET KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"airflow-fernet:{b64Url}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 42. Adyen Live API Key (AQE..., requires adyen context)
        if (text.Holds("adyen"))
        {
            foreach (Match m in AdyenApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"adyen:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 43. Backblaze B2 Application Key (K00..., requires backblaze/b2 context)
        if (text.Holds("backblaze") ||
            text.Holds("b2_") ||
            text.Holds("b2 "))
        {
            foreach (Match m in BackblazeB2KeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"backblaze-b2:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 44. Zendesk API Token (40-char), Redmine API Key (40-hex), and Gitea/Forgejo Token (40-hex)
        if (text.Holds("zendesk") ||
            text.Holds("redmine") ||
            text.Holds("gitea") ||
            text.Holds("forgejo"))
        {
            foreach (Match m in ZendeskRedmineGiteaTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"zrg-tok:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 45. Confluent / Kafka Connect basic.auth.user.info (<key>:<secret>, skips ConfigProvider ${...})
        if (text.Holds("basic") &&
            text.Holds("user") &&
            text.Contains(':'))
        {
            foreach (Match m in KafkaBasicAuthUserInfoRegex().Matches(text))
            {
                var secret = m.Groups["secret"].Value;
                if (secret.Contains("${", StringComparison.Ordinal) ||
                    secret.Contains("{{", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(secret) ||
                    AustralianChecksums.ShannonEntropy(secret) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED KAFKA BASIC AUTH]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"kafka-basic:{secret}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 46. Hetzner Cloud API Token (64-char, requires hcloud/hetzner context)
        if (text.Holds("hcloud") ||
            text.Holds("hetzner"))
        {
            foreach (Match m in HetznerCloudTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"hetzner:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 47. Scaleway Secret Key (UUID, requires scw/scaleway secret key context)
        if (text.Holds("scw") ||
            text.Holds("scaleway"))
        {
            foreach (Match m in ScalewaySecretKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (token.Equals("00000000-0000-0000-0000-000000000000", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(token))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"scaleway:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 48. Vultr API Key (36-char uppercase alphanumeric, requires vultr context)
        if (text.Holds("vultr"))
        {
            foreach (Match m in VultrApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"vultr:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 49. Snowflake / SnowSQL Password (skips ${...} / {{...}} / placeholders)
        if (text.Holds("snowsql") ||
            text.Holds("snowflake"))
        {
            foreach (Match m in SnowflakePasswordRegex().Matches(text))
            {
                var pwd = m.Groups["pwd"].Value;
                if (pwd.Contains("${", StringComparison.Ordinal) ||
                    pwd.Contains("{{", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(pwd) ||
                    AustralianChecksums.ShannonEntropy(pwd) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretDbConnectionString,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretDbConnectionString),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED SNOWFLAKE CREDENTIAL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretDbConnectionString, $"snowflake-pwd:{pwd}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 50. Cloudflare Tunnel Credential JSON (TunnelSecret Base64 >= 32 bytes)
        if (text.Holds("tunnelsecret") ||
            text.Holds("tunnel secret"))
        {
            foreach (Match m in CloudflareTunnelSecretRegex().Matches(text))
            {
                var b64 = m.Groups["b64"].Value;
                if (!TryVerifyBase64AesKey(b64)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED CLOUDFLARE TUNNEL SECRET]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"cf-tunnel:{b64}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 51. Snyk API Token (UUIDv4 with explicit Snyk context)
        if (text.Holds("snyk"))
        {
            foreach (Match m in SnykApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (token.Equals("00000000-0000-0000-0000-000000000000", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(token))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"snyk:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 52. Slack Signing Secret (32-hex with explicit Slack signing context)
        if (text.Holds("slack") &&
            text.Holds("signing"))
        {
            foreach (Match m in SlackSigningSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"slack-signing:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 53. Okta Client Secret (40-64 char, requires Okta client secret context)
        if (text.Holds("okta") &&
            text.Holds("secret"))
        {
            foreach (Match m in OktaClientSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"okta-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 54. Discord Bot Token (structurally decodes Base64 segment 1 to 17-20 digit numeric Snowflake ID)
        if (text.Contains('.'))
        {
            foreach (Match m in DiscordBotTokenRegex().Matches(text))
            {
                var idB64 = m.Groups["id"].Value;
                if (!TryVerifyDiscordSnowflakeBase64(idB64)) continue;

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED DISCORD BOT TOKEN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"discord-bot:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 55. Cloudflare Zero Trust Access Service Token Secret (64-hex, requires CF Access context)
        if (text.Holds("access") &&
            text.Holds("secret") &&
            (text.Holds("cf") || text.Holds("cloudflare")))
        {
            foreach (Match m in CloudflareAccessSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"cf-access:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 56. Upstash Redis REST / QStash Token & HashiCorp Cloud Platform (HCP) Client Secret
        if (text.Holds("upstash") ||
            text.Holds("qstash") ||
            text.Holds("hcp"))
        {
            foreach (Match m in UpstashOrHcpTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"upstash-hcp:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 57. Railway API Token (UUIDv4 with explicit Railway context)
        if (text.Holds("railway"))
        {
            foreach (Match m in RailwayApiTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (token.Equals("00000000-0000-0000-0000-000000000000", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(token))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"railway:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 58. Fireworks AI API Key (fw_... with Fireworks context)
        if (text.Holds("fireworks") &&
            text.Contains("fw_", StringComparison.Ordinal))
        {
            foreach (Match m in FireworksApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"fireworks:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 59. ElevenLabs API Key (sk_<48-hex> with ElevenLabs / xi-api-key context)
        if ((text.Holds("elevenlabs") ||
             text.Holds("eleven labs") ||
             text.Holds("xi-api-key") ||
             text.Holds("xi api key")) &&
            text.Contains("sk_", StringComparison.Ordinal))
        {
            foreach (Match m in ElevenLabsApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"elevenlabs:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 60. GoCardless Live Access Token (live_... with GoCardless context; ignores sandbox_)
        if (text.Holds("gocardless") ||
            text.Holds("go cardless"))
        {
            foreach (Match m in GoCardlessLiveTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"gocardless:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 61. GitHub OAuth / App Client Secret (40-hex with explicit GitHub client secret context)
        if ((text.Holds("github") ||
             text.Holds("git hub")) &&
            text.Holds("secret"))
        {
            foreach (Match m in GitHubClientSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"github-oauth-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 62. Box Enterprise Client Secret (32-char alphanumeric with explicit Box client secret context)
        if (text.Holds("box") &&
            text.Holds("secret"))
        {
            foreach (Match m in BoxClientSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"box-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 63. Segment Write Key (32-char alphanumeric with Segment write key context)
        if (text.Holds("segment") &&
            text.Holds("write"))
        {
            foreach (Match m in SegmentWriteKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"segment-write:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 64. Mixpanel API Secret (32-hex with Mixpanel secret context)
        if (text.Holds("mixpanel") &&
            text.Holds("secret"))
        {
            foreach (Match m in MixpanelApiSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.3)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"mixpanel-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 65. Octopus Deploy API Key (API-<26..32 uppercase alphanumeric>, requires mixed alpha+digit & entropy >= 3.6)
        if (text.Contains("API-", StringComparison.Ordinal))
        {
            foreach (Match m in OctopusApiKeyRegex().Matches(text))
            {
                var token = m.Value;
                var suffix = token["API-".Length..];
                var hasDigit = false;
                var hasLetter = false;
                foreach (var c in suffix)
                {
                    if (char.IsDigit(c)) hasDigit = true;
                    else if (char.IsLetter(c)) hasLetter = true;
                }

                if (!hasDigit || !hasLetter ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(token) ||
                    AustralianChecksums.ShannonEntropy(suffix) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"octopus:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 66. LDAP / LDIF userPassword Credential ({SSHA}/{SHA}/{CRYPT} hash or high-entropy cleartext)
        if (text.Holds("password"))
        {
            foreach (Match m in LdapUserPasswordRegex().Matches(text))
            {
                var val = m.Groups["val"].Value;
                var isLdapHash = val.StartsWith('{');
                if (val.Contains("${", StringComparison.Ordinal) ||
                    val.Contains("{{", StringComparison.Ordinal) ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(val) ||
                    (!isLdapHash && AustralianChecksums.ShannonEntropy(val) < 3.2))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED LDAP PASSWORD]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"ldap-pwd:{val}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 67. Weights & Biases (W&B) API Key (40-hex with wandb context)
        if (text.Holds("wandb"))
        {
            foreach (Match m in WandbApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"wandb:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 68. DeepSeek API Key (sk-<32-hex> with DeepSeek context)
        if ((text.Holds("deepseek") ||
             text.Holds("deep seek")) &&
            text.Contains("sk-", StringComparison.Ordinal))
        {
            foreach (Match m in DeepSeekApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"deepseek:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 69. Plaid Client Secret (30-hex with Plaid secret context)
        if (text.Holds("plaid") &&
            text.Holds("secret"))
        {
            foreach (Match m in PlaidSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.3)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"plaid-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 70. Hasura GraphQL Engine Admin Secret (requires explicit hasura + admin + secret context; skips templates)
        if (text.Holds("hasura") &&
            text.Holds("admin") &&
            text.Holds("secret"))
        {
            foreach (Match m in HasuraAdminSecretRegex().Matches(text))
            {
                var val = m.Groups["val"].Value.Trim();
                if (val.StartsWith("${", StringComparison.Ordinal) ||
                    val.StartsWith("{{", StringComparison.Ordinal) ||
                    val.StartsWith('<') ||
                    AustralianChecksums.IsLikelyPlaceholderSecret(val) ||
                    AustralianChecksums.ShannonEntropy(val) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED HASURA ADMIN SECRET]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"hasura-admin:{val}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 71. AssemblyAI API Key (32-hex with explicit AssemblyAI key context)
        if (text.Holds("assembly"))
        {
            foreach (Match m in AssemblyAiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"assemblyai:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 72. Cloudinary Credential URI (cloudinary://<api_key>:<api_secret>@<cloud_name>)
        if (text.Holds("cloudinary://"))
        {
            foreach (Match m in CloudinaryUriRegex().Matches(text))
            {
                var secret = m.Groups["secret"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(secret) || AustralianChecksums.ShannonEntropy(secret) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED CLOUDINARY URI]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"cloudinary:{m.Value}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 73. Xero OAuth2 Client Secret (Australian / NZ enterprise accounting integration, 48-char with context)
        if (text.Holds("xero") &&
            text.Holds("secret"))
        {
            foreach (Match m in XeroClientSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"xero-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 74. MYOB Client Secret (Australian payroll/accounting API secret, 24-64 char with explicit MYOB secret context)
        if (text.Holds("myob") &&
            text.Holds("secret"))
        {
            foreach (Match m in MyobClientSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"myob-secret:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 75. Intercom Access Token (Base64 starting with 'dG9rO', structurally verified to decode to 'tok:...')
        if (text.Contains("dG9rO", StringComparison.Ordinal))
        {
            foreach (Match m in IntercomAccessTokenRegex().Matches(text))
            {
                var token = m.Value;
                if (!TryVerifyIntercomAccessToken(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED INTERCOM ACCESS TOKEN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"intercom:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 76. Statsig Server Secret Key (secret-..., explicitly skips client-... public keys)
        if (text.Holds("statsig") &&
            text.Contains("secret-", StringComparison.Ordinal))
        {
            foreach (Match m in StatsigServerSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"statsig-server:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 77. Airwallex API Key (Australian Melbourne fintech payments API, 96-hex with explicit airwallex context)
        if (text.Holds("airwallex"))
        {
            foreach (Match m in AirwallexApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"airwallex:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 78. Deepgram API Key (40-hex with explicit deepgram context, avoids git commit SHAs)
        if (text.Holds("deepgram"))
        {
            foreach (Match m in DeepgramApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"deepgram:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 79. Convex Production Deploy Key (prod:<slug>|<base64>, explicitly skips dev: keys)
        if (text.Contains("prod:", StringComparison.Ordinal))
        {
            foreach (Match m in ConvexProdDeployKeyRegex().Matches(text))
            {
                var full = m.Value;
                var b64 = m.Groups["b64"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(b64) || AustralianChecksums.ShannonEntropy(b64) < 3.5)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED CONVEX DEPLOY KEY]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"convex-prod:{full}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 80. MessageMedia API Secret (Melbourne AU SMS gateway used across Australian gov/health)
        if (text.Holds("messagemedia") ||
            text.Holds("message_media") ||
            text.Holds("message-media") ||
            text.Holds("message media"))
        {
            foreach (Match m in MessageMediaApiSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"messagemedia:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 81. Campaign Monitor API Key (Sydney AU email marketing & transactional platform)
        if (text.Holds("campaignmonitor") ||
            text.Holds("campaign_monitor") ||
            text.Holds("campaign-monitor") ||
            text.Holds("campaign monitor"))
        {
            foreach (Match m in CampaignMonitorApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"campaignmonitor:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 82. ClickSend API Key (Brisbane AU SMS/voice/post gateway, UUID with explicit clicksend context)
        if (text.Holds("clicksend") ||
            text.Holds("click_send") ||
            text.Holds("click-send") ||
            text.Holds("click send"))
        {
            foreach (Match m in ClickSendApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"clicksend:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 83. Pin Payments Secret API Key (Melbourne AU payments gateway)
        if (text.Holds("pinpayments") ||
            text.Holds("pin_payments") ||
            text.Holds("pin-payments") ||
            text.Holds("pin payments"))
        {
            foreach (Match m in PinPaymentsSecretKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"pinpayments:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 84. Opsgenie API Key / GenieKey header (Atlassian Sydney AU incident response platform)
        if (text.Holds("opsgenie") ||
            text.Holds("geniekey"))
        {
            foreach (Match m in OpsgenieApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token))
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"opsgenie:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 85. Rollbar Server Access Token (32-hex with explicit rollbar context)
        if (text.Holds("rollbar"))
        {
            foreach (Match m in RollbarAccessTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"rollbar:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 86. Deputy Permanent / OAuth Access Token (Sydney AU workforce scheduling & payroll SaaS)
        if (text.Holds("deputy"))
        {
            foreach (Match m in DeputyAccessTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"deputy:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 87. Employment Hero API Key (Sydney AU HR, TFN & payroll SaaS)
        if (text.Holds("employmenthero") ||
            text.Holds("employment_hero") ||
            text.Holds("employment-hero") ||
            text.Holds("employment hero"))
        {
            foreach (Match m in EmploymentHeroApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"employmenthero:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 88. eWAY Rapid API Password / Secret (Canberra AU payments gateway)
        if (text.Holds("eway"))
        {
            foreach (Match m in EwayApiSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.4)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"eway:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 89. Basiq AU Open Banking / CDR API Key (Sydney AU financial data platform)
        if (text.Holds("basiq"))
        {
            foreach (Match m in BasiqApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"basiq:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 90. Australia Post API / eParcel / Digital iD Secret (Melbourne AU government/postal API)
        if (text.Holds("auspost") ||
            text.Holds("aus_post") ||
            text.Holds("aus-post") ||
            text.Holds("aus post"))
        {
            foreach (Match m in AusPostApiSecretRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"auspost:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        // 91. KeyPay AU Single Touch Payroll API Key (Australian payroll SaaS)
        if (text.Holds("keypay") ||
            text.Holds("key_pay") ||
            text.Holds("key-pay") ||
            text.Holds("key pay"))
        {
            foreach (Match m in KeyPayApiKeyRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 3.6)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretSaasApiToken,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretSaasApiToken),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretSaasApiToken, $"keypay:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: "AU",
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }
    }

    private static bool TryVerifyIntercomAccessToken(string b64)
    {
        try
        {
            var pad = b64.Length % 4;
            var norm = pad switch
            {
                2 => b64 + "==",
                3 => b64 + "=",
                0 => b64,
                _ => string.Empty,
            };
            if (norm.Length == 0) return false;
            var raw = Convert.FromBase64String(norm);
            if (raw.Length < 20) return false;
            return raw[0] == (byte)'t' && raw[1] == (byte)'o' && raw[2] == (byte)'k' && raw[3] == (byte)':';
        }
        catch
        {
            return false;
        }
    }

    private static bool TryVerifyDiscordSnowflakeBase64(string b64)
    {
        try
        {
            var norm = b64.Replace('-', '+').Replace('_', '/');
            var pad = norm.Length % 4;
            if (pad is 2 or 3) norm += new string('=', 4 - pad);
            else if (pad == 1) return false;

            var raw = Convert.FromBase64String(norm);
            if (raw.Length is < 17 or > 20) return false;
            foreach (var b in raw)
            {
                if (b < '0' || b > '9') return false;
            }

            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool TryVerifyUrlSafeBase64Aes32Key(string b64Url)
    {
        try
        {
            var standard = b64Url.Replace('-', '+').Replace('_', '/');
            var raw = Convert.FromBase64String(standard);
            if (raw.Length != 32) return false;
            var allSame = true;
            for (var i = 1; i < raw.Length; i++)
            {
                if (raw[i] != raw[0]) { allSame = false; break; }
            }
            if (allSame) return false;
            return AustralianChecksums.ShannonEntropy(b64Url) >= 3.4;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool TryVerifyBase64AesKey(string b64)
    {
        try
        {
            var raw = Convert.FromBase64String(b64);
            if (raw.Length is not (16 or 32)) return false;
            var allSame = true;
            for (var i = 1; i < raw.Length; i++)
            {
                if (raw[i] != raw[0]) { allSame = false; break; }
            }
            if (allSame) return false;
            return AustralianChecksums.ShannonEntropy(b64) >= 3.4;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool TryVerifyBase64JsonObject(string b64)
    {
        try
        {
            var normalised = b64.Replace('-', '+').Replace('_', '/');
            var pad = normalised.Length % 4;
            if (pad is 2 or 3) normalised += new string('=', 4 - pad);
            else if (pad == 1) return false;

            var bytes = Convert.FromBase64String(normalised);
            if (bytes.Length < 10 || bytes.Length > 4096) return false;
            using var doc = System.Text.Json.JsonDocument.Parse(bytes);
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryVerifyBase64UserPass(string b64, double minEntropy = 0.0)
    {
        try
        {
            var raw = Convert.FromBase64String(b64);
            if (raw.Length < 8 || raw.Length > 256) return false;
            foreach (var b in raw)
            {
                if (b < 0x20 || b > 0x7E) return false;
            }

            var decoded = Encoding.ASCII.GetString(raw);
            var colon = decoded.IndexOf(':');
            if (colon <= 0 || colon >= decoded.Length - 1) return false;
            var pwd = decoded[(colon + 1)..];
            return pwd.Length >= 6 &&
                   !AustralianChecksums.IsLikelyPlaceholderSecret(pwd) &&
                   (minEntropy <= 0.0 || AustralianChecksums.ShannonEntropy(pwd) >= minEntropy);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static void ScanJwtTokens(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in JwtRegex().Matches(text))
        {
            if (!AustralianChecksums.IsValidJwtStructure(m.Value)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretJwt,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretJwt),
                Category: "secret",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretJwt, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAwsAccessKeys(string text, string source, List<ClassifierHit> hits)
    {
        foreach (Match m in AwsAccessKeyRegex().Matches(text))
        {
            if (AwsDocExampleKeys.Contains(m.Value)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretAwsAccessKey,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAwsAccessKey),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAwsAccessKey, m.Value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAwsSecretKeys(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AwsSecretKeyRegex().Matches(text))
        {
            var token = m.Groups["secret"].Value;
            if (AwsDocExampleKeys.Contains(token)) continue;
            if (AustralianChecksums.ShannonEntropy(token) < 3.8) continue;

            var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isCsvRow);
            if (!AwsSecretContextRegex().IsMatch(ctx)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.SecretAwsSecretKey,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAwsSecretKey),
                Category: "secret",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(token),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAwsSecretKey, token),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }

        if (text.Holds("session_token") ||
            text.Holds("session-token") ||
            text.Holds("session token"))
        {
            foreach (Match m in AwsSessionTokenRegex().Matches(text))
            {
                var token = m.Groups["token"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(token) || AustralianChecksums.ShannonEntropy(token) < 4.2)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretAwsSecretKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAwsSecretKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AWS SESSION TOKEN]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAwsSecretKey, $"sts:{token}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index,
                    OffsetEnd: m.Index + m.Length));
            }
        }

        if (text.Holds("X-Amz-Signature=") &&
            text.Holds("X-Amz-Credential="))
        {
            foreach (Match m in AwsPresignedUrlRegex().Matches(text))
            {
                if (!m.Value.Contains("X-Amz-Credential=", StringComparison.OrdinalIgnoreCase)) continue;
                var sigMatch = AwsPresignedSignatureRegex().Match(m.Value);
                if (!sigMatch.Success) continue;

                var sig = sigMatch.Groups["sig"].Value;
                if (AustralianChecksums.IsLikelyPlaceholderSecret(sig) ||
                    AustralianChecksums.ShannonEntropy(sig) < 3.0)
                {
                    continue;
                }

                hits.Add(new ClassifierHit(
                    RuleId: ClassifierRuleIds.SecretAwsSecretKey,
                    RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.SecretAwsSecretKey),
                    Category: "secret",
                    Severity: Severities.Critical,
                    Confidence: "high",
                    MaskedValue: "[REDACTED AWS PRESIGNED URL]",
                    ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.SecretAwsSecretKey, $"presigned:{sig}"),
                    ChecksumVerified: false,
                    ContextMatched: true,
                    Jurisdiction: null,
                    SourceSegment: source,
                    OffsetStart: m.Index + sigMatch.Index,
                    OffsetEnd: m.Index + sigMatch.Index + sigMatch.Length));
            }
        }
    }

    /// <summary>In a list of real cards nearly every number passes the check digit. Among other numbers one in ten does.</summary>
    private static bool MostlyPassTheCheck(string text)
    {
        int numbers = 0, passed = 0;
        foreach (ValueMatch m in LongNumberRegex().EnumerateMatches(text))
        {
            numbers++;
            if (AustralianChecksums.ValidateLuhn(text.Substring(m.Index, m.Length))) passed++;
        }

        return passed * 2 >= numbers;
    }

    private static readonly HashSet<string> PublishedTestCards = new(StringComparer.Ordinal)
    {
        "4242424242424242", "4111111111111111", "4012888888881881", "4000056655665556", "4000000000000002", "4000000000000077", "4000000000009995",
        "4000002500003155", "5555555555554444", "5200828282828210", "5105105105105100", "2223003122003222", "378282246310005", "371449635398431",
        "378734493671000", "6011111111111117", "6011000990139424", "3056930009020004", "30569309025904", "38520000023237", "3530111333300000", "3566002020360505",
    };

    private static void ScanPaymentCards(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        var isMostlyCards = new Lazy<bool>(() => MostlyPassTheCheck(text));
        var column = new ColumnCheck(text, PaymentCardRegex(), AustralianChecksums.ValidateLuhn);
        foreach (Match m in PaymentCardRegex().Matches(text))
        {
            // Decimal / version number guard (e.g. 3.141592653589793)
            if (m.Index > 0 && text[m.Index - 1] == '.') continue;
            var endIdx = m.Index + m.Length;
            if (endIdx < text.Length && text[endIdx] == '.') continue;

            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateLuhn(digits)) continue;

            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            var hasContext = PaymentCardContextRegex().IsMatch(ctx);
            var knownBin = AustralianChecksums.HasKnownPaymentCardPrefix(digits);

            if (!hasContext && (!knownBin || NegativeNumericContextRegex().IsMatch(ctx))) continue;
            if (isCsvRow && !column.FitsItsColumn(m.Index)) continue;

            // Nothing says that this is a card, so the other long numbers here have to look like cards too.
            if (!hasContext && m.Length == digits.Length && !isMostlyCards.Value) continue;
            if (!hasContext && NumberTables.Holds(text, m.Index, endIdx, AustralianChecksums.ValidateLuhn)) continue;

            // Card companies publish numbers to test with, and manuals repeat them.
            if (PublishedTestCards.Contains(digits) && TestContextRegex().IsMatch(ctx)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.PaymentCardLuhn,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.PaymentCardLuhn),
                Category: "financial",
                Severity: Severities.High,
                Confidence: hasContext ? "high" : "medium",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.PaymentCardLuhn, digits),
                ChecksumVerified: true,
                ContextMatched: hasContext,
                Jurisdiction: null,
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanMedicareNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        var column = new ColumnCheck(text, MedicareRegex(), AustralianChecksums.ValidateAuMedicare);
        foreach (Match m in MedicareRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuMedicare(digits)) continue;

            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            var hasContext = MedicareContextRegex().IsMatch(ctx);

            if (isCsvRow && !column.FitsItsColumn(m.Index)) continue;

            var isProven = !hasContext && column.IsProven(m.Index);
            if (!hasContext && !isProven)
            {
                // Reject phone/mobile/ABN-like negatives when no explicit Medicare context
                if (NegativeNumericContextRegex().IsMatch(ctx)) continue;

                // Require either Medicare context OR standard 4-5-1 grouping (e.g. "2428 77910 1")
                var hasStandardGrouping = m.Value.Contains(' ') || m.Value.Contains('-') || m.Value.Contains('/');
                if (!hasStandardGrouping || NumberTables.Holds(text, m.Index, endIdx, AustralianChecksums.ValidateAuMedicare)) continue;
            }

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuMedicare,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuMedicare),
                Category: "pii",
                Severity: Severities.Critical,
                Confidence: hasContext || isProven ? "high" : "medium",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuMedicare, digits),
                ChecksumVerified: true,
                ContextMatched: hasContext,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanAbnNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AbnRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuAbn(digits)) continue;

            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            var hasContext = AbnContextRegex().IsMatch(ctx);

            // Avoid matching 11-digit phone/tracking numbers without ABN context or 2-3-3-3 spacing
            var hasStandardSpacing = m.Value.Length > 11;
            if (!hasContext && !hasStandardSpacing) continue;
            if (!hasContext && (NegativeNumericContextRegex().IsMatch(ctx) || AustralianChecksums.IsPartOfAList(text, m.Index, endIdx) || NumberTables.Holds(text, m.Index, endIdx, AustralianChecksums.ValidateAuAbn))) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuAbn,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuAbn),
                Category: "identity",
                Severity: Severities.Low,
                Confidence: hasContext ? "high" : "medium",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuAbn, digits),
                ChecksumVerified: true,
                ContextMatched: hasContext,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanAuDinNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in AuDinRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (digits.Length != 15 || !digits.StartsWith("036", StringComparison.Ordinal) || AustralianChecksums.IsAllSameDigit(digits.AsSpan(3)))
            {
                continue;
            }

            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            if (!AuDinContextRegex().IsMatch(ctx)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuDin,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuDin),
                Category: "pii",
                Severity: Severities.Medium,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuDin, digits),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    /// <summary>
    /// The Unique Student Identifier (USI) that everyone in training or higher education has. Its last letter checks
    /// the rest, and it leaves out the letters and digits that look alike.
    /// </summary>
    private static void ScanStudentIdentifiers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        if (!text.Holds("usi") && !text.Holds("identifier")) return;
        foreach (Match m in StudentIdentifierRegex().Matches(text))
        {
            if (!AustralianChecksums.IsValidStudentIdentifier(m.Value)) continue;
            var ctx = GetLocalContext(text, m.Index, m.Index + m.Length, isCsvRow);

            // Super funds have a USI too, which is another thing.
            if (!StudentIdentifierContextRegex().IsMatch(ctx) || SuperFundContextRegex().IsMatch(ctx)) continue;
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuStudentId,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuStudentId),
                Category: "pii",
                Severity: Severities.Medium,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuStudentId, m.Value),
                ChecksumVerified: true,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAuNdisNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        var column = new ColumnCheck(text, AuNdisRegex(), static d => d.StartsWith("43", StringComparison.Ordinal));
        foreach (Match m in AuNdisRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (digits.Length != 9 || !digits.StartsWith("43", StringComparison.Ordinal)) continue;
            if (AustralianChecksums.IsAllSameDigit(digits.AsSpan(2))) continue;

            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            if (!AuNdisContextRegex().IsMatch(ctx)) continue;
            if (NegativeNumericContextRegex().IsMatch(ctx) || NumberTables.IsAmount(text, m.Index, endIdx) || (isCsvRow && !column.FitsItsColumn(m.Index))) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuNdis,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuNdis),
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuNdis, digits),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanBsbAndBankAccounts(string text, string source, List<ClassifierHit> hits)
    {
        // A payment file for a bank holds a whole payroll, and has no headings.
        foreach (Match m in AbaPaymentRegex().Matches(text)) Add(m.Groups["bsb"].Value, m.Groups["acct"].Value, m.Index, m.Index + m.Length);

        foreach (Match m in BsbThenNumberRegex().Matches(text))
        {
            var before = text.AsSpan(Math.Max(0, m.Index - 64), Math.Min(64, m.Index));
            if (BankContextRegex().IsMatch(before)) Add(m.Groups["bsb"].Value, m.Groups["acct"].Value, m.Index, m.Index + m.Length);
        }

        var branches = BsbRegex().Matches(text);
        if (branches.Count == 0) return;

        // The account can come before or after the BSB, on the same line or near it. In a table it is in the same row.
        var isTable = source.EndsWith("csv:rows", StringComparison.Ordinal);
        var accounts = BankAccountRegex().Matches(text).ToList();
        var next = 0;
        var used = -1;
        foreach (Match branch in branches)
        {
            while (next < accounts.Count && accounts[next].Index < branch.Index) next++;
            var best = new[] { next, next - 1 }.Where(i => i >= 0 && i < accounts.Count && i != used).Select(i => (At: i, Gap: Gap(branch, accounts[i]))).Where(static c => c.Gap is not null).OrderBy(static c => c.Gap).FirstOrDefault((At: -1, Gap: null));
            if (best.Gap is null) continue;
            used = best.At;
            var account = accounts[best.At];
            Add(branch.Groups["bsb"].Value, account.Groups["acct"].Value, Math.Min(branch.Index, account.Index), Math.Max(branch.Index + branch.Length, account.Index + account.Length));
        }

        int? Gap(Match a, Match b)
        {
            var (from, to) = a.Index < b.Index ? (a.Index + a.Length, b.Index) : (b.Index + b.Length, a.Index);
            var between = Math.Max(0, to - from);
            if (between > (isTable ? 2_000 : 120)) return null;
            return isTable && between > 0 && text.AsSpan(from, between).Contains('\n') ? null : between;
        }

        void Add(string bsb, string account, int start, int end)
        {
            var bsbDigits = AustralianChecksums.DigitsOnly(bsb);
            var parts = account.Split([' ', '-'], StringSplitOptions.RemoveEmptyEntries).ToList();
            while (parts.Count > 1 && parts.Sum(static p => p.Length) > 10) parts.RemoveAt(parts.Count - 1); // What follows is another number, such as an amount.
            var acctDigits = string.Concat(parts);
            if (!AustralianChecksums.ValidateAuBsb(bsbDigits) || acctDigits.Length is < 5 or > 10 || AustralianChecksums.IsAllSameDigit(acctDigits)) return;
            if (hits.Any(h => h.RuleId == ClassifierRuleIds.AuBsbAccount && h.SourceSegment == source && h.OffsetStart < end && h.OffsetEnd > start)) return;

            var combined = $"{bsbDigits}-{acctDigits}";
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuBsbAccount,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuBsbAccount),
                Category: "financial",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(combined),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuBsbAccount, combined),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: start,
                OffsetEnd: end));
        }
    }

    private static void ScanTfnNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        var column = new ColumnCheck(text, TfnRegex(), AustralianChecksums.ValidateAuTfn);
        foreach (Match m in TfnRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuTfn(digits)) continue;

            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            var hasExplicitTfnContext = ExplicitTfnContextRegex().IsMatch(ctx);
            var hasTfnContext = hasExplicitTfnContext || TfnContextRegex().IsMatch(ctx);
            var hasNegativeContext = NegativeTfnContextRegex().IsMatch(ctx);
            var isProven = !hasExplicitTfnContext && column.IsProven(m.Index);
            if (!isProven)
            {
                // Never fire if explicitly labelled as order/invoice/ACN/phone/reference unless explicit 'TFN' / 'Tax File' is present
                if (hasNegativeContext && !hasExplicitTfnContext) continue;
                if (!hasExplicitTfnContext && (isCsvRow ? !column.FitsItsColumn(m.Index) : NumberTables.HasAnotherName(text, m.Index, endIdx))) continue;

                // Reject unlabelled row-of-numbers tables (e.g. product SKUs / numeric IDs)
                if (!hasTfnContext && AustralianChecksums.LooksLikeRowOfNumbers(text, m.Index, endIdx)) continue;

                // In structured CSV rows, require explicit TFN/tax/payroll column header so arbitrary 9-digit columns don't false-positive
                if (isCsvRow && !hasTfnContext) continue;

                // Outside CSV, require either explicit TFN context OR 3-3-3 grouping, and not a part number such as "003-240219"
                var hasGrouping = m.Value is [_, _, _, ' ', _, _, _, ' ', _, _, _] or [_, _, _, '-', _, _, _, '-', _, _, _];
                if (!hasTfnContext && (!hasGrouping || AustralianChecksums.IsPartOfAList(text, m.Index, endIdx) || NumberTables.Holds(text, m.Index, endIdx, AustralianChecksums.ValidateAuTfn))) continue;
            }

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuTfn,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuTfn),
                Category: "pii",
                Severity: Severities.Critical,
                Confidence: hasTfnContext || isProven ? "high" : "medium",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuTfn, digits),
                ChecksumVerified: true,
                ContextMatched: hasTfnContext,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    /// <summary>A form often gives each digit a box of its own, so the number is read as "1 2 3 4 5 6 7 8 2".</summary>
    private static void ScanTfnInBoxes(string text, string source, List<ClassifierHit> hits)
    {
        if (!ExplicitTfnContextRegex().IsMatch(text)) return;
        foreach (Match m in BoxedDigitsRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuTfn(digits) || !ExplicitTfnContextRegex().IsMatch(text.AsSpan(Math.Max(0, m.Index - 120), Math.Min(120, m.Index)))) continue;
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuTfn,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuTfn),
                Category: "pii",
                Severity: Severities.Critical,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuTfn, digits),
                ChecksumVerified: true,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static void ScanAcnNumbers(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in TfnRegex().Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);
            if (!AustralianChecksums.ValidateAuAcn(digits)) continue;

            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            if (!AcnContextRegex().IsMatch(ctx)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuAcn,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuAcn),
                Category: "identity",
                Severity: Severities.Low,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(digits),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuAcn, digits),
                ChecksumVerified: true,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    private static void ScanDriverLicences(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in DriverLicencePhraseRegex().Matches(text))
        {
            var rawVal = m.Groups["num"].Value.Trim();
            var normVal = rawVal.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant();
            if (normVal.Length is < 6 or > 10) continue;

            // A licence can also be for software, liquor or building work.
            if (m.Groups["bare"].Success && OtherLicenceRegex().IsMatch(GetLocalContext(text, m.Index, m.Index + m.Length, isCsvRow))) continue;

            var state = ResolveNearestAustralianState(text, m.Index, m.Index + m.Length, m.Value, isCsvRow);
            if (!MatchesJurisdictionLicenceFormat(state, normVal)) continue;

            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuDriverLicence,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuDriverLicence),
                Category: "pii",
                Severity: Severities.High,
                Confidence: state is not null ? "high" : "medium",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(normVal),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuDriverLicence, $"{state ?? "AU"}:{normVal}"),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: state is not null ? $"AU-{state}" : "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: m.Index + m.Length));
        }
    }

    private static string? ResolveNearestAustralianState(
        string text,
        int matchStart,
        int matchEnd,
        string matchedPhrase,
        bool isCsvRow)
    {
        // 1. Direct state token inside the matched phrase itself
        var direct = FindNearestStateInWindow(matchedPhrase, matchedPhrase.Length / 2);
        if (direct is not null) return direct;

        // 2. Same line (or same CSV row) picking the nearest state token by character distance
        var (lineStart, lineEnd) = Nearby.Line(text, matchStart, matchEnd);
        var line = text[lineStart..lineEnd];
        var anchorInLine = matchStart - lineStart;
        var sameLine = FindNearestStateInWindow(line, anchorInLine);
        if (sameLine is not null) return sameLine;

        if (isCsvRow) return null;

        // 3. Fallback bounded context (preceding 48 chars)
        var winStart = Math.Max(0, matchStart - 48);
        var window = text[winStart..matchEnd];
        return FindNearestStateInWindow(window, matchStart - winStart);
    }

    private static string? FindNearestStateInWindow(string window, int anchorOffset)
    {
        var lower = window.ToLowerInvariant();
        string? bestCode = null;
        var bestDistance = int.MaxValue;

        foreach (var (code, tokens) in JurisdictionTokens)
        {
            foreach (var token in tokens)
            {
                var idx = 0;
                while ((idx = lower.IndexOf(token, idx, StringComparison.Ordinal)) >= 0)
                {
                    var leftOk = idx == 0 || !char.IsLetterOrDigit(lower[idx - 1]);
                    var end = idx + token.Length;
                    var rightOk = end == lower.Length || !char.IsLetterOrDigit(lower[end]);
                    if (leftOk && rightOk)
                    {
                        var distance = Math.Abs(idx - anchorOffset);
                        if (distance < bestDistance)
                        {
                            bestDistance = distance;
                            bestCode = code;
                        }
                    }

                    idx += token.Length;
                }
            }
        }

        return bestCode;
    }

    private static bool MatchesJurisdictionLicenceFormat(string? state, string normVal) => state switch
    {
        "NSW" => NswLicenceRegex().IsMatch(normVal),
        "VIC" => VicLicenceRegex().IsMatch(normVal),
        "QLD" => QldLicenceRegex().IsMatch(normVal),
        "WA" => WaLicenceRegex().IsMatch(normVal),
        "SA" => SaLicenceRegex().IsMatch(normVal),
        "TAS" => TasLicenceRegex().IsMatch(normVal),
        "ACT" => ActLicenceRegex().IsMatch(normVal),
        "NT" => NtLicenceRegex().IsMatch(normVal),
        _ => GenericAuLicenceRegex().IsMatch(normVal),
    };

    private static void ScanAustralianPassports(string text, string source, bool isCsvRow, List<ClassifierHit> hits)
    {
        foreach (Match m in PassportRegex().Matches(text))
        {
            var endIdx = m.Index + m.Length;
            var ctx = GetLocalContext(text, m.Index, endIdx, isCsvRow);
            if (!PassportContextRegex().IsMatch(ctx)) continue;

            var value = m.Value.ToUpperInvariant();
            hits.Add(new ClassifierHit(
                RuleId: ClassifierRuleIds.AuPassport,
                RuleName: ClassifierRuleIds.Label(ClassifierRuleIds.AuPassport),
                Category: "pii",
                Severity: Severities.High,
                Confidence: "high",
                MaskedValue: SecurityHelpers.MaskSensitiveValue(value),
                ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue(ClassifierRuleIds.AuPassport, value),
                ChecksumVerified: false,
                ContextMatched: true,
                Jurisdiction: "AU",
                SourceSegment: source,
                OffsetStart: m.Index,
                OffsetEnd: endIdx));
        }
    }

    /// <summary>
    /// Applies the organisation's own rules. A rule that takes too long on some text is left there, because
    /// one pattern must not hold up a whole scan. True when that happened, so the file is not called clean.
    /// </summary>
    private static bool ScanCustomRules(string text, string source, IReadOnlyList<CustomClassifierRule> customRules, List<ClassifierHit> hits, List<string> warnings)
    {
        var missed = false;
        if (CustomPatterns.Count > 1_000) CustomPatterns.Clear();
        foreach (var rule in customRules)
        {
            var name = string.IsNullOrWhiteSpace(rule.Name) ? rule.Id : rule.Name;
            try
            {
                var pattern = CustomPatterns.GetOrAdd((rule.Pattern, rule.CaseInsensitive), static key =>
                    new Regex(key.Pattern, RegexOptions.CultureInvariant | (key.IgnoreCase ? RegexOptions.IgnoreCase : RegexOptions.None), TimeSpan.FromMilliseconds(250)));
                foreach (Match m in pattern.Matches(text))
                {
                    if (m.Length == 0) continue;
                    hits.Add(new ClassifierHit(
                        RuleId: ClassifierRuleIds.CustomRule,
                        RuleName: name,
                        Category: "custom",
                        Severity: Severities.Rank(rule.Severity) > 0 ? rule.Severity : Severities.High,
                        Confidence: "medium",
                        MaskedValue: SecurityHelpers.MaskSensitiveValue(m.Value),
                        ValueFingerprint: SecurityHelpers.FingerprintSensitiveValue($"{ClassifierRuleIds.CustomRule}:{rule.Id}", m.Value),
                        ChecksumVerified: false,
                        ContextMatched: true,
                        Jurisdiction: null,
                        SourceSegment: source,
                        OffsetStart: m.Index,
                        OffsetEnd: m.Index + m.Length));
                }
            }
            catch (RegexMatchTimeoutException)
            {
                missed = true;
                var warning = $"Your rule '{name}' took too long, so not all of the text was checked against it";
                if (!warnings.Contains(warning)) warnings.Add(warning);
            }
            catch (ArgumentException ex)
            {
                missed = true;
                warnings.Add($"Your rule '{name}' has a pattern that is not valid, so it was not used. {ex.Message}");
            }
        }

        return missed;
    }

    private static readonly ConcurrentDictionary<(string Pattern, bool IgnoreCase), Regex> CustomPatterns = new();

    /// <summary>
    /// Extracts bounded surrounding context for false-positive suppression.
    /// In enriched CSV rows ("col1: val1 ; col2: val2"), context is strictly confined
    /// to the current cell so adjacent column headers never bleed across columns.
    /// Underscores and camelCase/PascalCase identifier boundaries are expanded to spaces
    /// so keys in .NET web.config, JSON, Python, SQL, and logs (e.g. DefaultEmployeeTfn,
    /// ndis_participant_id, OrderId) match word boundaries cleanly.
    /// </summary>
    private static string GetLocalContext(string text, int start, int end, bool isCsvRow)
    {
        if (isCsvRow)
        {
            return NormaliseContextTokens(Nearby.Cell(text, start, end));
        }

        var winStart = Math.Max(0, start - 64);
        var winEnd = Math.Min(text.Length, end + 48);
        return NormaliseContextTokens(text.AsSpan(winStart, winEnd - winStart));
    }

    private static string NormaliseContextTokens(ReadOnlySpan<char> slice)
    {
        if (slice.IsEmpty) return string.Empty;
        var sb = new StringBuilder(slice.Length + 16);
        for (var i = 0; i < slice.Length; i++)
        {
            var ch = slice[i];
            if (ch == '_')
            {
                sb.Append(' ');
                continue;
            }

            if (i > 0 && char.IsUpper(ch))
            {
                var prev = slice[i - 1];
                var camelSplit = char.IsLower(prev);
                var acronymSplit = char.IsUpper(prev) && i + 1 < slice.Length && char.IsLower(slice[i + 1]);
                if (camelSplit || acronymSplit)
                {
                    sb.Append(' ');
                }
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Settles which rule a piece of text belongs to when several match it, then counts what is left. Each
    /// value counts once however often it appears, so the count is close to the number of people or keys.
    /// Only the first few matches of each kind are kept as examples.
    /// </summary>
    /// <param name="places">What a person would call the part of the file that each piece of text came from.</param>
    /// <returns>Also what is in each part of the file, most first. Empty when it was all in the main text.</returns>
    internal static (List<ClassifierHit> Examples, Dictionary<string, int> Counts, List<FilePart> FoundIn) Resolve(
        List<ClassifierHit> hits, int maxHitsPerRule, Dictionary<string, string?>? places = null)
    {
        var parts = new Dictionary<string, Dictionary<string, HashSet<string>>>(StringComparer.Ordinal);
        var examples = new List<ClassifierHit>();
        var examplesPerRule = new Dictionary<string, int>(StringComparer.Ordinal);
        var values = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

        foreach (var part in hits.GroupBy(static h => h.SourceSegment, StringComparer.Ordinal).OrderBy(static g => g.Key, StringComparer.Ordinal))
        {
            var taken = new bool[Math.Max(0, part.Max(static h => h.OffsetEnd))];
            var settled = new List<ClassifierHit>();
            foreach (var hit in part
                .OrderByDescending(static h => RulePriority.GetValueOrDefault(h.RuleId, 10))
                .ThenByDescending(static h => h.OffsetEnd - h.OffsetStart)
                .ThenBy(static h => h.OffsetStart))
            {
                // A marking can sit on the same text as anything else.
                if (hit.RuleId != ClassifierRuleIds.PspfMarking && hit.OffsetEnd > hit.OffsetStart)
                {
                    var place = taken.AsSpan(hit.OffsetStart, hit.OffsetEnd - hit.OffsetStart);
                    if (place.Contains(true)) continue;
                    place.Fill(true);
                }

                settled.Add(hit);
            }

            Dictionary<string, HashSet<string>>? inPart = null;
            if (places?.TryGetValue(part.Key, out var name) == true && !parts.TryGetValue(name ?? MainText, out inPart)) parts[name ?? MainText] = inPart = new(StringComparer.Ordinal);
            foreach (var hit in settled.OrderBy(static h => h.OffsetStart))
            {
                if (inPart is not null)
                {
                    if (!inPart.TryGetValue(hit.RuleId, out var here)) inPart[hit.RuleId] = here = new HashSet<string>(StringComparer.Ordinal);
                    here.Add(hit.ValueFingerprint);
                }

                if (!values.TryGetValue(hit.RuleId, out var seen)) values[hit.RuleId] = seen = new HashSet<string>(StringComparer.Ordinal);
                if (!seen.Add(hit.ValueFingerprint)) continue;

                var shown = examplesPerRule.GetValueOrDefault(hit.RuleId);
                if (shown >= maxHitsPerRule) continue;
                examplesPerRule[hit.RuleId] = shown + 1;
                examples.Add(hit);
            }
        }

        // Parts with as much in them stay in the order of the file.
        var order = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var name in (places ?? []).Values) order.TryAdd(name ?? MainText, order.Count);
        var foundIn = parts.Keys.All(static p => p == MainText) ? [] : parts
            .Select(static p => new FilePart(p.Key, p.Value.ToDictionary(static v => v.Key, static v => v.Value.Count, StringComparer.Ordinal)))
            .OrderByDescending(static p => p.Counts.Values.Sum())
            .ThenBy(p => order[p.Name])
            .ToList();
        return (examples, values.ToDictionary(static v => v.Key, static v => v.Value.Count, StringComparer.Ordinal), foundIn);
    }

    private const string MainText = "The main text";

    // Source-generated regexes (100% Native AOT, zero runtime compilation)
    [GeneratedRegex(
        @"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\s\S]{16,8192}?-----END (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
        RegexOptions.CultureInvariant)]
    private static partial Regex PemPrivateKeyRegex();

    [GeneratedRegex(
        @"-----BEGIN OpenVPN Static key V1-----[\s\S]{64,4096}?-----END OpenVPN Static key V1-----",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OpenVpnStaticKeyRegex();

    [GeneratedRegex(
        @"(?:^|[\r\n;\s])(?:(?:interface|peer)\s+)?(?:PrivateKey|PresharedKey)\s*[:=]\s*(?<key>[A-Za-z0-9+/]{43}=)(?=\s|$|;)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WireGuardPrivateKeyRegex();

    [GeneratedRegex(
        @"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex AgeSecretKeyRegex();

    [GeneratedRegex(
        @"DefaultEndpointsProtocol=https?;AccountName=[a-z0-9]{3,24};AccountKey=[A-Za-z0-9+/=]{40,128}(?:;EndpointSuffix=[A-Za-z0-9.\-]+)?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AzureConnectionStringRegex();

    [GeneratedRegex(
        @"Endpoint=sb://[a-zA-Z0-9.\-]{3,128}/?;SharedAccessKeyName=[^;\s'""]{2,64};SharedAccessKey=(?<key>[A-Za-z0-9+/=]{24,128})(?:;EntityPath=[^;\s'""]{1,128})?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AzureServiceBusConnectionRegex();

    [GeneratedRegex(
        @"AccountEndpoint=https://[a-zA-Z0-9.\-]{3,128}(?::\d{2,5})?/?;AccountKey=(?<key>[A-Za-z0-9+/=]{40,128});?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AzureCosmosConnectionRegex();

    [GeneratedRegex(
        @"https?:\/\/[^\s'""<>]{16,1536}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsPresignedUrlRegex();

    [GeneratedRegex(
        @"X-Amz-Signature=(?<sig>[0-9a-fA-F]{64})(?=[&\s'""<>]|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsPresignedSignatureRegex();

    [GeneratedRegex(
        @"(?:SharedAccessSignature=|\?)(?:[a-z]{1,4}=[^&\s]{1,64}&){2,}sig=[A-Za-z0-9%+/=]{24,128}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AzureSasTokenRegex();

    [GeneratedRegex(
        @"(?:azure[_\-\s]?(?:client|tenant|app)[_\-\s]?secret|entra[_\-\s]?client[_\-\s]?secret)\s*[:=]\s*['""]?(?<secret>[A-Za-z0-9~._\-]{30,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AzureEntraSecretRegex();

    [GeneratedRegex(
        @"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex GithubTokenRegex();

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(
        @"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex AwsAccessKeyRegex();

    [GeneratedRegex(
        @"(?:aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key|secret[_\-\s]?access[_\-\s]?key)\s*[:=]\s*['""]?(?<secret>[A-Za-z0-9/+=]{40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsSecretKeyRegex();

    [GeneratedRegex(
        @"aws[_\-\s]?session[_\-\s]?token\s*[:=]\s*['""]?(?<token>(?:FwoGZXIvYXdz|IQoJb3JpZ2lu)[A-Za-z0-9/+=]{68,512})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsSessionTokenRegex();

    [GeneratedRegex(@"(?:^|[^A-Za-z0-9])(?:aws|secret[_\-\s]?access[_\-\s]?key|iam|s3)(?:[^A-Za-z0-9]|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsSecretContextRegex();

    [GeneratedRegex(@"(?<!\d)(?:\d{4}[\s\-]?){3}\d{3,4}(?!\d)|(?<!\d)\d{4}[\s\-]?\d{6}[\s\-]?\d{5}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex PaymentCardRegex();

    [GeneratedRegex(@"\b(?:card|visa|master\s*card|amex|credit|debit|pan|payment|cvv|expiry|billing|cc\s?(?:no|num|number)|ccn)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PaymentCardContextRegex();

    [GeneratedRegex(@"(?<!\d)[2-6]\d{3}[\s\-]?\d{5}[\s\-]?\d(?:[\s\/\-]?[1-9])?(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex MedicareRegex();

    [GeneratedRegex(@"\b(?:medi\s*care|m'?care|irn|health\s*fund|patient|aushic|medi\s*care\s*(?:no|num|number|card|id))\b|\^MC\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MedicareContextRegex();

    [GeneratedRegex(@"(?<!\d)[1-9]\d[\s\-]?\d{3}[\s\-]?\d{3}[\s\-]?\d{3}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AbnRegex();

    [GeneratedRegex(@"\b(?:abn|australian\s+business\s+number|supplier\s+abn|vendor\s+abn|business\s+no)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AbnContextRegex();

    [GeneratedRegex(@"\bbsb(?:[\s_]*(?:no\.?|num(?:ber)?|code|#))?[\s_]*[:=\-]?\s*(?<bsb>\d{3}[\s\-]?\d{3})(?!\d)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BsbRegex();

    [GeneratedRegex(@"\b(?:a/c|acct|acc(?:ount)?)(?:[\s_]*(?:no\.?|num(?:ber)?|#))?[\s_]*[:=\-]?\s*(?<acct>\d{5,10}|\d{2,5}(?:[ \-]\d{2,5}){1,3})(?!\d)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BankAccountRegex();

    /// <summary>"062-000 12345678", which needs a word about banking before it.</summary>
    [GeneratedRegex(@"(?<![\d\-])(?<bsb>\d{3}-\d{3})[\s,/|]{1,4}(?<acct>\d{6,9})(?![\d\-])", RegexOptions.CultureInvariant)]
    private static partial Regex BsbThenNumberRegex();

    [GeneratedRegex(@"\b(?:bsb|bank|a/c|acct|account|eft|direct\s+(?:debit|deposit|credit)|pay(?:ment)?\s+to|transfer|cba|commbank|westpac|nab|anz|bendigo|macquarie|ing)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BankContextRegex();

    /// <summary>One payment in the file format Australian banks take, known as ABA or Cemtex.</summary>
    [GeneratedRegex(@"(?<=^|\n)1(?<bsb>\d{3}-\d{3})(?<acct>[ \d\-]{9})[ NTWXY](?:13|5[0-7])\d{10}", RegexOptions.CultureInvariant)]
    private static partial Regex AbaPaymentRegex();

    [GeneratedRegex(@"(?<![\d.])\d{14,16}(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex LongNumberRegex();

    [GeneratedRegex(@"(?<![\d.])\d(?:[ \t|]{1,3}\d){8}(?![ \t|]{0,3}\d)", RegexOptions.CultureInvariant)]
    private static partial Regex BoxedDigitsRegex();

    [GeneratedRegex(@"\b(?:test|sandbox|stripe|example|dummy|sample|mock|demo)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TestContextRegex();

    [GeneratedRegex(@"\b(?:software|product|app|windows|microsoft|adobe|oracle|activation|oem|liquor|builders?|building|contractors?|electrical|plumb\w*|fishing|firearms?|business|trade|gaming|gambling|real\s+estate|security\s+licen[cs]e|financial\s+services|afsl|mining|radio|import|export|mit|gpl|apache)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherLicenceRegex();

    [GeneratedRegex(@"(?<!\d)\d{3}[\s\-]?\d{3}[\s\-]?\d{3}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex TfnRegex();

    [GeneratedRegex(@"\b(?:tfn|t\.f\.n|tax\s*file(?:\s*(?:no|num|number))?)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ExplicitTfnContextRegex();

    [GeneratedRegex(@"\b(?:tfn|t\.f\.n|tax\s*(?:file(?:\s*(?:no|num|number))?|no|num|number|id)|ato|payroll|superannuation|withholding)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TfnContextRegex();

    [GeneratedRegex(@"\b(?:order|invoice|receipt|ticket|tracking|ref(?:erence)?|po\s*number|phone|tel|mobile|fax|acn|arsn|asic|sku|product|serial|abn)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NegativeTfnContextRegex();

    [GeneratedRegex(@"\b(?:phone|tel|mobile|fax|track(?:ing)?|parcel|consignment|barcode|imei|iccid|meid|order|invoice|sku|serial|timestamp|epoch)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NegativeNumericContextRegex();

    [GeneratedRegex(@"\b(?:acn|arsn|asic|australian\s+company\s+number|company\s+number)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AcnContextRegex();

    [GeneratedRegex(
        @"\b(?:(?:nsw|vic|qld|wa|sa|tas|act|nt)\s+)?(?:(?:driver(?:'s|\u2019s|s)?|driving)[\s_]*licen[cs]e(?:[\s_]*(?:no\.?|num(?:ber)?|id|#))?|licen[cs]e[\s_]*(?:no\.?|num(?:ber)?)?\s*\(driver(?:'?s)?\)|(?<bare>licen[cs]e)[\s_]*(?:no\.?|num(?:ber)?|#)|dl\s*(?:no\.?|num(?:ber)?|#)?)\s*[:=\-#]?\s*(?<num>(?=[A-Z\-]*\d)[A-Z0-9][A-Z0-9\-]{5,9})\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DriverLicencePhraseRegex();

    [GeneratedRegex(@"^(?:\d{6,8}|[A-Z]{1,2}\d{4,6})$", RegexOptions.CultureInvariant)]
    private static partial Regex NswLicenceRegex();

    [GeneratedRegex(@"^\d{8,9}$", RegexOptions.CultureInvariant)]
    private static partial Regex VicLicenceRegex();

    [GeneratedRegex(@"^\d{8,9}$", RegexOptions.CultureInvariant)]
    private static partial Regex QldLicenceRegex();

    [GeneratedRegex(@"^\d{7}$", RegexOptions.CultureInvariant)]
    private static partial Regex WaLicenceRegex();

    [GeneratedRegex(@"^(?:[A-Z]\d{5}|\d{6})$", RegexOptions.CultureInvariant)]
    private static partial Regex SaLicenceRegex();

    [GeneratedRegex(@"^(?:\d{6,8}|[A-Z]{1,2}\d{5,6})$", RegexOptions.CultureInvariant)]
    private static partial Regex TasLicenceRegex();

    [GeneratedRegex(@"^\d{8,10}$", RegexOptions.CultureInvariant)]
    private static partial Regex ActLicenceRegex();

    [GeneratedRegex(@"^\d{6,8}$", RegexOptions.CultureInvariant)]
    private static partial Regex NtLicenceRegex();

    [GeneratedRegex(@"^(?:\d{6,10}|[A-Z]{1,2}\d{5,7})$", RegexOptions.CultureInvariant)]
    private static partial Regex GenericAuLicenceRegex();

    [GeneratedRegex(@"\b(?:[ENMPRU]|PA|PB|PC|PD|PE|PF|PG|PH|PJ|PK|PL|PM|PN|PP|PR|PS|PT|PU|PV|PW|PX|PY|PZ)\d{7}\b", RegexOptions.CultureInvariant)]
    private static partial Regex PassportRegex();

    [GeneratedRegex(@"\b(?:passport|dfat|travel\s*doc(?:ument)?|aus\s*passport)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PassportContextRegex();

    [GeneratedRegex(
        @"\b(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|sqlserver|mssql|rediss?|cockroachdb|redshift|clickhouse|snowflake):\/\/[^:\s\/@]{1,64}:(?<pwd>[^\s@\/]{6,128})@[^\s\/]{3,128}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DbUriConnectionRegex();

    [GeneratedRegex(
        @"(?:Server|Data\s+Source|jdbc:sqlserver:\/\/)\s*=?[^;\r\n]{2,128};[^\r\n]{0,160}?(?:Password|Pwd)\s*=\s*(?<pwd>[^;\r\n]{6,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AdoNetConnectionRegex();

    [GeneratedRegex(
        @"\bjdbc:(?:postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|cockroachdb|redshift|clickhouse|snowflake):\/\/[^\s\r\n?]{3,160}\?(?:[^\s\r\n]{0,200}&)?(?:password|pwd)=(?<pwd>[^\s&;'""\r\n]{6,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex JdbcQueryConnectionRegex();

    [GeneratedRegex(
        @"\b(?:amqps?|ldaps?|smtps?|ftps?|sftp):\/\/(?<user>[^:\s\/@]{1,64}):(?<pwd>[^\s@\/'""]{8,128})@(?<host>[A-Za-z0-9.\-]{3,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServiceCredentialUriRegex();

    [GeneratedRegex(
        @"\bhttps?:\/\/(?<key>[0-9a-f]{32})@[A-Za-z0-9.\-]{3,128}sentry[A-Za-z0-9.\-]*\/[0-9]{1,12}\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SentryDsnRegex();

    [GeneratedRegex(
        @"\bnpmAuthToken\s*:\s*['""]?(?<token>[A-Za-z0-9_\-.~+/=]{16,128})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex YarnNpmAuthTokenRegex();

    [GeneratedRegex(@"(?<!\d)8003[\s\-]?60\d{2}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AuIhiRegex();

    [GeneratedRegex(@"(?<!\d)8003[\s\-]?6[12]\d{2}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AuHpiRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9])\d{5,6}[0-9A-HJ-NP-RT-Y][YXWTLKJHFBA](?![A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex AuMedicareProviderRegex();

    [GeneratedRegex(@"\b(?:medicare\s+provider|provider\s*(?:no|num|number|id)|prescriber|pbs\s+provider|practitioner\s*(?:no|num|number)|clinic\s+provider)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuMedicareProviderContextRegex();

    [GeneratedRegex(@"(?<!\d)[1-9]\d{6}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AuPbsPrescriberRegex();

    [GeneratedRegex(@"\b(?:pbs\s+prescriber|prescriber\s*(?:no|num|number|id)|pbs\s+(?:no|num|number))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuPbsPrescriberContextRegex();

    [GeneratedRegex(@"(?<!\d)\d{13}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AuVisaGrantRegex();

    [GeneratedRegex(@"\b(?:visa\s*grant|vevo|home\s+affairs|immi\s*card|visa\s*(?:no|num|number|ref)|subclass\s*\d{3})\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuVisaGrantContextRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9])(?:[1-9]\d[\s\-]?\d{3}[\s\-]?\d{3}[\s\-]?\d{3}[\s\-]?\d{3}|[A-Z]{3}\d{4}AU)(?![A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex AuSuperUsiRegex();

    [GeneratedRegex(@"\b(?:usi|super(?:annuation)?|super\s*stream|apra|super\s*fund|super\s*choice)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuSuperUsiContextRegex();

    [GeneratedRegex(@"(?<!\d)\d{3}[\s\-]?\d{3}[\s\-]?\d{3}[\s\-]?[A-HJ-NP-Z](?![A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex AuCrnRegex();

    [GeneratedRegex(@"\b(?:crn|centrelink|services\s+australia|customer\s+reference\s+number|my\s*gov)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuCrnContextRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9])[NVQWST](?:[A-Z]{0,2}|[\s\-])?\d{4,7}[A-Z]?(?![A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex AuDvaRegex();

    [GeneratedRegex(@"\b(?:dva|veteran(?:s)?(?:'s)?|gold\s+card|white\s+card|orange\s+card|repatriation|veteran\s+file)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuDvaContextRegex();

    [GeneratedRegex(
        @"(?<![A-Za-z0-9+/])LS0tLS1CRUdJTi[A-Za-z0-9+/]{34,}={0,2}(?![A-Za-z0-9+/=])",
        RegexOptions.CultureInvariant)]
    private static partial Regex Base64PemHeaderRegex();

    [GeneratedRegex(@"(?<!\d)036(?:[\s\-]?\d{4}){3}(?!\d)|(?<!\d)036(?:[\s\-]?\d{3}){4}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AuDinRegex();

    [GeneratedRegex(@"\b(?:director\s*(?:id|identification|number|no)|abrs|asic\s*director|\bdin\b)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuDinContextRegex();

    [GeneratedRegex(
        @"\b(?:(?:xoxb|xoxp|xoxa|xoxr|xapp)-[0-9]{8,14}-[0-9A-Za-z\-]{16,64}|xoxe\.xox[pb]-[0-9]-[A-Za-z0-9\-]{60,200}|xoxe-[0-9]-[A-Za-z0-9\-]{60,200}|[A-Za-z0-9]{52,72}AAAA[A-Za-z0-9]{4}AZDO[A-Za-z0-9]{4}|GOCSPX-[A-Za-z0-9_\-]{28}|gsk_[A-Za-z0-9]{48,64}|pplx-[a-f0-9]{48}|tskey-(?:auth|api|client)-[A-Za-z0-9]{10,24}-[A-Za-z0-9]{24,48}|v1\.0-[a-f0-9]{24}-[a-f0-9]{146}|oy2[a-z0-9]{43}|gl(?:rt|dt|agent|oas|cbt|imt|ft)-[A-Za-z0-9_\-]{20,64}|dckr_pat_[A-Za-z0-9_\-]{27,64}|sk-or-v1-[a-f0-9]{64}|xai-[A-Za-z0-9]{64,96}|sdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|pul-[a-f0-9]{40}|bkua_[a-f0-9]{40}|pat-(?:na1|eu1|ap1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|sntry[sui]_[A-Za-z0-9+/=_\-]{40,120}|rubygems_[a-f0-9]{48}|cio[A-Za-z0-9]{32}|sk\.eyJ1Ijoi[A-Za-z0-9_\-]{12,120}\.[A-Za-z0-9_\-]{16,120}|shpss_[0-9a-fA-F]{32}|glc_eyJ[A-Za-z0-9+/=_\-]{30,300}|lin_(?:oauth|wh)_[A-Za-z0-9]{32,64}|ntn_[A-Za-z0-9]{40,80}|f[om][12]_[A-Za-z0-9_\-]{36,120}|rnd_[A-Za-z0-9]{28,48}|sq[upa]_[0-9a-f]{40}|napi_[a-z0-9]{56,80}|AAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{120,160}|sl\.[A-Za-z0-9_\-]{120,220}|access_token\$production\$[0-9a-z]{12,24}\$[0-9a-f]{32}|SWMTKN-1-[A-Za-z0-9]{45,55}-[A-Za-z0-9]{20,30}|AKCp[A-Za-z0-9]{60,80}|CCIPAT_[A-Za-z0-9_]{32,64}|mlsn\.[0-9a-f]{64}|da2-[a-z2-7]{26}|pscale_(?:pw|oauth)_[A-Za-z0-9_.\-]{32,64}|pat\.[A-Za-z0-9_\-]{20,24}\.[a-f0-9]{24}\.[A-Za-z0-9]{18,24}|rzp_live_[A-Za-z0-9]{14,24}|st\.[0-9a-f]{24}\.[0-9a-f]{32}\.[0-9a-f]{32}|vercel_blob_rw_[A-Za-z0-9_]{24,64}|sb_secret_[A-Za-z0-9_\-]{24,64}|r8_[A-Za-z0-9]{37}|bk(?:ag|ct)_[A-Za-z0-9]{32,64}|0\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[A-Za-z0-9]{20,24}:[A-Za-z0-9+/=]{20,32}|tfp_[A-Za-z0-9_\-]{44}_[A-Za-z0-9]{14}|CFPAT-[A-Za-z0-9_\-]{43}|dt0c01\.[A-Z2-7]{24}\.[A-Z2-7]{64}|pcsk_[A-Za-z0-9_]{60,80}|lsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}|sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|phx_[A-Za-z0-9]{43}|tvly-(?:dev-|prod-)?[A-Za-z0-9]{32}|EZAK[A-Za-z0-9]{52,60}|nfp_[A-Za-z0-9]{40}|pk_[0-9]{6,10}_[A-Z0-9]{32}|hc[ax]ik_[0-9a-z]{58}|rdme_[a-z0-9]{70}|csk-[a-z0-9]{48}|tgp_v1_[A-Za-z0-9_\-]{40,64}|dose[0-9a-f]{32}|FLWSECK-[0-9a-f]{32}-X|2\/[0-9]{12,18}\/[0-9]{12,18}:[0-9a-f]{32}|pa-[A-Za-z0-9_\-]{43}|KEY01[0-9A-Za-z]{22}_[0-9A-Za-z]{22}|retool_[0-9a-f]{2}_[0-9a-f]{64}|wandb_v1_[A-Za-z0-9_]{60,96}|cal_live_[0-9a-f]{32}|cu_[0-9a-f]{32}|fmu1-[0-9a-f]{8}-[0-9a-f]{32}-0-[0-9a-f]{32}|scapi_[0-9a-f]{64}|pk_[0-9a-f]{34}|rpa_[A-Z0-9]{40}|pdl_live_apikey_[A-Za-z0-9_\-]{36,64}|tr_prod_[A-Za-z0-9]{20,48}|unkey_[A-Za-z0-9]{22,48}|signkey-prod-[0-9a-f]{64}|xaat-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?:sk_live|rk_live)_[0-9A-Za-z]{24,99}|whsec_[0-9A-Za-z]{24,64}|sk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_\-]{32,128}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,160}|glpat-[A-Za-z0-9_\-]{20,64}|hv[sbr]\.[A-Za-z0-9_\-]{20,96}|sbp_[0-9a-f]{40}|glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}|NRAK-[A-Z0-9]{27}|do[opr]_v1_[a-f0-9]{64}|ATBB[A-Za-z0-9]{32}|figd_[A-Za-z0-9_\-]{40,60}|vcp_[A-Za-z0-9]{40,80}|dp\.(?:pt|st|sa|scim)\.[A-Za-z0-9]{40,64}|pat[A-Za-z0-9]{14}\.[0-9a-f]{64}|npm_[A-Za-z0-9]{36}|AIza[0-9A-Za-z\-_]{35}|pypi-AgEI[A-Za-z0-9\-_]{50,200}|SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}|dapi[a-f0-9]{32}(?:-\d)?|hf_[A-Za-z0-9]{30,64}|lin_api_[A-Za-z0-9]{32,64}|PMAK-[0-9a-f]{24}-[0-9a-f]{34}|shp(?:at|ca)_[0-9a-fA-F]{32}|sq0(?:atp|csp)-[0-9A-Za-z\-_]{22,43}|xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16}|pscale_tkn_[A-Za-z0-9_.\-]{32,64}|AT[AC]TT3x[A-Za-z0-9_\-=]{40,220}|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9\-_=]{60,80})\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex SaasApiTokenRegex();

    [GeneratedRegex(
        @"(?:dd[_\-\s]?(?:api|app)[_\-\s]?key|datadog[_\-\s]?(?:api|app)[_\-\s]?key)\s*[:=]\s*['""]?(?<token>[0-9a-f]{32,40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DatadogApiKeyRegex();

    [GeneratedRegex(
        @"(?:Authorization\s*[:=]\s*['""]?SSWS\s+|okta[_\-\s]?(?:api[_\-\s]?)?token\s*[:=]\s*['""]?)(?<token>00[A-Za-z0-9_\-]{38,42})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OktaApiTokenRegex();

    [GeneratedRegex(@"\bkey-[0-9a-f]{32}\b", RegexOptions.CultureInvariant)]
    private static partial Regex MailgunApiKeyRegex();

    [GeneratedRegex(@"\b(?<token>\d{8,10}:AA[A-Za-z0-9_\-]{33})\b", RegexOptions.CultureInvariant)]
    private static partial Regex TelegramBotTokenRegex();

    [GeneratedRegex(
        @"(?:^|[\r\n])\s*(?:users\s+user\s+|user\s+)(?<field>token|password)\s*[:=]\s*['""]?(?<val>[^\s'""]{12,256})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KubeconfigTokenOrPasswordRegex();

    [GeneratedRegex(
        @"(?:Authorization[\s:""=]{1,20}Splunk\s+|splunk[_\-\s]?hec[_\-\s]?token\s*[:=]\s*['""]?|hec[_\-\s]?token\s*[:=]\s*['""]?)(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SplunkHecTokenRegex();

    [GeneratedRegex(
        @"(?:^|[\r\n])[A-Za-z0-9._\-]{2,48}:(?<hash>(?:\$apr1\$[A-Za-z0-9./]{8}\$[A-Za-z0-9./]{22}|\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}|\{SHA\}[A-Za-z0-9+/]{27}=))",
        RegexOptions.CultureInvariant)]
    private static partial Regex HtpasswdLineRegex();

    [GeneratedRegex(
        @"(?:azure[_\-\s]?devops[_\-\s]?(?:pat|token)|azdo[_\-\s]?(?:pat|token)|vsts[_\-\s]?(?:pat|token)|system[_\-\s]?accesstoken)\s*[:=]\s*['""]?(?<token>[a-z2-7]{52})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClassicAzureDevOpsPatRegex();

    [GeneratedRegex(
        @"ConvertTo-SecureString\s+(?:-String\s+)?(?:""(?<pwd>[^""\r\n]{8,128})""|'(?<pwd>[^'\r\n]{8,128})')\s+(?:-Force\s+)?-AsPlainText\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellSecureStringRegex();

    [GeneratedRegex(
        @"twilio[_\-\s]?auth[_\-\s]?token\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TwilioAuthTokenRegex();

    [GeneratedRegex(
        @"\bansible[_\s]+(?:(?:ssh|become|winrm)[_\s]+)?pass(?:word)?\s*[:=]\s*(?:""(?<pwd>[^""\r\n]{8,128})""|'(?<pwd>[^'\r\n]{8,128})'|(?<pwd>[^\s'""\r\n]{8,128}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AnsiblePasswordRegex();

    [GeneratedRegex(
        @"mailchimp[_\-\s]?(?:api[_\-\s]?)?key\s*[:=]\s*['""]?(?<token>[a-f0-9]{32}-us\d{1,2})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MailchimpApiKeyRegex();

    [GeneratedRegex(
        @"(?:^|[\r\n])\s*(?<host>[A-Za-z0-9.\-*]{3,128}):(?<port>\d{2,5}|\*):(?<db>[A-Za-z0-9_.\-*]{1,64}):(?<user>[A-Za-z0-9_.\-]{1,64}):(?<pwd>[^\s\r\n]{8,128})",
        RegexOptions.CultureInvariant)]
    private static partial Regex PgpassLineRegex();

    [GeneratedRegex(
        @"\[(?:client|mysql|mysqldump)\][^\[]{0,240}?\bpassword\s*[:=]\s*(?:""(?<pwd>[^""\r\n]{8,128})""|'(?<pwd>[^'\r\n]{8,128})'|(?<pwd>[^\s'""\r\n]{8,128}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MySqlCnfPasswordRegex();

    [GeneratedRegex(
        @"resend[_\-\s]?(?:api[_\-\s]?)?key\s*[:=]\s*['""]?(?<token>re_[A-Za-z0-9_]{28,48})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ResendApiKeyRegex();

    [GeneratedRegex(
        @"fastly[_\-\s]?(?:api[_\-\s]?)?(?:key|token)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FastlyApiTokenRegex();

    [GeneratedRegex(
        @"(?:Authorization[\s:""=]{1,24}ApiKey\s+|(?:elastic|es)[_\-\s]?api[_\-\s]?key\s*[:=]\s*['""]?)(?<b64>[A-Za-z0-9+/_\-]{24,256}={0,2})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ElasticApiKeyRegex();

    [GeneratedRegex(@"\bops_eyJ[A-Za-z0-9+/=_\-]{24,1200}", RegexOptions.CultureInvariant)]
    private static partial Regex OnePasswordServiceAccountRegex();

    [GeneratedRegex(
        @"(?:linode|akamai)[_\-\s]?(?:api[_\-\s]?)?(?:pat|token|key)\s*[:=]\s*['""]?(?<token>[0-9a-f]{64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LinodeApiTokenRegex();

    [GeneratedRegex(
        @"(?:sasl[._\s]+password|confluent[_\-\s]+(?:cloud[_\-\s]+)?api[_\-\s]+secret|sasl[._\s]+jaas[._\s]+config[^\r\n]{0,160}?\bpassword)\s*[:=]\s*(?:""(?<pwd>[^""\r\n]{10,128})""|'(?<pwd>[^'\r\n]{10,128})'|(?<pwd>[^\s'""\r\n;]{10,128}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KafkaSaslCredentialRegex();

    [GeneratedRegex(
        @"algolia[_\-\s]+admin[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AlgoliaAdminKeyRegex();

    [GeneratedRegex(
        @"(?:https:\/\/[A-Za-z0-9.\-]{2,80}\.webhook\.office\.com\/webhookb2\/[0-9a-f\-]{36}@[0-9a-f\-]{36}\/IncomingWebhook\/[0-9a-f]{32}\/[0-9a-f\-]{36}|https:\/\/prod-\d+\.[a-z0-9\-]{2,40}\.logic\.azure\.com(?::\d+)?\/workflows\/[0-9a-f]{32}\/triggers\/manual\/paths\/invoke[^\s'""<>]{0,256}\bsig=[A-Za-z0-9_\-%]{24,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TeamsOrWorkflowWebhookRegex();

    [GeneratedRegex(
        @"https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_\-]{60,72}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DiscordWebhookRegex();

    [GeneratedRegex(
        @"pagerduty[_\-\s]+(?:(?:integration|routing|service|api)[_\-\s]+)?(?:key|token)\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PagerDutyRoutingKeyRegex();

    [GeneratedRegex(
        @"\bapp[_\-\s]?key\s*[:=]\s*['""]?base64:(?<b64>[A-Za-z0-9+/]{22,44}={0,2})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LaravelAppKeyRegex();

    [GeneratedRegex(
        @"\b(?:django[_\-\s]?)?secret[_\-\s]?key\s*[:=]\s*(?:""(?<val>[^""\r\n]{32,120})""|'(?<val>[^'\r\n]{32,120})'|(?<val>[^\s'""\r\n]{32,120}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DjangoSecretKeyRegex();

    [GeneratedRegex(
        @"auth0[_\-\s]+(?:(?:m2m|mgmt|management|client|api)[_\-\s]+)?secret\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{32,96})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Auth0ClientSecretRegex();

    [GeneratedRegex(
        @"(?:mongodb[_\-\s]?atlas|atlas)[_\-\s]+private[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MongoDbAtlasPrivateKeyRegex();

    [GeneratedRegex(
        @"(?:Endpoint=https:\/\/[A-Za-z0-9.\-]{3,128}\.azconfig\.io;Id=[A-Za-z0-9_\-+:/=]{4,64};Secret=(?<key>[A-Za-z0-9+/=_\-]{32,128})|Endpoint=https:\/\/[A-Za-z0-9.\-]{3,128}\.service\.signalr\.net;AccessKey=(?<key>[A-Za-z0-9+/=_\-]{32,128}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AzureAppConfigOrSignalRRegex();

    [GeneratedRegex(
        @"postmark[_\-\s]+(?:(?:server|account|api)[_\-\s]+)?token\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PostmarkApiTokenRegex();

    [GeneratedRegex(
        @"metabase[_\-\s]+(?:api[_\-\s]+)?(?:key|token)\s*[:=]\s*['""]?(?<token>mb_[A-Za-z0-9+/=_\-]{32,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MetabaseApiKeyRegex();

    [GeneratedRegex(
        @"clickhouse[_\-\s]+(?:(?:cloud|api|http)[_\-\s]+)?(?:secret|key|token)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{32,96})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClickHouseApiSecretRegex();

    [GeneratedRegex(@"\bS[AUCO][A-Z2-7]{54}\b", RegexOptions.CultureInvariant)]
    private static partial Regex NatsNKeySeedRegex();

    [GeneratedRegex(
        @"(?:cohere|mistral)[_\-\s]+(?:api[_\-\s]+)?(?:key|token)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{32,48})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CohereOrMistralApiKeyRegex();

    [GeneratedRegex(
        @"(?:consul[_\-\s]+(?:http[_\-\s]+|acl[_\-\s]+)?token|nomad[_\-\s]+(?:acl[_\-\s]+|secret[_\-\s]+)?token)\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConsulOrNomadTokenRegex();

    [GeneratedRegex(
        @"jenkins[_\-\s]+(?:api[_\-\s]+)?(?:token|key)\s*[:=]\s*['""]?(?<token>11[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex JenkinsApiTokenRegex();

    [GeneratedRegex(
        @"fernet[_\-\s]+key\s*[:=]\s*['""]?(?<b64>[A-Za-z0-9_\-+/]{43}=)['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AirflowFernetKeyRegex();

    [GeneratedRegex(
        @"adyen[_\-\s]+(?:(?:live|api)[_\-\s]+){0,2}(?:key|token)\s*[:=]\s*['""]?(?<token>AQE[A-Za-z0-9+/=_\-]{48,120})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AdyenApiKeyRegex();

    [GeneratedRegex(
        @"(?:backblaze|b2)[_\-\s]+(?:(?:application|app|master)[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>K00[0-9][A-Za-z0-9+/=]{27,40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BackblazeB2KeyRegex();

    [GeneratedRegex(
        @"(?:zendesk[_\-\s]+(?:api[_\-\s]+)?token\s*[:=]\s*['""]?(?<token>[A-Za-z0-9]{40})|(?:redmine|gitea|forgejo)[_\-\s]+(?:api[_\-\s]+)?(?:key|token)\s*[:=]\s*['""]?(?<token>[0-9a-f]{40}))['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ZendeskRedmineGiteaTokenRegex();

    [GeneratedRegex(
        @"basic[._\-\s]+auth[._\-\s]+user[._\-\s]+info\s*[:=]\s*['""]?[A-Za-z0-9_\-]{6,64}:(?<secret>[^\s'""\r\n]{16,128})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KafkaBasicAuthUserInfoRegex();

    [GeneratedRegex(
        @"(?:hcloud|hetzner)[_\-\s]+(?:api[_\-\s]+)?(?:token|key)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9]{64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HetznerCloudTokenRegex();

    [GeneratedRegex(
        @"(?:scw|scaleway)[_\-\s]+secret[_\-\s]+key\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScalewaySecretKeyRegex();

    [GeneratedRegex(
        @"vultr[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[A-Z0-9]{36})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VultrApiKeyRegex();

    [GeneratedRegex(
        @"(?:snowsql[_\-\s]+pwd|snowflake[_\-\s]+(?:password|pwd))\s*[:=]\s*(?:""(?<pwd>[^""\r\n]{10,128})""|'(?<pwd>[^'\r\n]{10,128})'|(?<pwd>[^\s'""\r\n]{10,128}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SnowflakePasswordRegex();

    [GeneratedRegex(
        @"tunnel[_\-\s]?secret['""]?\s*[:=]\s*['""]?(?<b64>[A-Za-z0-9+/]{43}=)['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudflareTunnelSecretRegex();

    [GeneratedRegex(
        @"snyk[_\-\s]+(?:api[_\-\s]+)?(?:token|key)\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SnykApiTokenRegex();

    [GeneratedRegex(
        @"slack[_\-\s]+signing[_\-\s]+secret\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SlackSigningSecretRegex();

    [GeneratedRegex(
        @"okta[_\-\s]+(?:(?:oauth|oidc|app)[_\-\s]+)?client[_\-\s]+secret\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{40,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OktaClientSecretRegex();

    [GeneratedRegex(
        @"\b(?<id>[MN][A-Za-z0-9_\-]{23,27})\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40}\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex DiscordBotTokenRegex();

    [GeneratedRegex(
        @"(?:cf|cloudflare)[_\-\s]+access[_\-\s]+client[_\-\s]+secret\s*[:=]\s*['""]?(?<token>[0-9a-f]{64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudflareAccessSecretRegex();

    [GeneratedRegex(
        @"(?:upstash[_\-\s]+(?:redis[_\-\s]+)?(?:rest[_\-\s]+)?token|qstash[_\-\s]+token|hcp[_\-\s]+client[_\-\s]+secret)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-+=.]{36,120})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UpstashOrHcpTokenRegex();

    [GeneratedRegex(
        @"railway[_\-\s]+(?:api[_\-\s]+)?token\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RailwayApiTokenRegex();

    [GeneratedRegex(
        @"fireworks[_\-\s]+(?:api[_\-\s]+)?(?:key|token)\s*[:=]\s*['""]?(?<token>fw_[A-Za-z0-9]{24,48})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FireworksApiKeyRegex();

    [GeneratedRegex(
        @"(?:eleven[_\-\s]?labs[_\-\s]+(?:api[_\-\s]+)?key|xi[_\-\s]+api[_\-\s]+key)\s*[:=]\s*['""]?(?<token>sk_[0-9a-f]{48})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ElevenLabsApiKeyRegex();

    [GeneratedRegex(
        @"go[_\-\s]?cardless[_\-\s]+(?:(?:live|access|api)[_\-\s]+){0,2}(?:token|key)\s*[:=]\s*['""]?(?<token>live_[A-Za-z0-9_\-]{40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GoCardlessLiveTokenRegex();

    [GeneratedRegex(
        @"git[_\-\s]?hub[_\-\s]+(?:(?:oauth|app)[_\-\s]+)?client[_\-\s]+secret\s*[:=]\s*['""]?(?<token>[0-9a-f]{40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GitHubClientSecretRegex();

    [GeneratedRegex(
        @"\bbox[_\-\s]+client[_\-\s]+secret\s*[:=]\s*['""]?(?<token>[A-Za-z0-9]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BoxClientSecretRegex();

    [GeneratedRegex(
        @"segment[_\-\s]+write[_\-\s]+key\s*[:=]\s*['""]?(?<token>[A-Za-z0-9]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SegmentWriteKeyRegex();

    [GeneratedRegex(
        @"mixpanel[_\-\s]+(?:api[_\-\s]+)?secret\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MixpanelApiSecretRegex();

    [GeneratedRegex(@"\bAPI-[A-Z0-9]{26,32}\b", RegexOptions.CultureInvariant)]
    private static partial Regex OctopusApiKeyRegex();

    [GeneratedRegex(
        @"\buser[_\-\s]?password\s*[:=]\s*['""]?(?<val>\{(?:SSHA|SHA|SSHA256|SSHA512|CRYPT|SMD5|MD5)\}[A-Za-z0-9+/=$./]{12,128}|[^\s'""\r\n]{10,128})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LdapUserPasswordRegex();

    [GeneratedRegex(
        @"wandb[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9a-f]{40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WandbApiKeyRegex();

    [GeneratedRegex(
        @"deep[_\-\s]?seek[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>sk-[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeepSeekApiKeyRegex();

    [GeneratedRegex(
        @"plaid[_\-\s]+(?:client[_\-\s]+)?secret\s*[:=]\s*['""]?(?<token>[0-9a-f]{30})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PlaidSecretRegex();

    [GeneratedRegex(
        @"hasura[_\-\s]+(?:graphql[_\-\s]+)?admin[_\-\s]+secret\s*[:=]\s*['""]?(?<val>[^\s'""\r\n]{12,128})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HasuraAdminSecretRegex();

    [GeneratedRegex(
        @"assembly[_\-\s]?ai[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AssemblyAiKeyRegex();

    [GeneratedRegex(
        @"\bcloudinary:\/\/[0-9]{12,18}:(?<secret>[A-Za-z0-9_\-]{20,40})@[a-z0-9_\-]{3,64}\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudinaryUriRegex();

    [GeneratedRegex(
        @"xero[_\-\s]+(?:(?:oauth2?|app)[_\-\s]+)?client[_\-\s]+secret\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{48})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XeroClientSecretRegex();

    [GeneratedRegex(
        @"myob[_\-\s]+(?:(?:oauth2?|app|client)[_\-\s]+)?secret\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{24,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MyobClientSecretRegex();

    [GeneratedRegex(@"\bdG9rO[A-Za-z0-9+/]{48,120}={0,2}(?![A-Za-z0-9+/=])", RegexOptions.CultureInvariant)]
    private static partial Regex IntercomAccessTokenRegex();

    [GeneratedRegex(
        @"statsig[_\-\s]+(?:server[_\-\s]+)?(?:secret[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>secret-[A-Za-z0-9]{36,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StatsigServerSecretRegex();

    [GeneratedRegex(
        @"airwallex[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9a-f]{96})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AirwallexApiKeyRegex();

    [GeneratedRegex(
        @"deepgram[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9a-f]{40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeepgramApiKeyRegex();

    [GeneratedRegex(
        @"\bprod:[a-z0-9\-]{6,40}\|(?<b64>[A-Za-z0-9+/]{56,200}={0,2})(?![A-Za-z0-9+/=])",
        RegexOptions.CultureInvariant)]
    private static partial Regex ConvexProdDeployKeyRegex();

    [GeneratedRegex(
        @"message[_\-\s]?media[_\-\s]+(?:api[_\-\s]+)?secret\s*[:=]\s*['""]?(?<token>[A-Za-z0-9]{24,48})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MessageMediaApiSecretRegex();

    [GeneratedRegex(
        @"campaign[_\-\s]?monitor[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[A-Za-z0-9+/=]{80,200})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CampaignMonitorApiKeyRegex();

    [GeneratedRegex(
        @"click[_\-\s]?send[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClickSendApiKeyRegex();

    [GeneratedRegex(
        @"pin[_\-\s]?payments[_\-\s]+(?:(?:live|secret|api)[_\-\s]+){1,2}key\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{22,40})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PinPaymentsSecretKeyRegex();

    [GeneratedRegex(
        @"(?:GenieKey\s+|opsgenie[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?)(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OpsgenieApiKeyRegex();

    [GeneratedRegex(
        @"rollbar[_\-\s]+(?:(?:server|post|access)[_\-\s]+){0,2}(?:token|key)\s*[:=]\s*['""]?(?<token>[0-9a-f]{32})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RollbarAccessTokenRegex();

    [GeneratedRegex(
        @"deputy[_\-\s]+(?:(?:oauth|access|api|permanent)[_\-\s]+){1,2}(?:token|key)\s*[:=]\s*['""]?(?<token>[0-9a-f]{32,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeputyAccessTokenRegex();

    [GeneratedRegex(
        @"employment[_\-\s]?hero[_\-\s]+(?:api[_\-\s]+)?(?:key|token|secret)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{32,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EmploymentHeroApiKeyRegex();

    [GeneratedRegex(
        @"eway[_\-\s]+(?:(?:rapid|api)[_\-\s]+)?(?:password|secret)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-!@#$%^&*]{12,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EwayApiSecretRegex();

    [GeneratedRegex(
        @"basiq[_\-\s]+(?:api[_\-\s]+)?key\s*[:=]\s*['""]?(?<token>[A-Za-z0-9+/=_\-]{40,120})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BasiqApiKeyRegex();

    [GeneratedRegex(
        @"aus[_\-\s]?post[_\-\s]+(?:(?:api|eparcel|digital[_\-\s]?id)[_\-\s]+)?(?:key|secret|password)\s*[:=]\s*['""]?(?<token>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_\-]{24,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AusPostApiSecretRegex();

    [GeneratedRegex(
        @"key[_\-\s]?pay[_\-\s]+(?:api[_\-\s]+)?(?:key|secret)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9+/=_\-]{32,80})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KeyPayApiKeyRegex();

    [GeneratedRegex(
        @"(?:cloudflare[_\-\s]?(?:api[_\-\s]?token|global[_\-\s]?api[_\-\s]?key|api[_\-\s]?key)|cf[_\-\s]?api[_\-\s]?(?:token|key)|r2[_\-\s]?secret[_\-\s]?access[_\-\s]?key)\s*[:=]\s*['""]?(?<token>[A-Za-z0-9_\-]{37,64})['""]?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudflareApiTokenRegex();

    [GeneratedRegex(@"\bSK[0-9a-f]{32}\b", RegexOptions.CultureInvariant)]
    private static partial Regex TwilioApiKeyRegex();

    [GeneratedRegex(
        @"(?:""auth""\s*:\s*""(?<b64>[A-Za-z0-9+/]{12,256}={0,2})""|\bauths\s+[^\r\n]{1,128}\bauth\s*:\s*(?<b64>[A-Za-z0-9+/]{12,256}={0,2}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DockerConfigAuthRegex();

    [GeneratedRegex(
        @":_authToken\s*=\s*['""]?(?<token>[A-Za-z0-9_\-.~+/=]{16,128})['""]?",
        RegexOptions.CultureInvariant)]
    private static partial Regex NpmrcAuthTokenRegex();

    [GeneratedRegex(
        @"\bmachine\s+[A-Za-z0-9._\-]{3,128}[\s\S]{1,160}?\bpassword\s+(?<pwd>[^\s'""]{8,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NetrcPasswordRegex();

    [GeneratedRegex(
        @"\bhttps?:\/\/(?<user>[A-Za-z0-9._\-]{2,64}):(?<pwd>[A-Za-z0-9._\-~!$&'()*+,;=]{12,128})@(?<host>[A-Za-z0-9.\-]{4,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HttpCredentialUrlRegex();

    [GeneratedRegex(
        @"Authorization[\s:""=]{1,24}(?:value[\s:""=]{1,12})?Basic\s+(?<b64>[A-Za-z0-9+/]{12,256}={0,2})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HttpBasicAuthHeaderRegex();

    [GeneratedRegex(
        @"(?:^|[\r\n])\s*(?:settings\s+servers\s+|settings\s+proxies\s+)?(?<kind>server|proxy|pypi|testpypi|distutils)\s+password\s*[:=]\s*(?<pwd>[^\s<>'""]{8,128})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MavenOrPypiPasswordRegex();

    [GeneratedRegex(
        @"PuTTY-User-Key-File-[23]:\s*[A-Za-z0-9\-]{4,32}[\s\S]{1,1200}?Private-Lines:\s*[1-9]\d*",
        RegexOptions.CultureInvariant)]
    private static partial Regex PuttyPrivateKeyRegex();

    [GeneratedRegex(
        @"https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,40}\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex SlackWebhookRegex();

    [GeneratedRegex(
        @"\b[a-zA-Z0-9._\-]{2,64}@[a-zA-Z0-9\-]{2,64}\.iam\.gserviceaccount\.com\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GcpServiceAccountEmailRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9])[2-9A-HJ-NP-Z]{10}(?![A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex StudentIdentifierRegex();

    [GeneratedRegex(@"\busi\b|\bstudent (?:usi|identifiers?)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StudentIdentifierContextRegex();

    [GeneratedRegex(@"\b(?:super(?:annuation)?|fund|spin|smsf|rollover|unique superannuation)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SuperFundContextRegex();

    [GeneratedRegex(@"(?<!\d)43\d[\s\-]?\d{3}[\s\-]?\d{3}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex AuNdisRegex();

    [GeneratedRegex(@"\b(?:ndis|ndia|national\s+disability\s+insurance|participant\s*(?:no|num|number|id))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuNdisContextRegex();
}
