using Riffle.Core;
using System.Security.Cryptography;
using System.Text;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Engine;

/// <summary>
/// Detects shadow data signals across multi-cloud and local repositories:
/// cross-store duplicate sensitive copies, personal OneDrive holdings, unmanaged/staging
/// locations, stale sensitive files (>180 days), PSPF classification spillage, and unlabelled PII.
/// </summary>
public static class ShadowDataDetector
{
    // Compared with whole words of the path. Matching inside words flagged "Templates", "household",
    // and "threshold" as temporary or old copies.
    private static readonly HashSet<string> UnmanagedPathWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "staging", "temp", "tmp", "temporary", "backup", "backups", "bak", "export", "exports", "exported", "dump", "dumps", "legacy", "misc", "old", "copy",
    };

    private static readonly char[] PathWordSeparators = ['/', '\\', '-', '_', '.', ' ', '(', ')', '[', ']', '~', '+', ':'];

    private static readonly HashSet<string> HighSensitivityRules = new(StringComparer.Ordinal)
    {
        ClassifierRuleIds.AuTfn,
        ClassifierRuleIds.AuMedicare,
        ClassifierRuleIds.AuIhi,
        ClassifierRuleIds.AuHpi,
        ClassifierRuleIds.AuDva,
        ClassifierRuleIds.AuCrn,
        ClassifierRuleIds.AuVisaGrant,
        ClassifierRuleIds.AuSuperUsi,
        ClassifierRuleIds.AuDin,
        ClassifierRuleIds.AuNdis,
        ClassifierRuleIds.AuDriverLicence,
        ClassifierRuleIds.AuPassport,
        ClassifierRuleIds.AuBsbAccount,
        ClassifierRuleIds.PaymentCardLuhn,
        ClassifierRuleIds.HealthInformation,
        ClassifierRuleIds.SensitiveInformation,
        ClassifierRuleIds.AuStudentId,
        ClassifierRuleIds.SecretAwsAccessKey,
        ClassifierRuleIds.SecretAwsSecretKey,
        ClassifierRuleIds.SecretAzureCredential,
        ClassifierRuleIds.SecretGcpServiceAccount,
        ClassifierRuleIds.SecretGithubToken,
        ClassifierRuleIds.SecretJwt,
        ClassifierRuleIds.SecretPemPrivateKey,
        ClassifierRuleIds.SecretDbConnectionString,
        ClassifierRuleIds.SecretSaasApiToken,
        ClassifierRuleIds.SecretPassword,
    };

    /// <summary>
    /// Computes a cross-platform duplicate detection key: for text/CSV/JSON/XML payloads,
    /// normalises CRLF and trailing whitespace so identical files copied between Windows,
    /// macOS, SharePoint, and S3 cluster together accurately.
    /// </summary>
    /// <param name="wholeSize">The size of the file when only its start was read. Two logs can start alike and not be copies.</param>
    public static string? ComputeDuplicateKey(byte[] sampleBytes, string mimeType, string filename, long? wholeSize = null)
    {
        if (sampleBytes.Length == 0) return null;

        var ext = Path.GetExtension(filename).ToLowerInvariant();
        var isTextLike = mimeType.StartsWith("text/", StringComparison.OrdinalIgnoreCase) ||
                         mimeType.Contains("json", StringComparison.OrdinalIgnoreCase) ||
                         mimeType.Contains("xml", StringComparison.OrdinalIgnoreCase) ||
                         ext is ".csv" or ".tsv" or ".txt" or ".env" or ".ini" or ".toml" or ".sql" or ".json" or ".xml" or ".md" or ".yaml" or ".yml";
        var key = isTextLike ? HashOfText(sampleBytes) : SecurityHelpers.Sha256Hex(sampleBytes);
        return key is null || wholeSize is null ? key : $"{key}:{wholeSize}";
    }

    /// <summary>
    /// Hashes text as if every line ended the same way and there was no space around it. It works on the bytes
    /// as they are, because copying a large file several times over to change it needs more memory than reading it.
    /// </summary>
    private static string? HashOfText(ReadOnlySpan<byte> text)
    {
        text = text.Trim(" \t\r\n\f\v"u8);
        if (text.Length == 0) return null;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        while (text.IndexOf((byte)'\r') is >= 0 and var end)
        {
            hash.AppendData(text[..end]);
            hash.AppendData("\n"u8);
            text = text[(end + 1)..];
            if (text.StartsWith("\n"u8)) text = text[1..];
        }

        hash.AppendData(text);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>Splits on separators and on capital letters, so "PayrollExport2026" yields "Payroll", "Export", "2026".</summary>
    private static IEnumerable<string> SplitPathWords(string path)
    {
        foreach (var part in path.Split(PathWordSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            var start = 0;
            for (var i = 1; i < part.Length; i++)
            {
                var startsWord = (char.IsUpper(part[i]) && char.IsLower(part[i - 1])) || char.IsDigit(part[i]) != char.IsDigit(part[i - 1]);
                if (!startsWord) continue;
                yield return part[start..i];
                start = i;
            }

            yield return part[start..];
        }
    }

    public const string StaleData = "stale-sensitive-data";

    /// <summary>The signal for data that has not changed for longer than the policy allows, or null.</summary>
    public static ShadowSignal? Stale(string lastModifiedAt, DateTimeOffset now, int thresholdDays)
    {
        if (!DateTimeOffset.TryParse(lastModifiedAt, out var modifiedAt)) return null;
        var ageDays = (int)(now - modifiedAt).TotalDays;
        return ageDays <= thresholdDays
            ? null
            : new ShadowSignal(
                Type: StaleData,
                Label: Names.Shadow(StaleData),
                Detail: $"It has not changed for {ageDays:N0} days, and your policy asks for a review after {thresholdDays:N0}. Data that is no longer needed has to be destroyed or de-identified (Privacy Act, APP 11.2).",
                SeverityWeight: 12);
    }

    public static List<ShadowSignal> DetectForAsset(
        DiscoveredAsset asset,
        RepositoryRecord? repository,
        ClassificationResult classification,
        int duplicateClusterSize,
        IReadOnlyList<string> duplicateLocations,
        DateTimeOffset referenceTime,
        int staleThresholdDays = 180)
    {
        var signals = new List<ShadowSignal>();
        var hasSensitiveData = classification.Hits.Count > 0;
        if (!hasSensitiveData) return signals;

        // 1. Cross-store / duplicate sensitive copies
        if (duplicateClusterSize >= 2)
        {
            var others = duplicateLocations
                .Where(loc => !string.Equals(loc, asset.CanonicalUri, StringComparison.Ordinal))
                .Take(3)
                .ToList();
            signals.Add(new ShadowSignal(
                Type: "duplicate-sensitive-copy",
                Label: Names.Shadow("duplicate-sensitive-copy"),
                Detail: $"The same content is in {duplicateClusterSize} places, such as {string.Join(", ", others)}.",
                SeverityWeight: 18));
        }

        // 2. Personal OneDrive holding sensitive corporate/citizen data
        if (repository?.Kind == "onedrive")
        {
            signals.Add(new ShadowSignal(
                Type: "personal-drive-sensitive-data",
                Label: Names.Shadow("personal-drive-sensitive-data"),
                Detail: $"It is in {repository.Name}, which belongs to one person.",
                SeverityWeight: 16));
        }

        // 3. Unmanaged repository or ad-hoc staging/backup/export path
        var pathLooksUnmanaged = SplitPathWords($"{asset.RepositoryName}/{asset.Path}").Any(UnmanagedPathWords.Contains);
        if ((repository is not null && !repository.Managed && repository.Kind != "onedrive") || pathLooksUnmanaged)
        {
            signals.Add(new ShadowSignal(
                Type: "unmanaged-location",
                Label: Names.Shadow("unmanaged-location"),
                Detail: $"{asset.RepositoryName}, {asset.Path}, looks like a place for temporary or exported files, or is not looked after.",
                SeverityWeight: 15));
        }

        // 4. Stale sensitive data (unmodified beyond workspace policy threshold, default 180 days, Privacy Act APP 11.2)
        if (Stale(asset.LastModifiedAt, referenceTime, staleThresholdDays) is { } stale) signals.Add(stale);

        // 5. PSPF Classification Spillage (detected PSPF rank exceeds repository accreditation OR asset declared Purview/tag label)
        var detectedRank = classification.Pspf.HighestRank;
        var repoDeclared = repository?.DeclaredClassification;
        var assetDeclared = asset.DeclaredLabel;
        var repoRank = PspfLevels.Rank(repoDeclared);
        var assetRank = PspfLevels.Rank(assetDeclared);

        string? declaredLevel = null;
        var declaredRank = 0;
        if (repoRank > 0 && assetRank > 0)
        {
            declaredLevel = repoRank <= assetRank ? repoDeclared : assetDeclared;
            declaredRank = Math.Min(repoRank, assetRank);
        }
        else if (repoRank > 0)
        {
            declaredLevel = repoDeclared;
            declaredRank = repoRank;
        }
        else if (assetRank > 0)
        {
            declaredLevel = assetDeclared;
            declaredRank = assetRank;
        }

        if (detectedRank >= PspfLevels.Rank(PspfLevels.OfficialSensitive) &&
            declaredRank > 0 &&
            detectedRank > declaredRank)
        {
            signals.Add(new ShadowSignal(
                Type: "classification-mismatch",
                Label: Names.Shadow("classification-mismatch"),
                Detail: $"It is marked {classification.Pspf.HighestLevel}, and its place or label is for {declaredLevel}.",
                SeverityWeight: 26));
        }

        // 6. Unlabelled high-sensitivity PII/secrets
        var hasHighSens = classification.UniqueRuleIds.Any(HighSensitivityRules.Contains);
        if (hasHighSens && string.IsNullOrWhiteSpace(asset.DeclaredLabel) && classification.Pspf.HighestLevel is null)
        {
            signals.Add(new ShadowSignal(
                Type: "unlabelled-high-sensitivity",
                Label: Names.Shadow("unlabelled-high-sensitivity"),
                Detail: "It holds personal information or a credential, and has no protective marking or sensitivity label.",
                SeverityWeight: 10));
        }

        // 7. Historical Git commit leak (deleted or overwritten sensitive file still recoverable from Git object history)
        if (asset.Metadata is not null &&
            asset.Metadata.TryGetValue("gitHistoricalCommit", out var histFlag) &&
            string.Equals(histFlag, "true", StringComparison.OrdinalIgnoreCase))
        {
            var commitSha = asset.Metadata.TryGetValue("gitCommitSha", out var sha) ? sha : "history";
            signals.Add(new ShadowSignal(
                Type: "git-history-leak",
                Label: Names.Shadow("git-history-leak"),
                Detail: $"Anyone who can clone the repository can still read it, in commit {commitSha}.",
                SeverityWeight: 22));
        }

        return signals;
    }
}
