using Riffle.Core;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>
/// Evaluates storage, sharing-link, group-scope, cross-account, and encryption exposures
/// on each discovered asset and its enclosing repository.
/// </summary>
public static class ExposureAnalyser
{
    public static List<ExposureFindingDetail> Analyse(
        DiscoveredAsset asset,
        RepositoryRecord? repository,
        IReadOnlyDictionary<string, PrincipalRecord> principalsById,
        IReadOnlyList<string>? allowedRegions = null)
    {
        var byType = new Dictionary<string, ExposureFindingDetail>(StringComparer.Ordinal);

        void AddExposure(string type, string detail, IEnumerable<string> principalIds, int weight)
        {
            if (byType.TryGetValue(type, out var existing))
            {
                var merged = existing.PrincipalIds.Union(principalIds, StringComparer.Ordinal).ToList();
                byType[type] = existing with { PrincipalIds = merged };
                return;
            }

            byType[type] = new ExposureFindingDetail(
                Type: type,
                Label: Names.Exposure(type),
                Detail: detail,
                PrincipalIds: principalIds.Distinct(StringComparer.Ordinal).ToList(),
                SeverityWeight: weight);
        }

        // 1. Repository-level public storage exposures
        if (repository is not null)
        {
            if (repository.PublicAccessEnabled)
            {
                if (repository.Kind == "s3-bucket")
                {
                    AddExposure(
                        "public-bucket",
                        repository.PublicAccessReason ?? $"Anyone can read {repository.Name}.",
                        ["aws:principal:public-star"],
                        35);
                }
                else if (repository.Kind == "gcs-bucket")
                {
                    AddExposure(
                        "public-bucket",
                        repository.PublicAccessReason ?? $"Anyone can read {repository.Name}.",
                        ["gcp:principal:allUsers"],
                        35);
                }
                else if (repository.Kind == "azure-container")
                {
                    AddExposure(
                        "public-container",
                        repository.PublicAccessReason ?? $"Anyone can read {repository.Name}.",
                        ["azure:anonymous:public-container"],
                        35);
                }
                else if (repository.Kind == "git-repo")
                {
                    AddExposure(
                        PublicExposures.PublicRepository,
                        repository.PublicAccessReason ?? $"Anyone can clone {repository.Name}, with its history.",
                        ["git:principal:public"],
                        35);
                }
                else if (!asset.Grants.Concat(repository.Grants).Any(static g => g.Anonymous || g.PrincipalType == "aws-account"))
                {
                    // Nobody gets in without signing in, or a grant would say so.
                    AddExposure(
                        PublicExposures.OpenNetwork,
                        repository.PublicAccessReason ?? $"Anyone on the internet can connect to '{repository.Name}', and is then only asked to sign in.",
                        [],
                        20);
                }
            }

            var isEncrypted = asset.Encrypted ?? repository.Encrypted;
            if (!isEncrypted && repository.UnverifiedPosture?.Contains("encryption") != true)
            {
                AddExposure(
                    "unencrypted-storage",
                    repository.EncryptionDetails ?? $"{repository.Name} is not encrypted.",
                    [],
                    14);
            }

            if (Offshore(repository.Name, repository.Region, allowedRegions) is { } offshore) byType[OffshoreRegion] = offshore;
        }

        // 2. Grant-level exposures (combine asset grants + repository grants)
        var combinedGrants = new List<AccessGrant>(asset.Grants);
        if (repository is not null)
        {
            combinedGrants.AddRange(repository.Grants);
        }

        foreach (var grant in combinedGrants)
        {
            principalsById.TryGetValue(grant.PrincipalId, out var principal);

            if (grant.Mechanism == "sharing-link-anonymous" ||
                (grant.Anonymous && grant.LinkScope?.Equals("anonymous", StringComparison.OrdinalIgnoreCase) == true))
            {
                AddExposure(
                    "anonymous-link",
                    grant.Summary,
                    [grant.PrincipalId],
                    35);
                continue;
            }

            if (grant.Mechanism == "filesystem-world-readable")
            {
                AddExposure(
                    "world-readable",
                    grant.Summary,
                    [grant.PrincipalId],
                    14);
                continue;
            }

            if (grant.Mechanism is "bucket-policy-public" or "object-permission-public")
            {
                AddExposure(
                    "public-bucket",
                    grant.Summary,
                    [grant.PrincipalId],
                    35);
                continue;
            }

            if (grant.Mechanism == "container-public-access")
            {
                AddExposure(
                    "public-container",
                    grant.Summary,
                    [grant.PrincipalId],
                    35);
                continue;
            }

            if (grant.Anonymous)
            {
                AddExposure(
                    PublicExposures.PublicRepository,
                    grant.Summary,
                    [grant.PrincipalId],
                    35);
                continue;
            }

            if (grant.Mechanism == "cross-account-policy" ||
                grant.PrincipalType == "aws-account")
            {
                AddExposure(
                    "cross-account-access",
                    grant.Summary,
                    [grant.PrincipalId],
                    24);
                continue;
            }

            if (grant.Mechanism == "sharing-link-external" ||
                grant.External ||
                principal?.External == true ||
                grant.PrincipalType == "external-guest")
            {
                AddExposure(
                    "external-share",
                    grant.Summary,
                    [grant.PrincipalId],
                    24);
                continue;
            }

            if (grant.Mechanism == "sharing-link-organisation" ||
                grant.LinkScope?.Equals("organization", StringComparison.OrdinalIgnoreCase) == true)
            {
                AddExposure(
                    "tenant-wide-link",
                    grant.Summary,
                    [grant.PrincipalId],
                    18);
                continue;
            }

            if (principal?.BroadScope == true ||
                (principal?.MemberCount is >= 50) ||
                grant.PrincipalName.Contains("all-staff", StringComparison.OrdinalIgnoreCase) ||
                grant.PrincipalName.Contains("all staff", StringComparison.OrdinalIgnoreCase) ||
                grant.PrincipalName.Contains("everyone", StringComparison.OrdinalIgnoreCase))
            {
                AddExposure(
                    "overly-broad-group",
                    grant.Summary,
                    [grant.PrincipalId],
                    16);
            }
        }

        return byType.Values
            .OrderByDescending(static e => e.SeverityWeight)
            .ThenBy(static e => e.Type, StringComparer.Ordinal)
            .ToList();
    }

    public const string OffshoreRegion = "offshore-region";

    /// <summary>The exposure for data held outside the approved regions, or null when it is inside them.</summary>
    public static ExposureFindingDetail? Offshore(string repositoryName, string? region, IReadOnlyList<string>? allowedRegions) =>
        IsAllowedSovereignRegion(region, allowedRegions)
            ? null
            : new ExposureFindingDetail(
                Type: OffshoreRegion,
                Label: Names.Exposure(OffshoreRegion),
                Detail: $"{repositoryName} is held outside your approved regions ({Names.Place(region)}).",
                PrincipalIds: [],
                SeverityWeight: 28);

    private static readonly HashSet<string> DefaultSovereignAustralianRegions = new(StringComparer.OrdinalIgnoreCase)
    {
        // AWS Australia (Sydney & Melbourne)
        "ap-southeast-2",
        "ap-southeast-4",
        // Azure Australia (NSW, VIC, Canberra Sovereign)
        "australiaeast",
        "australiasoutheast",
        "australiacentral",
        "australiacentral2",
        // Google Cloud Australia (Sydney & Melbourne)
        "australia-southeast1",
        "australia-southeast2",
        // M365 / Sovereign On-Premises / Local
        "aus",
        "au",
        "australia",
        "local-onprem",
        "sovereign-onprem",
        "local",
    };

    /// <summary>
    /// Verifies whether a repository's declared cloud or hosting region satisfies Australian
    /// sovereign data residency rules (or an explicit per-workspace AllowedRegions policy).
    /// </summary>
    public static bool IsAllowedSovereignRegion(string? region, IReadOnlyList<string>? allowedRegions = null)
    {
        if (string.IsNullOrWhiteSpace(region)) return true;
        var norm = region.Trim();

        if (allowedRegions is { Count: > 0 })
        {
            foreach (var allowed in allowedRegions)
            {
                if (string.IsNullOrWhiteSpace(allowed)) continue;
                var candidate = allowed.Trim();
                if (candidate.EndsWith('*') && candidate.Length > 1)
                {
                    if (norm.StartsWith(candidate[..^1], StringComparison.OrdinalIgnoreCase)) return true;
                }
                else if (norm.Equals(candidate, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        if (DefaultSovereignAustralianRegions.Contains(norm)) return true;
        var lower = norm.ToLowerInvariant();
        return lower.StartsWith("au-", StringComparison.Ordinal) ||
               lower.StartsWith("australia", StringComparison.Ordinal) ||
               lower.StartsWith("canberra", StringComparison.Ordinal) ||
               lower.StartsWith("sydney", StringComparison.Ordinal) ||
               lower.StartsWith("melbourne", StringComparison.Ordinal) ||
               lower.StartsWith("brisbane", StringComparison.Ordinal) ||
               lower.StartsWith("perth", StringComparison.Ordinal) ||
               lower.StartsWith("adelaide", StringComparison.Ordinal);
    }
}
