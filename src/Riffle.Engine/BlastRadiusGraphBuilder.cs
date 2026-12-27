using Riffle.Core.Models;

namespace Riffle.Engine;

public sealed record AssetReachabilityInfo(
    int ReachablePrincipalCount,
    bool AnonymousReachable,
    bool ExternalReachable,
    IReadOnlyList<ReachablePrincipalRef> ReachablePrincipals);

/// <summary>
/// Builds the access graph shown in the console. It holds the riskiest part of the picture at a size
/// that can be drawn. Exports and drill-downs ask <see cref="AccessIndex"/>, which holds all of it.
/// </summary>
public static class BlastRadiusGraphBuilder
{
    private const int MaxNodes = 2_000;
    private const int MaxEdges = 6_000;
    private const int MaxPaths = 200;
    private const int MaxIdentities = 25;
    private const int MaxExposedAssets = 30;
    private const int MaxMembersDrawn = 100;

    public static (BlastRadiusGraph Graph, AccessIndex Index) Build(
        string? scanId,
        IReadOnlyList<PrincipalRecord> principals,
        IReadOnlyList<RepositoryRecord> repositories,
        IReadOnlyList<DiscoveredAsset> discoveredAssets,
        IReadOnlyList<ScannedAssetRecord> scannedAssets)
    {
        var index = new AccessIndex(principals, repositories, discoveredAssets, scannedAssets);
        var principalsById = principals.GroupBy(static p => p.Id, StringComparer.Ordinal).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
        var nodes = new Dictionary<string, BlastRadiusNode>(StringComparer.Ordinal);
        var edges = new Dictionary<string, BlastRadiusEdge>(StringComparer.Ordinal);
        var truncated = false;

        void AddNode(BlastRadiusNode node) => nodes.TryAdd(node.Id, node);
        void AddEdge(BlastRadiusEdge edge) => edges.TryAdd(edge.Id, edge);

        // Draw a principal along with the members inside it, down through nested groups.
        void DrawPrincipal(PrincipalRecord principal)
        {
            var pending = new Queue<PrincipalRecord>([principal]);
            while (pending.TryDequeue(out var current))
            {
                AddNode(MakePrincipalNode(current));
                if (current.MemberIds is not { Count: > 0 } members) continue;
                truncated |= members.Count > MaxMembersDrawn;
                foreach (var memberId in members.Take(MaxMembersDrawn))
                {
                    var edgeId = $"edge:mem:{memberId}->{current.Id}";
                    if (edges.ContainsKey(edgeId) || !principalsById.TryGetValue(memberId, out var member)) continue;
                    if (edges.Count >= MaxEdges || nodes.Count >= MaxNodes)
                    {
                        truncated = true;
                        return;
                    }

                    AddEdge(new BlastRadiusEdge(edgeId, memberId, current.Id, "member-of", "member of"));
                    pending.Enqueue(member);
                }
            }
        }

        foreach (var asset in index.Assets)
        {
            if (nodes.Count >= MaxNodes || edges.Count >= MaxEdges)
            {
                truncated = true;
                break;
            }

            var repositoryNode = $"repo:{asset.RepositoryId}";
            var assetNode = $"asset:{asset.Id}";
            AddNode(new BlastRadiusNode(repositoryNode, asset.RepositoryName, "repository", asset.ConnectorType));
            AddNode(new BlastRadiusNode(assetNode, asset.Name, "asset", asset.ConnectorType, asset.RiskSeverity, asset.Classification.Pspf.HighestLevel, asset.RiskScore));
            AddEdge(new BlastRadiusEdge($"edge:contains:{repositoryNode}->{assetNode}", repositoryNode, assetNode, "contains", "contains"));

            foreach (var ruleId in asset.Classification.UniqueRuleIds)
            {
                var classNode = $"dataclass:{ruleId}";
                AddNode(new BlastRadiusNode(classNode, ClassifierRuleIds.Label(ruleId), "data-class"));
                AddEdge(new BlastRadiusEdge($"edge:class:{assetNode}->{classNode}", assetNode, classNode, "classified-as", "contains"));
            }

            foreach (var grant in index.GrantsOn(asset.Id))
            {
                var principal = index.PrincipalFor(grant);
                DrawPrincipal(principal);
                AddEdge(new BlastRadiusEdge($"edge:grant:{principal.Id}->{assetNode}:{grant.Mechanism}", principal.Id, assetNode, "granted-access", grant.Mechanism, grant.Permission));
            }
        }

        var exposedAssets = index.Assets
            .Select(a => (Asset: a, Reach: index.ReachabilityOf(a.Id)!))
            .Where(static x => x.Reach.ReachablePrincipalCount > 0)
            .OrderByDescending(static x => x.Asset.RiskScore)
            .ThenByDescending(static x => x.Reach.ReachablePrincipalCount)
            .Take(MaxExposedAssets)
            .Select(x => new AssetReachSummary(
                AssetId: x.Asset.Id,
                AssetName: x.Asset.Name,
                RepositoryName: x.Asset.RepositoryName,
                ConnectorType: x.Asset.ConnectorType,
                RiskScore: x.Asset.RiskScore,
                PspfLevel: x.Asset.Classification.Pspf.HighestLevel,
                DataClasses: x.Asset.Classification.UniqueRuleIds,
                ReachableIdentityCount: x.Reach.ReachablePrincipalCount,
                AnonymousReachable: x.Reach.AnonymousReachable,
                ExternalReachable: x.Reach.ExternalReachable,
                Paths: index.PathsToAsset(x.Asset.Id).Take(10).ToList()))
            .ToList();

        return (
            new BlastRadiusGraph(
                ScanId: scanId,
                GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
                Nodes: nodes.Values.ToList(),
                Edges: edges.Values.ToList(),
                Paths: index.AllPaths().Take(MaxPaths).ToList(),
                TopIdentities: index.SummariseIdentities(MaxIdentities, samplePaths: 6),
                ExposedAssets: exposedAssets,
                TotalIdentities: index.TotalIdentities,
                TotalPaths: index.TotalPaths,
                Truncated: truncated || index.TotalPaths > MaxPaths),
            index);
    }

    private static BlastRadiusNode MakePrincipalNode(PrincipalRecord p)
    {
        var kind = p.Type switch
        {
            "anonymous" => "anonymous",
            "external-guest" or "aws-account" => "external",
            "group" => "group",
            "role" => "role",
            _ => "identity",
        };

        return new BlastRadiusNode(p.Id, p.DisplayName, kind);
    }
}
