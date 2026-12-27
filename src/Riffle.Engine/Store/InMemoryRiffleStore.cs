using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Engine.Store;

/// <summary>
/// Thread-safe in-memory multi-tenant store for unit tests and ephemeral CLI runs.
/// </summary>
public sealed class InMemoryRiffleStore : IRiffleStore
{
    private sealed class WorkspaceBucket
    {
        public Dictionary<string, DataSourceConfig> Sources { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, ScanRecord> Scans { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, List<ScannedAssetRecord>> AssetsByScan { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, ConnectorInventory> Inventories { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, FindingRecord> Findings { get; } = new(StringComparer.Ordinal);
        public BlastRadiusGraph? LatestGraph { get; set; }
        public WorkspaceScanPolicy Policy { get; set; } = WorkspaceScanPolicy.Default();
        public List<AuditLogEntry> AuditEvents { get; } = [];
    }

    private readonly Lock _lock = new();
    private readonly Dictionary<string, WorkspaceBucket> _workspaces = new(StringComparer.Ordinal);

    private WorkspaceBucket Bucket(string workspaceId)
    {
        var key = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        if (!_workspaces.TryGetValue(key, out var bucket))
        {
            bucket = new WorkspaceBucket();
            _workspaces[key] = bucket;
        }

        return bucket;
    }

    public IReadOnlyList<DataSourceConfig> ListSources(string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Sources.Values
                .OrderBy(static s => s.CreatedAt, StringComparer.Ordinal)
                .ToList();
        }
    }

    public DataSourceConfig? GetSource(string id, string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Sources.GetValueOrDefault(id);
        }
    }

    public void UpsertSource(DataSourceConfig source, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).Sources[source.Id] = source;
        }
    }

    public bool DeleteSource(string id, string workspaceId = "default")
    {
        lock (_lock)
        {
            var bucket = Bucket(workspaceId);
            bucket.Inventories.Remove(id);
            return bucket.Sources.Remove(id);
        }
    }

    public IReadOnlyList<ScanRecord> ListScans(string workspaceId = "default", int limit = 25)
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Scans.Values
                .OrderByDescending(static s => s.StartedAt, StringComparer.Ordinal)
                .Take(limit)
                .ToList();
        }
    }

    public ScanRecord? GetLatestScan(string workspaceId = "default")
    {
        lock (_lock)
        {
            return LatestCompleted(Bucket(workspaceId));
        }
    }

    private static ScanRecord? LatestCompleted(WorkspaceBucket bucket) =>
        bucket.Scans.Values
            .Where(static s => s.Status == ScanStatuses.Completed)
            .OrderByDescending(static s => s.StartedAt, StringComparer.Ordinal)
            .FirstOrDefault();

    public ConnectorInventory? GetSourceInventory(string sourceId, string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Inventories.GetValueOrDefault(sourceId);
        }
    }

    public void SaveSourceInventory(ConnectorInventory inventory, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).Inventories[inventory.SourceId] = inventory;
        }
    }

    public void UpsertScan(ScanRecord scan, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).Scans[scan.Id] = scan;
        }
    }

    public int PruneOldScans(string workspaceId = "default", int retainCount = 50)
    {
        var keep = Math.Clamp(retainCount, 1, 500);
        lock (_lock)
        {
            var b = Bucket(workspaceId);
            var staleIds = b.Scans.Values
                .Where(static s => !string.Equals(s.Status, "running", StringComparison.Ordinal))
                .OrderByDescending(static s => s.StartedAt, StringComparer.Ordinal)
                .Skip(keep)
                .Select(static s => s.Id)
                .ToList();

            foreach (var scanId in staleIds)
            {
                b.Scans.Remove(scanId);
                b.AssetsByScan.Remove(scanId);
            }

            return staleIds.Count;
        }
    }

    public IReadOnlyList<ScannedAssetRecord> ListAssets(string workspaceId = "default", string? scanId = null)
    {
        lock (_lock)
        {
            var b = Bucket(workspaceId);
            var targetScan = scanId ?? LatestCompleted(b)?.Id;

            if (targetScan is null || !b.AssetsByScan.TryGetValue(targetScan, out var list))
            {
                return [];
            }

            return list.OrderByDescending(static a => a.RiskScore).ThenBy(static a => a.Name, StringComparer.Ordinal).ToList();
        }
    }

    public void ReplaceScanAssets(string scanId, IReadOnlyList<ScannedAssetRecord> assets, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).AssetsByScan[scanId] = assets.ToList();
        }
    }

    public IReadOnlyList<FindingRecord> ListFindings(string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Findings.Values
                .OrderByDescending(static f => f.RiskScore)
                .ThenByDescending(static f => f.LastSeenAt, StringComparer.Ordinal)
                .ToList();
        }
    }

    public FindingRecord? GetFinding(string id, string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Findings.GetValueOrDefault(id);
        }
    }

    public void UpsertFinding(FindingRecord finding, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).Findings[finding.Id] = finding;
        }
    }

    public BlastRadiusGraph? GetLatestGraph(string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).LatestGraph;
        }
    }

    public void SaveGraph(BlastRadiusGraph graph, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).LatestGraph = graph;
        }
    }

    public WorkspaceScanPolicy GetPolicy(string workspaceId = "default")
    {
        lock (_lock)
        {
            return Bucket(workspaceId).Policy;
        }
    }

    public void SavePolicy(WorkspaceScanPolicy policy, string workspaceId = "default")
    {
        lock (_lock)
        {
            Bucket(workspaceId).Policy = policy;
        }
    }

    public AuditLogEntry AppendAuditEvent(
        string action,
        string summary,
        string? targetId = null,
        string actor = "system",
        string workspaceId = "default")
    {
        lock (_lock)
        {
            var ws = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
            var list = Bucket(ws).AuditEvents;
            var prevHash = list.Count > 0 ? list[^1].EntryHash : "GENESIS";
            var id = $"aud-{Guid.NewGuid().ToString("N")[..12]}";
            var ts = DateTimeOffset.UtcNow.ToString("O");
            var cleanActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
            var hash = ComputeAuditHash(prevHash, ws, id, ts, cleanActor, action, targetId, summary);

            var entry = new AuditLogEntry(id, ws, ts, cleanActor, action, targetId, summary, prevHash, hash);
            list.Add(entry);
            return entry;
        }
    }

    public IReadOnlyList<AuditLogEntry> ListAuditEvents(string workspaceId = "default", int limit = 100, string? kind = null, string? targetId = null)
    {
        lock (_lock)
        {
            return Bucket(workspaceId).AuditEvents
                .Where(e => (kind is null || e.Action.StartsWith($"{kind}.", StringComparison.Ordinal)) && (targetId is null || e.TargetId == targetId))
                .Reverse()
                .Take(Math.Max(1, limit))
                .ToList();
        }
    }

    public int CountAuditEvents(string workspaceId = "default", string? kind = null)
    {
        lock (_lock)
        {
            return Bucket(workspaceId).AuditEvents.Count(e => kind is null || e.Action.StartsWith($"{kind}.", StringComparison.Ordinal));
        }
    }

    public bool VerifyAuditChain(string workspaceId = "default")
    {
        lock (_lock)
        {
            var expectedPrev = "GENESIS";
            foreach (var e in Bucket(workspaceId).AuditEvents)
            {
                if (!string.Equals(e.PreviousHash, expectedPrev, StringComparison.Ordinal)) return false;
                var recomputed = ComputeAuditHash(e.PreviousHash, e.WorkspaceId, e.Id, e.Timestamp, e.Actor, e.Action, e.TargetId, e.Summary);
                if (!string.Equals(e.EntryHash, recomputed, StringComparison.Ordinal)) return false;
                expectedPrev = e.EntryHash;
            }

            return true;
        }
    }

    public IReadOnlyList<string> ListWorkspaces()
    {
        lock (_lock)
        {
            var set = new HashSet<string>(_workspaces.Keys, StringComparer.Ordinal) { "default" };
            return set.OrderBy(static w => w, StringComparer.Ordinal).ToList();
        }
    }

    public bool PurgeWorkspace(string workspaceId)
    {
        var ws = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        if (string.Equals(ws, "default", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The 'default' workspace cannot be purged.", nameof(workspaceId));
        }

        lock (_lock)
        {
            return _workspaces.Remove(ws);
        }
    }

    internal static string ComputeAuditHash(
        string previousHash,
        string workspaceId,
        string id,
        string timestamp,
        string actor,
        string action,
        string? targetId,
        string summary) =>
        SecurityHelpers.Sha256Hex($"riffle-audit:v1:{previousHash}:{workspaceId}:{id}:{timestamp}:{actor}:{action}:{targetId ?? ""}:{summary}");

    public void Dispose()
    {
    }
}
