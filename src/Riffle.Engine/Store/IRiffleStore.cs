using Riffle.Core.Models;

namespace Riffle.Engine.Store;

/// <summary>
/// Multi-tenant workspace-isolated persistence interface for Riffle DSPM state.
/// </summary>
public interface IRiffleStore : IDisposable
{
    IReadOnlyList<DataSourceConfig> ListSources(string workspaceId = "default");
    DataSourceConfig? GetSource(string id, string workspaceId = "default");
    void UpsertSource(DataSourceConfig source, string workspaceId = "default");
    bool DeleteSource(string id, string workspaceId = "default");

    IReadOnlyList<ScanRecord> ListScans(string workspaceId = "default", int limit = 25);

    /// <summary>
    /// The most recent completed scan. Running, failed, and cancelled scans never replace the
    /// view of the workspace, because they have no asset snapshot to show.
    /// </summary>
    ScanRecord? GetLatestScan(string workspaceId = "default");
    void UpsertScan(ScanRecord scan, string workspaceId = "default");
    int PruneOldScans(string workspaceId = "default", int retainCount = 50);

    IReadOnlyList<ScannedAssetRecord> ListAssets(string workspaceId = "default", string? scanId = null);
    void ReplaceScanAssets(string scanId, IReadOnlyList<ScannedAssetRecord> assets, string workspaceId = "default");

    /// <summary>The last known inventory of one source, used when a later scan cannot observe it.</summary>
    ConnectorInventory? GetSourceInventory(string sourceId, string workspaceId = "default");
    void SaveSourceInventory(ConnectorInventory inventory, string workspaceId = "default");

    IReadOnlyList<FindingRecord> ListFindings(string workspaceId = "default");
    FindingRecord? GetFinding(string id, string workspaceId = "default");
    void UpsertFinding(FindingRecord finding, string workspaceId = "default");

    BlastRadiusGraph? GetLatestGraph(string workspaceId = "default");
    void SaveGraph(BlastRadiusGraph graph, string workspaceId = "default");

    WorkspaceScanPolicy GetPolicy(string workspaceId = "default");
    void SavePolicy(WorkspaceScanPolicy policy, string workspaceId = "default");

    AuditLogEntry AppendAuditEvent(string action, string summary, string? targetId = null, string actor = "system", string workspaceId = "default");
    /// <summary>The newest entries first. A kind such as "scan" keeps only actions that start with "scan.".</summary>
    IReadOnlyList<AuditLogEntry> ListAuditEvents(string workspaceId = "default", int limit = 100, string? kind = null, string? targetId = null);
    int CountAuditEvents(string workspaceId = "default", string? kind = null);
    bool VerifyAuditChain(string workspaceId = "default");

    IReadOnlyList<string> ListWorkspaces();
    bool PurgeWorkspace(string workspaceId);
}
