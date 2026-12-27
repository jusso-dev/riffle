using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Riffle.Core.Models;
using Riffle.Core.Serialization;

namespace Riffle.Engine.Store;

/// <summary>
/// Keeps everything in one SQLite database.
/// Partitions every record by workspace_id so that one server can hold many customers.
/// Never stores raw sensitive values: only masked samples are kept.
/// </summary>
public sealed partial class SqliteRiffleStore : IRiffleStore
{
    private readonly Lock _lock = new();
    private readonly SqliteConnection _connection;

    // Long reads have a connection of their own, so that signing in, saving and scanning do not wait for them.
    private readonly Lock _readLock = new();
    private readonly SqliteConnection _reader;
    private readonly LatestResults _latest = new();

    public SqliteRiffleStore(string dbPath)
    {
        if (!string.Equals(dbPath, ":memory:", StringComparison.OrdinalIgnoreCase))
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(dbPath));
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }
        }

        _connection = new SqliteConnection($"Data Source={dbPath};Cache=Shared");
        _connection.Open();
        InitializeSchema();

        var isFile = !string.IsNullOrEmpty(_connection.DataSource);
        _reader = isFile ? new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()) : _connection;
        if (isFile) _reader.Open();
    }

    /// <summary>Runs a query that may return a lot, without holding up anything else.</summary>
    private T Read<T>(Func<SqliteConnection, T> query)
    {
        lock (ReferenceEquals(_reader, _connection) ? _lock : _readLock) return query(_reader);
    }

    private static List<T> ReadAll<T>(SqliteCommand command, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
    {
        var results = new List<T>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            if (JsonSerializer.Deserialize(reader.GetString(0), type) is { } item) results.Add(item);
        }

        return results;
    }

    private void InitializeSchema()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS sources (
                workspace_id TEXT NOT NULL,
                id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (workspace_id, id)
            );

            CREATE TABLE IF NOT EXISTS scans (
                workspace_id TEXT NOT NULL,
                id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (workspace_id, id)
            );
            CREATE INDEX IF NOT EXISTS idx_scans_ws_started ON scans(workspace_id, started_at DESC);

            CREATE TABLE IF NOT EXISTS scanned_assets (
                workspace_id TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                id TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (workspace_id, scan_id, id)
            );
            CREATE INDEX IF NOT EXISTS idx_assets_ws_scan ON scanned_assets(workspace_id, scan_id, risk_score DESC);

            CREATE TABLE IF NOT EXISTS source_inventories (
                workspace_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                payload_json BLOB NOT NULL,
                PRIMARY KEY (workspace_id, source_id)
            );

            CREATE TABLE IF NOT EXISTS findings (
                workspace_id TEXT NOT NULL,
                id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                last_seen_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (workspace_id, id)
            );
            CREATE INDEX IF NOT EXISTS idx_findings_ws_score ON findings(workspace_id, risk_score DESC, last_seen_at DESC);

            CREATE TABLE IF NOT EXISTS graphs (
                workspace_id TEXT NOT NULL PRIMARY KEY,
                scan_id TEXT,
                generated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policies (
                workspace_id TEXT NOT NULL PRIMARY KEY,
                updated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                workspace_id TEXT NOT NULL,
                id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ws_seq ON audit_events(workspace_id, seq DESC);
            """;
        cmd.ExecuteNonQuery();
        RemoveValueHashes();
    }

    /// <summary>
    /// Earlier versions kept a plain hash beside each masked match. An identifier has few enough digits
    /// for such a hash to be undone, so it is removed once from a database that may still hold some.
    /// </summary>
    private void RemoveValueHashes()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "PRAGMA user_version;";
        if (cmd.ExecuteScalar() is long and >= 1) return;

        var any = false;
        for (long last = 0; ; any = true)
        {
            var batch = new List<(long Row, string Payload)>();
            cmd.CommandText = $"SELECT rowid, payload_json FROM scanned_assets WHERE rowid > {last} AND instr(payload_json, '\"valueFingerprint\"') > 0 ORDER BY rowid LIMIT 500;";
            using (var reader = cmd.ExecuteReader())
            {
                while (reader.Read()) batch.Add((reader.GetInt64(0), ValueHash().Replace(reader.GetString(1), string.Empty)));
            }

            if (batch.Count == 0) break;
            last = batch[^1].Row;

            using var transaction = _connection.BeginTransaction();
            using var update = _connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = "UPDATE scanned_assets SET payload_json = $payload WHERE rowid = $row;";
            var payload = update.Parameters.Add("$payload", SqliteType.Text);
            var row = update.Parameters.Add("$row", SqliteType.Integer);
            foreach (var item in batch)
            {
                (row.Value, payload.Value) = (item.Row, item.Payload);
                update.ExecuteNonQuery();
            }

            transaction.Commit();
        }

        // Changed rows leave their old text in the file until it is rebuilt.
        cmd.CommandText = any ? "VACUUM; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA user_version = 1;" : "PRAGMA user_version = 1;";
        cmd.ExecuteNonQuery();
    }

    [GeneratedRegex("\"valueFingerprint\":\"[0-9a-f]*\",")]
    private static partial Regex ValueHash();

    private static string NormWs(string workspaceId) =>
        string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();

    public IReadOnlyList<DataSourceConfig> ListSources(string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM sources WHERE workspace_id = $ws ORDER BY created_at ASC";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));

            var results = new List<DataSourceConfig>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var item = JsonSerializer.Deserialize(reader.GetString(0), RiffleJsonContext.Default.DataSourceConfig);
                if (item is not null) results.Add(item);
            }

            return results;
        }
    }

    public DataSourceConfig? GetSource(string id, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM sources WHERE workspace_id = $ws AND id = $id";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", id);

            var raw = cmd.ExecuteScalar() as string;
            return raw is null ? null : JsonSerializer.Deserialize(raw, RiffleJsonContext.Default.DataSourceConfig);
        }
    }

    public void UpsertSource(DataSourceConfig source, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO sources (workspace_id, id, created_at, payload_json)
                VALUES ($ws, $id, $created, $json)
                ON CONFLICT (workspace_id, id) DO UPDATE SET
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", source.Id);
            cmd.Parameters.AddWithValue("$created", source.CreatedAt);
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(source, RiffleJsonContext.Default.DataSourceConfig));
            cmd.ExecuteNonQuery();
        }
    }

    public bool DeleteSource(string id, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var inventory = _connection.CreateCommand();
            inventory.CommandText = "DELETE FROM source_inventories WHERE workspace_id = $ws AND source_id = $id";
            inventory.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            inventory.Parameters.AddWithValue("$id", id);
            inventory.ExecuteNonQuery();

            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "DELETE FROM sources WHERE workspace_id = $ws AND id = $id";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", id);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public IReadOnlyList<ScanRecord> ListScans(string workspaceId = "default", int limit = 25)
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM scans WHERE workspace_id = $ws ORDER BY started_at DESC LIMIT $lim";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$lim", Math.Clamp(limit, 1, 200));

            var results = new List<ScanRecord>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var item = JsonSerializer.Deserialize(reader.GetString(0), RiffleJsonContext.Default.ScanRecord);
                if (item is not null) results.Add(item);
            }

            return results;
        }
    }

    public ScanRecord? GetLatestScan(string workspaceId = "default")
    {
        lock (_lock)
        {
            return GetLatestScanUnsafe(NormWs(workspaceId));
        }
    }

    public ConnectorInventory? GetSourceInventory(string sourceId, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM source_inventories WHERE workspace_id = $ws AND source_id = $id";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", sourceId);
            return cmd.ExecuteScalar() is byte[] raw
                ? JsonSerializer.Deserialize(raw, RiffleJsonContext.Default.ConnectorInventory)
                : null;
        }
    }

    public void SaveSourceInventory(ConnectorInventory inventory, string workspaceId = "default")
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(inventory, RiffleJsonContext.Default.ConnectorInventory);
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO source_inventories (workspace_id, source_id, collected_at, payload_json)
                VALUES ($ws, $id, $at, $json)
                ON CONFLICT (workspace_id, source_id) DO UPDATE SET
                    collected_at = excluded.collected_at,
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", inventory.SourceId);
            cmd.Parameters.AddWithValue("$at", inventory.CollectedAt);
            cmd.Parameters.AddWithValue("$json", payload);
            cmd.ExecuteNonQuery();
        }
    }

    public void UpsertScan(ScanRecord scan, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO scans (workspace_id, id, started_at, payload_json)
                VALUES ($ws, $id, $started, $json)
                ON CONFLICT (workspace_id, id) DO UPDATE SET
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", scan.Id);
            cmd.Parameters.AddWithValue("$started", scan.StartedAt);
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(scan, RiffleJsonContext.Default.ScanRecord));
            cmd.ExecuteNonQuery();
        }
    }

    public int PruneOldScans(string workspaceId = "default", int retainCount = 50)
    {
        var keep = Math.Clamp(retainCount, 1, 500);
        lock (_lock)
        {
            var ws = NormWs(workspaceId);
            var candidateIds = new List<string>();
            using (var sel = _connection.CreateCommand())
            {
                sel.CommandText = "SELECT id, payload_json FROM scans WHERE workspace_id = $ws ORDER BY started_at DESC";
                sel.Parameters.AddWithValue("$ws", ws);
                using var reader = sel.ExecuteReader();
                var kept = 0;
                while (reader.Read())
                {
                    var id = reader.GetString(0);
                    var scan = JsonSerializer.Deserialize(reader.GetString(1), RiffleJsonContext.Default.ScanRecord);
                    if (scan is not null && string.Equals(scan.Status, "running", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (kept < keep)
                    {
                        kept++;
                    }
                    else
                    {
                        candidateIds.Add(id);
                    }
                }
            }

            if (candidateIds.Count == 0) return 0;

            using var tx = _connection.BeginTransaction();
            using var delAssets = _connection.CreateCommand();
            delAssets.Transaction = tx;
            delAssets.CommandText = "DELETE FROM scanned_assets WHERE workspace_id = $ws AND scan_id = $sid";
            var pAssetWs = delAssets.Parameters.Add("$ws", SqliteType.Text);
            var pAssetSid = delAssets.Parameters.Add("$sid", SqliteType.Text);

            using var delScan = _connection.CreateCommand();
            delScan.Transaction = tx;
            delScan.CommandText = "DELETE FROM scans WHERE workspace_id = $ws AND id = $sid";
            var pScanWs = delScan.Parameters.Add("$ws", SqliteType.Text);
            var pScanSid = delScan.Parameters.Add("$sid", SqliteType.Text);

            foreach (var scanId in candidateIds)
            {
                pAssetWs.Value = ws;
                pAssetSid.Value = scanId;
                delAssets.ExecuteNonQuery();

                pScanWs.Value = ws;
                pScanSid.Value = scanId;
                delScan.ExecuteNonQuery();
            }

            tx.Commit();
            return candidateIds.Count;
        }
    }

    public IReadOnlyList<ScannedAssetRecord> ListAssets(string workspaceId = "default", string? scanId = null)
    {
        var ws = NormWs(workspaceId);
        string? latest;
        lock (_lock) latest = GetLatestScanUnsafe(ws)?.Id;
        if ((scanId ?? latest) is not { } wanted) return [];
        return wanted == latest ? _latest.Assets(ws, wanted, () => ReadAssets(ws, wanted)) : ReadAssets(ws, wanted);
    }

    private List<ScannedAssetRecord> ReadAssets(string ws, string scanId) => Read(connection =>
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM scanned_assets WHERE workspace_id = $ws AND scan_id = $sid ORDER BY risk_score DESC";
        cmd.Parameters.AddWithValue("$ws", ws);
        cmd.Parameters.AddWithValue("$sid", scanId);
        return ReadAll(cmd, RiffleJsonContext.Default.ScannedAssetRecord);
    });

    public void ReplaceScanAssets(string scanId, IReadOnlyList<ScannedAssetRecord> assets, string workspaceId = "default")
    {
        lock (_lock)
        {
            var ws = NormWs(workspaceId);
            using var tx = _connection.BeginTransaction();

            using (var del = _connection.CreateCommand())
            {
                del.Transaction = tx;
                del.CommandText = "DELETE FROM scanned_assets WHERE workspace_id = $ws AND scan_id = $sid";
                del.Parameters.AddWithValue("$ws", ws);
                del.Parameters.AddWithValue("$sid", scanId);
                del.ExecuteNonQuery();
            }

            using var ins = _connection.CreateCommand();
            ins.Transaction = tx;
            ins.CommandText = """
                INSERT INTO scanned_assets (workspace_id, scan_id, id, risk_score, payload_json)
                VALUES ($ws, $sid, $id, $score, $json);
                """;
            var pWs = ins.Parameters.Add("$ws", SqliteType.Text);
            var pSid = ins.Parameters.Add("$sid", SqliteType.Text);
            var pId = ins.Parameters.Add("$id", SqliteType.Text);
            var pScore = ins.Parameters.Add("$score", SqliteType.Integer);
            var pJson = ins.Parameters.Add("$json", SqliteType.Text);

            foreach (var asset in assets)
            {
                pWs.Value = ws;
                pSid.Value = scanId;
                pId.Value = asset.Id;
                pScore.Value = asset.RiskScore;
                pJson.Value = JsonSerializer.Serialize(asset, RiffleJsonContext.Default.ScannedAssetRecord);
                ins.ExecuteNonQuery();
            }

            tx.Commit();
        }

        _latest.AssetsChanged(NormWs(workspaceId));
    }

    public IReadOnlyList<FindingRecord> ListFindings(string workspaceId = "default")
    {
        var ws = NormWs(workspaceId);
        return _latest.Findings(ws, () => Read(connection =>
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM findings WHERE workspace_id = $ws ORDER BY risk_score DESC, last_seen_at DESC";
            cmd.Parameters.AddWithValue("$ws", ws);
            return ReadAll(cmd, RiffleJsonContext.Default.FindingRecord);
        }));
    }

    public FindingRecord? GetFinding(string id, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM findings WHERE workspace_id = $ws AND id = $id";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", id);

            var raw = cmd.ExecuteScalar() as string;
            return raw is null ? null : JsonSerializer.Deserialize(raw, RiffleJsonContext.Default.FindingRecord);
        }
    }

    public void UpsertFinding(FindingRecord finding, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO findings (workspace_id, id, fingerprint, risk_score, last_seen_at, payload_json)
                VALUES ($ws, $id, $fp, $score, $seen, $json)
                ON CONFLICT (workspace_id, id) DO UPDATE SET
                    risk_score = excluded.risk_score,
                    last_seen_at = excluded.last_seen_at,
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$id", finding.Id);
            cmd.Parameters.AddWithValue("$fp", finding.Fingerprint);
            cmd.Parameters.AddWithValue("$score", finding.RiskScore);
            cmd.Parameters.AddWithValue("$seen", finding.LastSeenAt);
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(finding, RiffleJsonContext.Default.FindingRecord));
            cmd.ExecuteNonQuery();
        }

        _latest.FindingsChanged(NormWs(workspaceId));
    }

    public BlastRadiusGraph? GetLatestGraph(string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM graphs WHERE workspace_id = $ws";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));

            var raw = cmd.ExecuteScalar() as string;
            return raw is null ? null : JsonSerializer.Deserialize(raw, RiffleJsonContext.Default.BlastRadiusGraph);
        }
    }

    public void SaveGraph(BlastRadiusGraph graph, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO graphs (workspace_id, scan_id, generated_at, payload_json)
                VALUES ($ws, $sid, $gen, $json)
                ON CONFLICT (workspace_id) DO UPDATE SET
                    scan_id = excluded.scan_id,
                    generated_at = excluded.generated_at,
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$sid", (object?)graph.ScanId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$gen", graph.GeneratedAt);
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(graph, RiffleJsonContext.Default.BlastRadiusGraph));
            cmd.ExecuteNonQuery();
        }
    }

    public WorkspaceScanPolicy GetPolicy(string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM policies WHERE workspace_id = $ws";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));

            var raw = cmd.ExecuteScalar() as string;
            if (raw is null) return WorkspaceScanPolicy.Default();
            return JsonSerializer.Deserialize(raw, RiffleJsonContext.Default.WorkspaceScanPolicy)
                   ?? WorkspaceScanPolicy.Default();
        }
    }

    public void SavePolicy(WorkspaceScanPolicy policy, string workspaceId = "default")
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO policies (workspace_id, updated_at, payload_json)
                VALUES ($ws, $updated, $json)
                ON CONFLICT (workspace_id) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$updated", policy.UpdatedAt ?? DateTimeOffset.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(policy, RiffleJsonContext.Default.WorkspaceScanPolicy));
            cmd.ExecuteNonQuery();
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
            var ws = NormWs(workspaceId);
            using var tx = _connection.BeginTransaction();

            string prevHash;
            using (var prevCmd = _connection.CreateCommand())
            {
                prevCmd.Transaction = tx;
                prevCmd.CommandText = "SELECT entry_hash FROM audit_events WHERE workspace_id = $ws ORDER BY seq DESC LIMIT 1";
                prevCmd.Parameters.AddWithValue("$ws", ws);
                prevHash = prevCmd.ExecuteScalar() as string ?? "GENESIS";
            }

            var id = $"aud-{Guid.NewGuid().ToString("N")[..12]}";
            var ts = DateTimeOffset.UtcNow.ToString("O");
            var cleanActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
            var hash = InMemoryRiffleStore.ComputeAuditHash(prevHash, ws, id, ts, cleanActor, action, targetId, summary);
            var entry = new AuditLogEntry(id, ws, ts, cleanActor, action, targetId, summary, prevHash, hash);

            using (var ins = _connection.CreateCommand())
            {
                ins.Transaction = tx;
                ins.CommandText = """
                    INSERT INTO audit_events (workspace_id, id, timestamp, entry_hash, payload_json)
                    VALUES ($ws, $id, $ts, $hash, $json);
                    """;
                ins.Parameters.AddWithValue("$ws", ws);
                ins.Parameters.AddWithValue("$id", id);
                ins.Parameters.AddWithValue("$ts", ts);
                ins.Parameters.AddWithValue("$hash", hash);
                ins.Parameters.AddWithValue("$json", JsonSerializer.Serialize(entry, RiffleJsonContext.Default.AuditLogEntry));
                ins.ExecuteNonQuery();
            }

            tx.Commit();
            return entry;
        }
    }

    public int CountAuditEvents(string workspaceId = "default", string? kind = null)
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $ws AND ($kind IS NULL OR substr(json_extract(payload_json, '$.action'), 1, length($kind)) = $kind)";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$kind", kind is null ? DBNull.Value : $"{kind}.");
            return Convert.ToInt32(cmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    public IReadOnlyList<AuditLogEntry> ListAuditEvents(string workspaceId = "default", int limit = 100, string? kind = null, string? targetId = null)
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM audit_events WHERE workspace_id = $ws AND ($kind IS NULL OR substr(json_extract(payload_json, '$.action'), 1, length($kind)) = $kind) AND ($target IS NULL OR json_extract(payload_json, '$.targetId') = $target) ORDER BY seq DESC LIMIT $lim";
            cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));
            cmd.Parameters.AddWithValue("$kind", kind is null ? DBNull.Value : $"{kind}.");
            cmd.Parameters.AddWithValue("$target", (object?)targetId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$lim", Math.Max(1, limit));

            var results = new List<AuditLogEntry>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var item = JsonSerializer.Deserialize(reader.GetString(0), RiffleJsonContext.Default.AuditLogEntry);
                if (item is not null) results.Add(item);
            }

            return results;
        }
    }

    public bool VerifyAuditChain(string workspaceId = "default") => Read(connection =>
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT entry_hash, payload_json FROM audit_events WHERE workspace_id = $ws ORDER BY seq ASC";
        cmd.Parameters.AddWithValue("$ws", NormWs(workspaceId));

        var expectedPrev = "GENESIS";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var storedHash = reader.GetString(0);
            var entry = JsonSerializer.Deserialize(reader.GetString(1), RiffleJsonContext.Default.AuditLogEntry);
            if (entry is null) return false;
            if (!string.Equals(entry.PreviousHash, expectedPrev, StringComparison.Ordinal)) return false;
            if (!string.Equals(entry.EntryHash, storedHash, StringComparison.Ordinal)) return false;

            var recomputed = InMemoryRiffleStore.ComputeAuditHash(
                entry.PreviousHash,
                entry.WorkspaceId,
                entry.Id,
                entry.Timestamp,
                entry.Actor,
                entry.Action,
                entry.TargetId,
                entry.Summary);

            if (!string.Equals(recomputed, entry.EntryHash, StringComparison.Ordinal)) return false;
            expectedPrev = entry.EntryHash;
        }

        return true;
    });

    public IReadOnlyList<string> ListWorkspaces()
    {
        lock (_lock)
        {
            var set = new HashSet<string>(StringComparer.Ordinal) { "default" };
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT DISTINCT workspace_id FROM sources
                UNION
                SELECT DISTINCT workspace_id FROM scans
                UNION
                SELECT DISTINCT workspace_id FROM findings
                UNION
                SELECT DISTINCT workspace_id FROM policies
                UNION
                SELECT DISTINCT workspace_id FROM audit_events
                """;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var ws = reader.GetString(0);
                if (!string.IsNullOrWhiteSpace(ws)) set.Add(ws);
            }

            return set.OrderBy(static w => w, StringComparer.Ordinal).ToList();
        }
    }

    public bool PurgeWorkspace(string workspaceId)
    {
        var ws = NormWs(workspaceId);
        if (string.Equals(ws, "default", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The 'default' workspace cannot be purged.", nameof(workspaceId));
        }

        lock (_lock)
        {
            using var tx = _connection.BeginTransaction();
            var deletedRows = 0;
            string[] tables = ["sources", "source_inventories", "scans", "scanned_assets", "findings", "graphs", "policies", "audit_events"];
            foreach (var table in tables)
            {
                using var cmd = _connection.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = $"DELETE FROM {table} WHERE workspace_id = $ws";
                cmd.Parameters.AddWithValue("$ws", ws);
                deletedRows += cmd.ExecuteNonQuery();
            }

            tx.Commit();
            _latest.AssetsChanged(ws);
            _latest.FindingsChanged(ws);
            return deletedRows > 0;
        }
    }

    private ScanRecord? GetLatestScanUnsafe(string ws)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM scans WHERE workspace_id = $ws AND json_extract(payload_json, '$.status') = 'completed' ORDER BY started_at DESC LIMIT 1";
        cmd.Parameters.AddWithValue("$ws", ws);
        var raw = cmd.ExecuteScalar() as string;
        return raw is null ? null : JsonSerializer.Deserialize(raw, RiffleJsonContext.Default.ScanRecord);
    }

    public bool CheckIntegrity() => Read(static connection =>
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "PRAGMA quick_check;";
        return string.Equals((cmd.ExecuteScalar() as string)?.Trim(), "ok", StringComparison.OrdinalIgnoreCase);
    });

    public (int BusyFrames, int LogFrames, int CheckpointedFrames) CheckpointWal()
    {
        lock (_lock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            using var reader = cmd.ExecuteReader();
            if (reader.Read())
            {
                return (
                    reader.IsDBNull(0) ? 0 : reader.GetInt32(0),
                    reader.IsDBNull(1) ? 0 : reader.GetInt32(1),
                    reader.IsDBNull(2) ? 0 : reader.GetInt32(2));
            }

            return (0, 0, 0);
        }
    }

    public void Dispose()
    {
        _latest.Dispose();
        _reader.Dispose();
        _connection.Dispose();
    }
}
