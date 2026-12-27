using Riffle.Core;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Compliance;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;
using Riffle.Engine.Remediation;
using Riffle.Core.Security;
using Riffle.Engine.Store;

namespace Riffle.Engine;

public sealed class WorkspaceScanInProgressException(string message) : InvalidOperationException(message);

public sealed record ScanExecutionResult(
    ScanRecord Scan,
    IReadOnlyList<ScannedAssetRecord> Assets,
    IReadOnlyList<FindingRecord> Findings,
    BlastRadiusGraph Graph,
    ComplianceSummary Compliance);

/// <summary>
/// The engine: coordinates read-only connectors,
/// incremental classification caching (while always re-evaluating live exposures),
/// cross-store shadow-data correlation, blast-radius graph construction, finding
/// deduplication with triage persistence & auto-remediation drift, and compliance mapping.
/// </summary>
public sealed partial class RiffleEngine
{
    private const int MaxReadWarnings = 20;

    private readonly IRiffleStore _store;
    private readonly ConnectorRegistry _registry;
    private readonly HttpMessageHandler? _httpHandler;
    private readonly string _dataResidency;
    private readonly ConcurrentDictionary<string, (string ScanId, AccessIndex Index)> _accessIndexes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ScanProgress> _activeScans = new(StringComparer.Ordinal);

    public RiffleEngine(
        IRiffleStore store,
        ConnectorRegistry? registry = null,
        HttpMessageHandler? httpHandler = null,
        string dataResidency = RiffleDefaults.HostedOn)
    {
        _store = store;
        _registry = registry ?? new ConnectorRegistry();
        _httpHandler = httpHandler;
        _dataResidency = dataResidency;
    }

    public IRiffleStore Store => _store;

    /// <summary>How a file is checked. Tests replace it.</summary>
    internal Func<ReadOnlyMemory<byte>, string, string?, ClassifyOptions?, ClassificationResult> Classifier { get; init; } = AustralianClassifierEngine.ClassifyBuffer;

    /// <summary>Reads the text in pictures. Without one, they are listed as not inspected.</summary>
    public IPictureReader? Pictures { get; init; }

    /// <summary>Changes whenever a file would be read differently, so that each is checked again.</summary>
    private string RulesetVersion => Pictures is null ? ClassifierRuleset.Version : $"{ClassifierRuleset.Version}+pictures";

    /// <summary>Signs the evidence that is exported. Without one, evidence carries only checksums.</summary>
    public EvidenceSigner? Signer { get; init; }

    public IReadOnlyList<string> RegisteredConnectors =>
        _registry.SupportedTypes.OrderBy(static t => t, StringComparer.Ordinal).ToList();

    public bool IsScanRunning(string workspaceId = "default")
    {
        var ws = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        return _activeScans.ContainsKey(ws);
    }

    public ScanProgressResponse GetScanProgress(string workspaceId = "default")
    {
        var ws = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        return _activeScans.TryGetValue(ws, out var progress) ? progress.Describe(ws) : new ScanProgressResponse(ws, Running: false);
    }

    /// <summary>Asks a running scan to stop. Returns false if there is nothing to stop.</summary>
    public bool CancelScan(string workspaceId = "default", string actor = "operator")
    {
        var ws = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        if (!_activeScans.TryGetValue(ws, out var progress)) return false;
        progress.Cancel();
        _store.AppendAuditEvent("scan.cancel_requested", "Asked the scan to stop.", progress.ScanId, actor, ws);
        return true;
    }

    public IReadOnlyList<string> ActiveScanWorkspaces =>
        _activeScans.Keys.OrderBy(static k => k, StringComparer.Ordinal).ToList();

    public WorkspacePurgeResponse PurgeWorkspace(string workspaceId, string actor = "operator")
    {
        var ws = (workspaceId ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(ws) || ws.Length > 64 || !ws.All(static c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.'))
        {
            throw new ArgumentException("A workspace name can have up to 64 letters, digits, hyphens, underscores and full stops.", nameof(workspaceId));
        }

        if (string.Equals(ws, "default", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The default workspace cannot be deleted.", nameof(workspaceId));
        }

        if (_activeScans.ContainsKey(ws))
        {
            throw new WorkspaceScanInProgressException($"The workspace '{ws}' is being scanned. Stop the scan before you delete it.");
        }

        var purged = _store.PurgeWorkspace(ws);
        _accessIndexes.TryRemove(ws, out _);
        var ts = DateTimeOffset.UtcNow.ToString("O");
        if (purged)
        {
            _store.AppendAuditEvent(
                "workspace.purged",
                $"Deleted the workspace '{ws}', with its sources, scans, findings, policy and audit log.",
                ws,
                actor,
                "default");
        }

        return new WorkspacePurgeResponse(ws, purged, ts);
    }

    // ─── Data Source & Workspace Management ──────────────────────────────────

    public WorkspacesListResponse ListWorkspaceOverviews()
    {
        var ids = _store.ListWorkspaces();
        var list = new List<WorkspaceOverview>(ids.Count);
        foreach (var ws in ids)
        {
            var sources = _store.ListSources(ws);
            var findings = _store.ListFindings(ws);
            var latestScan = GetLatestScan(ws);
            var active = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
            var critical = active.Count(static f => f.Severity == Severities.Critical);
            var posture = latestScan?.PostureScore ?? RiskScorer.ComputePostureScore(findings, latestScan?.AssetsScanned ?? 0);

            list.Add(new WorkspaceOverview(
                WorkspaceId: ws,
                SourcesConfigured: sources.Count,
                OpenFindings: active.Count,
                CriticalFindings: critical,
                PostureScore: posture,
                LatestScanAt: latestScan?.CompletedAt ?? latestScan?.StartedAt));
        }

        return new WorkspacesListResponse(list);
    }

    public WorkspaceConfigBundle ExportWorkspaceConfigBundle(string workspaceId = "default", string actor = "operator")
    {
        var policy = _store.GetPolicy(workspaceId);
        var sources = _store.ListSources(workspaceId)
            .Select(static s => new WorkspaceConfigSourceTemplate(s.Name, s.ConnectorType, s.Enabled, s.Settings))
            .ToList();

        _store.AppendAuditEvent(
            "workspace.config_exported",
            $"Exported the settings: {Words.Count(sources.Count, "source")}, {Words.Count(policy.CustomRules.Count, "rule")} of your own and {Words.Count(policy.Suppressions?.Count ?? 0, "ignore rule")}.",
            workspaceId,
            actor,
            workspaceId);

        return new WorkspaceConfigBundle(
            SchemaVersion: "riffle.workspace-config.v1",
            ExportedAt: DateTimeOffset.UtcNow.ToString("O"),
            WorkspaceId: workspaceId,
            Policy: policy,
            Sources: sources);
    }

    public WorkspaceConfigImportResult ImportWorkspaceConfigBundle(
        WorkspaceConfigBundle bundle,
        string workspaceId = "default",
        string actor = "operator")
    {
        if (!string.Equals(bundle.SchemaVersion, "riffle.workspace-config.v1", StringComparison.Ordinal))
        {
            throw new ArgumentException($"These settings have the version '{bundle.SchemaVersion}', which Riffle does not know. It reads 'riffle.workspace-config.v1'.");
        }

        var warnings = new List<string>();
        var policyUpdated = false;
        if (bundle.Policy is not null)
        {
            SavePolicy(bundle.Policy, workspaceId, actor);
            policyUpdated = true;
        }

        var existingSources = _store.ListSources(workspaceId);
        var added = 0;
        var updated = 0;

        foreach (var src in bundle.Sources ?? [])
        {
            if (string.IsNullOrWhiteSpace(src.Name) || string.IsNullOrWhiteSpace(src.ConnectorType))
            {
                warnings.Add("One source was left out, because it has no name or no kind.");
                continue;
            }

            try
            {
                _ = _registry.Get(src.ConnectorType);
            }
            catch (ArgumentException)
            {
                warnings.Add($"'{src.Name}' was left out. This version of Riffle has no connector '{src.ConnectorType}'.");
                continue;
            }

            if (src.Settings is null || !SourceModes.IsValid(src.Settings.Mode))
            {
                warnings.Add($"'{src.Name}' was left out. Its mode is '{src.Settings?.Mode}', and has to be live, local or fixture.");
                continue;
            }

            var match = existingSources.FirstOrDefault(s =>
                s.Name.Equals(src.Name.Trim(), StringComparison.OrdinalIgnoreCase) &&
                s.ConnectorType.Equals(src.ConnectorType, StringComparison.Ordinal));

            if (match is not null)
            {
                UpdateSource(match.Id, new UpdateSourceRequest(src.Name.Trim(), src.Enabled, src.Settings), workspaceId, actor);
                updated++;
            }
            else
            {
                CreateSource(new CreateSourceRequest(src.Name.Trim(), src.ConnectorType, src.Enabled, src.Settings), workspaceId, actor);
                added++;
            }
        }

        _store.AppendAuditEvent(
            "workspace.config_imported",
            $"Imported settings: {Words.Count(added, "source")} added, {updated} changed, and the policy {(policyUpdated ? "replaced" : "left as it was")}.{(warnings.Count > 0 ? $" {Words.Count(warnings.Count, "warning")}." : string.Empty)}",
            workspaceId,
            actor,
            workspaceId);

        return new WorkspaceConfigImportResult(workspaceId, policyUpdated, added, updated, warnings);
    }

    public IReadOnlyList<DataSourceConfig> ListSources(string workspaceId = "default") =>
        _store.ListSources(workspaceId);

    public DataSourceConfig CreateSource(CreateSourceRequest request, string workspaceId = "default", string actor = "operator")
    {
        // Validate connector type exists
        _ = _registry.Get(request.ConnectorType);
        RequireUsableSettings(request.Settings);
        var now = DateTimeOffset.UtcNow.ToString("O");
        var source = new DataSourceConfig(
            Id: $"src-{Guid.NewGuid().ToString("N")[..10]}",
            Name: request.Name.Trim(),
            ConnectorType: request.ConnectorType,
            Enabled: request.Enabled ?? true,
            Settings: request.Settings,
            CreatedAt: now,
            UpdatedAt: now);

        _store.UpsertSource(source, workspaceId);
        _store.AppendAuditEvent("source.created", $"Added '{source.Name}' ({Names.Connector(source.ConnectorType)}).", source.Id, actor, workspaceId);
        return source;
    }

    private void RequireUsableSettings(SourceSettings settings)
    {
        if (!SourceModes.IsValid(settings.Mode))
        {
            throw new ArgumentException($"Unknown source mode '{settings.Mode}'. Use 'live' to read the real source, or 'fixture' for made-up sample data.");
        }

        // These settings are stored in plain text, so a secret pasted in place of a name must not
        // get that far. The message leaves the value out for the same reason.
        foreach (var (setting, name) in new[]
                 {
                     ("clientSecretEnvVar", settings.ClientSecretEnvVar),
                     ("delegatedTokenEnvVar", settings.DelegatedTokenEnvVar),
                     ("serviceAccountJsonEnvVar", settings.ServiceAccountJsonEnvVar),
                     ("usernameEnvVar", settings.UsernameEnvVar),
                 })
        {
            if (string.IsNullOrWhiteSpace(name)) continue;
            if (!VariableNameRegex().IsMatch(name.Trim()) ||
                AustralianClassifierEngine.ClassifyText(name).UniqueRuleIds.Any(static r => r.StartsWith("SECRET-", StringComparison.Ordinal)))
            {
                throw new ArgumentException($"'{setting}' must be the name of an environment variable, not the secret itself. It was not saved.");
            }
        }
    }

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex VariableNameRegex();

    public DataSourceConfig? UpdateSource(string id, UpdateSourceRequest request, string workspaceId = "default", string actor = "operator")
    {
        var existing = _store.GetSource(id, workspaceId);
        if (existing is null) return null;
        if (request.Settings is not null) RequireUsableSettings(request.Settings);

        var updated = existing with
        {
            Name = string.IsNullOrWhiteSpace(request.Name) ? existing.Name : request.Name.Trim(),
            Enabled = request.Enabled ?? existing.Enabled,
            Settings = request.Settings is { } next ? next with { FixtureScenario = StillSampleData(next, existing.Settings) ? existing.Settings.FixtureScenario : null } : existing.Settings,
            UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
        };
        if (request.Settings is not null)
        {
            // The last connection test was for the old settings.
            updated = updated with { LastTestedAt = null, LastTestStatus = null, LastTestMessage = null };
        }

        _store.UpsertSource(updated, workspaceId);
        _store.AppendAuditEvent("source.updated", ChangeNotes.Source(existing, updated), updated.Id, actor, workspaceId);
        return updated;
    }

    /// <summary>A source pointed at something else, or switched from sample to live, holds real data from then on.</summary>
    private static bool StillSampleData(SourceSettings next, SourceSettings before) =>
        SourceModes.IsSample(next.Mode) || (next.RootPath is not null && next.RootPath == before.RootPath);

    public bool DeleteSource(string id, string workspaceId = "default", string actor = "operator")
    {
        var name = _store.GetSource(id, workspaceId)?.Name;
        var removed = _store.DeleteSource(id, workspaceId);
        if (removed)
        {
            _store.AppendAuditEvent("source.deleted", $"Removed '{name ?? id}'.", id, actor, workspaceId);
        }

        return removed;
    }

    public async Task<ConnectorTestResult> TestSourceAsync(
        string id,
        string workspaceId = "default",
        CancellationToken cancellationToken = default,
        string actor = "operator")
    {
        var source = _store.GetSource(id, workspaceId)
            ?? throw new KeyNotFoundException($"There is no source '{id}'.");

        var connector = _registry.Get(source.ConnectorType);
        var result = await connector.TestConnectionAsync(
            new ConnectorContext(source, HttpHandler: _httpHandler),
            cancellationToken);

        var updated = source with
        {
            LastTestedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastTestStatus = result.Ok ? "ok" : "error",
            LastTestMessage = result.Message,
            UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
        };
        _store.UpsertSource(updated, workspaceId);
        _store.AppendAuditEvent("source.tested", $"Tested '{source.Name}'. {(result.Ok ? "It answered" : "It could not be read")}{(SourceModes.IsSample(source.Settings.Mode) ? ", with sample data" : string.Empty)}.", source.Id, actor, workspaceId);
        return result;
    }

    // ─── Demo Tenancy Bootstrap ──────────────────────────────────────────────

    /// <summary>Marks the files that come with Riffle, so that nobody takes them for real.</summary>
    private const string DemoScenario = "demonstration";

    public async Task<BootstrapResponse> BootstrapDemoTenancyAsync(
        string? localDemoRootPath = null,
        string workspaceId = "default",
        CancellationToken cancellationToken = default)
    {
        var existing = _store.ListSources(workspaceId);
        var existingTypes = new HashSet<string>(existing.Select(static s => s.ConnectorType), StringComparer.Ordinal);

        if (!existingTypes.Contains(ConnectorTypes.M365SharePoint))
        {
            CreateSource(new CreateSourceRequest(
                "Staff files",
                ConnectorTypes.M365SharePoint,
                true,
                new SourceSettings(Mode: "fixture", Cloud: "COMMERCIAL", IncludeOneDrive: true, FixtureScenario: "au-gov-agency")), workspaceId);
        }

        if (!existingTypes.Contains(ConnectorTypes.AwsS3))
        {
            CreateSource(new CreateSourceRequest(
                "Project storage",
                ConnectorTypes.AwsS3,
                true,
                new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")), workspaceId);
        }

        if (!existingTypes.Contains(ConnectorTypes.AzureBlob))
        {
            CreateSource(new CreateSourceRequest(
                "Citizen intake",
                ConnectorTypes.AzureBlob,
                true,
                new SourceSettings(Mode: "fixture", AuthMode: "MANAGED_IDENTITY")), workspaceId);
        }

        var resolvedLocal = ResolveDemoFixturesPath(localDemoRootPath);
        if (!existingTypes.Contains(ConnectorTypes.LocalFs) && resolvedLocal is not null)
        {
            CreateSource(new CreateSourceRequest(
                "Shared network drive",
                ConnectorTypes.LocalFs,
                true,
                new SourceSettings(Mode: "local", RootPath: resolvedLocal, Region: "sovereign-onprem", FixtureScenario: DemoScenario)), workspaceId);
        }

        var scanResult = await RunScanAsync(new TriggerScanRequest(Incremental: true), workspaceId, cancellationToken);
        return new BootstrapResponse(
            SourcesConfigured: _store.ListSources(workspaceId).Count,
            Scan: scanResult.Scan,
            FindingsCount: scanResult.Findings.Count);
    }

    // ─── Scan Execution ──────────────────────────────────────────────────────

    public async Task<ScanExecutionResult> RunScanAsync(
        TriggerScanRequest? request = null,
        string workspaceId = "default",
        CancellationToken cancellationToken = default)
    {
        var normWs = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var progress = new ScanProgress(cancellation);
        cancellationToken = cancellation.Token;
        if (!_activeScans.TryAdd(normWs, progress))
        {
            throw new WorkspaceScanInProgressException(
                "A scan of this workspace is already running. Wait for it to finish, or stop it.");
        }

        ScanRecord? started = null;
        try
        {
            return await RunScanCoreAsync(request, normWs, scan => started = scan, progress, cancellationToken);
        }
        catch (Exception ex) when (started is not null)
        {
            var cancelled = cancellationToken.IsCancellationRequested;
            RecordUnfinishedScan(
                started,
                cancelled ? ScanStatuses.Cancelled : ScanStatuses.Failed,
                cancelled ? "The scan was cancelled before it finished." : ex.Message,
                normWs,
                (ex as ScanSourcesUnavailableException)?.Outcomes);
            if (!cancelled) await AlertThatScanFailedAsync(started, ex.Message, normWs);
            throw;
        }
        finally
        {
            _activeScans.TryRemove(normWs, out _);
        }
    }

    /// <summary>
    /// Closes scans left in the running state by a process that stopped mid-scan. Call once at
    /// startup, before any scan is triggered.
    /// </summary>
    public int RecoverInterruptedScans()
    {
        var recovered = 0;
        foreach (var ws in _store.ListWorkspaces())
        {
            foreach (var scan in _store.ListScans(ws, 200).Where(static s => s.Status == ScanStatuses.Running))
            {
                RecordUnfinishedScan(scan, ScanStatuses.Failed, "Riffle stopped while this scan was running.", ws);
                recovered++;
            }
        }

        return recovered;
    }

    /// <summary>
    /// The most recent completed scan, with its coverage brought up to date: a source added since
    /// then is listed as never observed, so its absence from the results is not read as clean.
    /// </summary>
    public ScanRecord? GetLatestScan(string workspaceId = "default")
    {
        var scan = _store.GetLatestScan(workspaceId);
        if (scan?.SourceOutcomes is not { } outcomes) return scan;

        var known = outcomes.Select(static o => o.SourceId).ToHashSet(StringComparer.Ordinal);
        var added = _store.ListSources(workspaceId)
            .Where(s => s.Enabled && !known.Contains(s.Id))
            .Select(SourceObservation.NeverObserved)
            .ToList();
        return added.Count == 0 ? scan : scan with { SourceOutcomes = [.. outcomes, .. added] };
    }

    /// <summary>
    /// The newest result for each source from any scan that finished or failed. A scan that failed
    /// outright still says something about the sources it tried.
    /// </summary>
    private Dictionary<string, ScanSourceOutcome> LastSourceOutcomes(string workspaceId)
    {
        var last = new Dictionary<string, ScanSourceOutcome>(StringComparer.Ordinal);
        foreach (var scan in _store.ListScans(workspaceId, 50))
        {
            foreach (var outcome in scan.SourceOutcomes ?? []) last.TryAdd(outcome.SourceId, outcome);
        }

        return last;
    }

    private void RecordUnfinishedScan(
        ScanRecord scan,
        string status,
        string message,
        string workspaceId,
        IReadOnlyList<ScanSourceOutcome>? outcomes = null)
    {
        _store.UpsertScan(
            scan with
            {
                Status = status,
                CompletedAt = DateTimeOffset.UtcNow.ToString("O"),
                ErrorMessage = message,
                SourceOutcomes = outcomes,
            },
            workspaceId);
        _store.AppendAuditEvent($"scan.{status}", $"The scan did not finish. {message}", scan.Id, "scanner", workspaceId);
    }

    private async Task<ScanExecutionResult> RunScanCoreAsync(
        TriggerScanRequest? request,
        string workspaceId,
        Action<ScanRecord> onStarted,
        ScanProgress progress,
        CancellationToken cancellationToken)
    {
        var req = request ?? new TriggerScanRequest();
        var sw = Stopwatch.StartNew();
        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");
        var scanId = $"scan-{Guid.NewGuid().ToString("N")[..10]}";
        var maxSampleBytes = Math.Clamp(req.MaxSampleBytes ?? DocumentExtractor.DefaultMaxBytes, 4096, 8 * 1024 * 1024);
        var incremental = req.Incremental ?? true;
        var policy = _store.GetPolicy(workspaceId);
        var effectiveCustomRules = policy.CustomRules
            .Concat(req.CustomRules ?? [])
            .ToList();
        var disabledRuleSet = new HashSet<string>(policy.DisabledRuleIds, StringComparer.Ordinal);
        var staleDays = Math.Clamp(policy.StaleThresholdDays, 14, 3650);
        var minRiskScore = Math.Clamp(policy.MinFindingRiskScore, 0, 100);

        var configured = _store.ListSources(workspaceId).Where(static s => s.Enabled).ToList();
        var targets = req.SourceIds is { Count: > 0 }
            ? configured.Where(s => req.SourceIds.Contains(s.Id, StringComparer.Ordinal)).ToList()
            : configured;

        if (targets.Count == 0)
        {
            throw new InvalidOperationException("There is nothing to scan. Add a source, or switch one on.");
        }

        var priorCompletedScan = GetLatestScan(workspaceId);
        var hasPurviewMap = policy.PurviewLabelPspfMap is { Count: > 0 };
        var activeSuppressions = new List<SuppressionRule>();
        var expiredSuppressions = new List<SuppressionRule>();
        foreach (var sup in policy.Suppressions ?? [])
        {
            (PolicyFilters.HasEnded(sup, now) ? expiredSuppressions : activeSuppressions).Add(sup);
        }

        if (expiredSuppressions.Count > 0)
        {
            var expiredSummary = string.Join(", ", expiredSuppressions.Select(static s => s.PathPattern));
            _store.AppendAuditEvent(
                "policy.suppression_expired",
                $"{Words.Count(expiredSuppressions.Count, "ignore rule has", "ignore rules have")} reached the end date and no longer {(expiredSuppressions.Count == 1 ? "applies" : "apply")}: {expiredSummary}.",
                scanId,
                "scanner",
                workspaceId);
        }

        var policyUpdatedAfterPriorScan =
            priorCompletedScan is not null &&
            !string.IsNullOrWhiteSpace(policy.UpdatedAt) &&
            DateTimeOffset.TryParse(policy.UpdatedAt, out var policyUpdatedDt) &&
            DateTimeOffset.TryParse(priorCompletedScan.StartedAt, out var priorStartedDt) &&
            policyUpdatedDt >= priorStartedDt;

        var canUseCache = incremental &&
                          priorCompletedScan is not null &&
                          priorCompletedScan.ClassifierRulesetVersion == RulesetVersion &&
                          !policyUpdatedAfterPriorScan &&
                          effectiveCustomRules.Count == 0 &&
                          disabledRuleSet.Count == 0 &&
                          !hasPurviewMap &&
                          (policy.Suppressions is null || policy.Suppressions.Count == 0);
        var previousAssetsById = priorCompletedScan is not null
            ? _store.ListAssets(workspaceId, priorCompletedScan.Id)
                .GroupBy(static a => a.Id, StringComparer.Ordinal)
                .ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal)
            : new Dictionary<string, ScannedAssetRecord>(StringComparer.Ordinal);

        var runningScan = new ScanRecord(
            Id: scanId,
            Status: ScanStatuses.Running,
            StartedAt: nowIso,
            CompletedAt: null,
            SourceIds: targets.Select(static s => s.Id).ToList(),
            AssetsScanned: 0,
            SensitiveAssetsFound: 0,
            ShadowAssetsFound: 0,
            ExposedAssetsFound: 0,
            FindingsTotal: 0,
            FindingsCritical: 0,
            FindingsHigh: 0,
            FindingsMedium: 0,
            FindingsLow: 0,
            PostureScore: 100,
            NewFindingsCount: 0,
            ResolvedFindingsCount: 0,
            CacheHits: 0,
            FreshlyClassified: 0,
            DurationMs: 0,
            Warnings: [],
            ErrorMessage: null,
            ClassifierRulesetVersion: RulesetVersion);
        _store.UpsertScan(runningScan, workspaceId);
        onStarted(runningScan);
        progress.Started(scanId, targets.Count);

        var warnings = new List<string>();
        var allPrincipals = new List<PrincipalRecord>();
        var allRepositories = new List<RepositoryRecord>();
        var allDiscovered = new List<DiscoveredAsset>();

        // 1. Observe target sources concurrently. A source that fails keeps its last known state,
        //    and sources outside this scan keep theirs, so the snapshot always covers the workspace.
        var targetIds = targets.Select(static t => t.Id).ToHashSet(StringComparer.Ordinal);
        var lastOutcomes = LastSourceOutcomes(workspaceId);
        var observations = await BoundedConcurrency.MapAsync(
            configured,
            maxConcurrency: 4,
            async (source, _, ct) =>
            {
                var snapshot = _store.GetSourceInventory(source.Id, workspaceId);
                if (snapshot is not null && SourceModes.IsSample(snapshot.Mode) != SourceModes.IsSample(source.Settings.Mode))
                {
                    // Made-up items are not the last known state of a real source, or the reverse.
                    snapshot = null;
                }

                if (!targetIds.Contains(source.Id))
                {
                    return SourceObservation.NotTargeted(source, snapshot, lastOutcomes.GetValueOrDefault(source.Id));
                }

                var observed = await SourceObservation.CollectAsync(
                    source,
                    _registry.Get(source.ConnectorType),
                    maxSampleBytes,
                    _httpHandler,
                    snapshot,
                    lastOutcomes.GetValueOrDefault(source.Id),
                    ct);
                progress.SourceListed();
                return observed;
            },
            cancellationToken);

        if (!observations.Any(static o => o.ObservedNow))
        {
            var failures = observations.Where(o => targetIds.Contains(o.Source.Id)).ToList();
            throw new ScanSourcesUnavailableException(
                $"No data source could be observed. {string.Join(" ", failures.Select(static f => $"{f.Source.Name}: {f.ErrorMessage}"))}",
                failures.Select(f => f.ToOutcome(0, nowIso)).ToList());
        }

        var carriedAssetIds = new HashSet<string>(StringComparer.Ordinal);
        var discoveredIds = new HashSet<string>(StringComparer.Ordinal);
        var excludedAssetIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var observation in observations)
        {
            if (observation.Status == SourceCoverageStatuses.Failed)
            {
                warnings.Add($"'{observation.Source.Name}' could not be scanned: {observation.ErrorMessage}");
            }

            if (observation.Inventory is not { } inv) continue;
            allPrincipals.AddRange(inv.Principals);
            allRepositories.AddRange(inv.Repositories);
            foreach (var discoveredAsset in inv.Assets)
            {
                if (policy.ExcludePathPatterns.Count > 0 &&
                    PolicyFilters.IsSkipped(ItemRef.Of(discoveredAsset), policy.ExcludePathPatterns))
                {
                    excludedAssetIds.Add(discoveredAsset.Id);
                    continue;
                }

                // Two sources can overlap, for example two roots on one share. Count each item once.
                if (!discoveredIds.Add(discoveredAsset.Id)) continue;

                allDiscovered.Add(discoveredAsset);
                if (observation.CarriedAssetIds.Contains(discoveredAsset.Id)) carriedAssetIds.Add(discoveredAsset.Id);
            }

            if (observation.ObservedNow) warnings.AddRange(inv.Warnings);
        }

        var sourcesById = configured.ToDictionary(static s => s.Id, StringComparer.Ordinal);
        allPrincipals = allPrincipals
            .GroupBy(static p => p.Id, StringComparer.Ordinal)
            .Select(static g => g.Aggregate(MergePrincipals))
            .ToList();
        var principalsById = allPrincipals.ToDictionary(static p => p.Id, StringComparer.Ordinal);
        var reposById = allRepositories
            .GroupBy(static r => r.Id, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);

        var cacheHits = 0;
        var freshlyClassified = 0;
        var suppressedHitsTotal = 0;
        var hiddenByPolicy = new System.Collections.Concurrent.ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        var unreadableCount = 0;

        // Policy filters still apply to classifications that could not be refreshed.
        ClassificationResult ApplyCurrentPolicy(DiscoveredAsset asset, ClassificationResult known)
        {
            if (disabledRuleSet.Count > 0) known = PolicyFilters.WithoutDataKinds(known, disabledRuleSet);
            if (activeSuppressions.Count == 0 || known.Hits.Count == 0) return known;
            var left = PolicyFilters.WithoutIgnored(ItemRef.Of(asset), known, activeSuppressions, out var hiddenHits);
            if (hiddenHits > 0) hiddenByPolicy[asset.Id] = "an ignore rule covers it";
            return left;
        }

        progress.Inspecting(allDiscovered.Count);

        // 2. Read bounded samples & classify concurrently (reusing cached ClassificationResult when content hash matches!)
        var memory = MemoryGate.ForThisComputer();
        var classifiedPairs = await BoundedConcurrency.MapAsync(
            allDiscovered,
            maxConcurrency: 8,
            async (asset, _, ct) =>
            {
                using var counted = new Completion(progress.ItemInspected);
                try
                {
                    using (await memory.EnterAsync(carriedAssetIds.Contains(asset.Id) ? 1 : MemoryFor(asset, maxSampleBytes), ct)) return await InspectAsync(asset, ct);
                }
                catch (OutOfMemoryException)
                {
                    // Tried once more below, with nothing else being read.
                }

                using (await memory.EnterAsync(long.MaxValue, ct))
                {
                    GC.Collect();
                    try
                    {
                        return await InspectAsync(asset, ct);
                    }
                    catch (OutOfMemoryException)
                    {
                        return Unread(asset, "there was not enough memory to check it");
                    }
                }
            },
            cancellationToken);

        // Keep what was known. Treating an unreadable file as clean would close its finding.
        (DiscoveredAsset Asset, string? Sha256, string? DuplicateKey, ClassificationResult Classification, string? Inspection) Unread(DiscoveredAsset asset, string why)
        {
            lock (warnings)
            {
                if (++unreadableCount <= MaxReadWarnings) warnings.Add($"Could not read '{asset.CanonicalUri}': {why}");
            }

            var prev = previousAssetsById.GetValueOrDefault(asset.Id);
            var known = ApplyCurrentPolicy(asset, prev?.Classification ?? UnreadClassification(asset));
            return (asset, prev?.ContentSha256, prev?.DuplicateKey, known, InspectionStatuses.Unreadable);
        }

        async Task<(DiscoveredAsset Asset, string? Sha256, string? DuplicateKey, ClassificationResult Classification, string? Inspection)> InspectAsync(DiscoveredAsset asset, CancellationToken ct)
        {
            previousAssetsById.TryGetValue(asset.Id, out var prev);

            if (carriedAssetIds.Contains(asset.Id))
            {
                var known = ApplyCurrentPolicy(asset, prev?.Classification ?? UnreadClassification(asset));
                return (Asset: asset, Sha256: prev?.ContentSha256, DuplicateKey: prev?.DuplicateKey, Classification: known, Inspection: (string?)InspectionStatuses.CarriedForward);
            }

            var source = sourcesById[asset.SourceId];
            var connector = _registry.Get(source.ConnectorType);
            var readRecorder = new CoverageRecorder();
            var ctx = new ConnectorContext(source, maxSampleBytes, _httpHandler, readRecorder);

            byte[] sampleBytes = [];
            FileParts? parts = null;
            RangedFile? ranged = null;
            var notOpened = asset.MimeType == DiscoveredAsset.RowsType || (Pictures is not null && MediaFiles.IsReadablePicture(asset.Name)) ? null : MediaFiles.KindOf(asset.Name);
            string? readError = null;
            try
            {
                // One byte past the limit shows that there was more, so the item is not reported as read in full.
                var limit = DocumentExtractor.SampleBytesFor(asset.Name, maxSampleBytes, asset.MimeType);
                for (var tries = 0; ; tries++)
                {
                    try
                    {
                        var reader = connector as IPartReader;
                        if (notOpened is not null)
                        {
                            // Where a little of a file can be read for next to nothing, it shows whether the name is right.
                            var start = reader is not { IsQuick: true } ? [] : await reader.ReadAssetPartAsync(ctx, asset, 0, MediaFiles.Start, ct);
                            if (start.Length == 0 || MediaFiles.IsAsNamed(start, asset.Name)) break;
                            notOpened = null;
                        }

                        if (reader is not null && LargeParquetFile.Needs(asset.Name, asset.SizeBytes, limit))
                        {
                            parts = await LargeParquetFile.ReadAsync((from, length) => reader.ReadAssetPartAsync(ctx, asset, from, length, ct), asset.SizeBytes, limit);
                            sampleBytes = parts.Join();
                        }
                        else if (reader is not null && RangedFile.Needs(asset.Name, asset.SizeBytes, limit) &&
                            await reader.ReadAssetPartAsync(ctx, asset, 0, RangedFile.Start, ct) is var start && RangedFile.CanRead(start))
                        {
                            sampleBytes = start;
                            ranged = reader.IsQuick
                                ? new RangedFile(asset.SizeBytes, (from, length) => ReadPart(reader, from, length))
                                : new RangedFile(asset.SizeBytes, (from, length) => ReadPart(reader, from, length), mostRequests: 1_000, fewestAtOnce: 4);
                        }
                        else if (reader is not null && asset.MimeType != DiscoveredAsset.RowsType && LargeTextFile.Needs(asset.Name, asset.SizeBytes, limit) &&
                            await LargeTextFile.ReadAsync((from, length) => reader.ReadAssetPartAsync(ctx, asset, from, length, ct), asset.SizeBytes, limit) is { } pieces)
                        {
                            parts = pieces;
                            sampleBytes = parts.Join();
                        }
                        else
                        {
                            sampleBytes = await connector.ReadAssetSampleAsync(ctx, asset, limit + 1, ct);
                        }

                        break;
                    }
                    catch (Exception ex) when (tries < ReadProblem.Waits.Length && ReadProblem.MayPass(ex))
                    {
                        await Task.Delay(ReadProblem.Waits[tries], ct);
                    }
                }

                if (notOpened is null && sampleBytes.Length == 0 && readRecorder.AnyFailure)
                {
                    readError = readRecorder.Summarise(includeMissing: true)[0].Detail;
                }
                else if (notOpened is null && sampleBytes.Length == 0 && asset.SizeBytes > 0)
                {
                    // Nothing at all is not the same as an empty file, which would be reported as clean.
                    readError = $"The source says that it holds {Words.Count(asset.SizeBytes, "byte")}, and sent none";
                }
                else if (SignInPage.IsInPlaceOf(asset, sampleBytes))
                {
                    readError = "The source sent a sign-in page instead. Check that its credentials still work";
                }
            }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.RequestedRangeNotSatisfiable)
            {
                // A ranged read of an empty object. There is no content to miss.
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OutOfMemoryException)
            {
                readError = ReadProblem.Describe(ex);
            }

            if (readError is not null) return Unread(asset, readError);

            // A file that is the same as last time is not checked again. Where only the start of it was fetched, and the
            // start would not show a change, the time that it was changed has to.
            var isTimed = ranged is not null ? !RangedFile.StartShowsChanges(sampleBytes) : parts is not null && !LargeParquetFile.IsNamed(asset.Name);
            var sha256 = sampleBytes.Length > 0 ? SecurityHelpers.Sha256Hex(isTimed ? [.. sampleBytes, .. System.Text.Encoding.UTF8.GetBytes($"{asset.LastModifiedAt}|{asset.SizeBytes}")] : sampleBytes) : null;
            var duplicateKey = ShadowDataDetector.ComputeDuplicateKey(sampleBytes, asset.MimeType, asset.Name, parts is not null || ranged is not null || sampleBytes.Length > DocumentExtractor.SampleBytesFor(asset.Name, maxSampleBytes, asset.MimeType) ? asset.SizeBytes : null);

            ClassificationResult classification;
            if (canUseCache &&
                sha256 is not null &&
                prev is not null &&
                prev.InspectionStatus != InspectionStatuses.CarriedForward &&
                string.Equals(prev.ContentSha256, sha256, StringComparison.Ordinal))
            {
                classification = prev.Classification;
                Interlocked.Increment(ref cacheHits);
            }
            else
            {
                // One file that trips up a rule must not end the scan of everything else.
                try
                {
                    classification = notOpened is not null ? AustralianClassifierEngine.NotOpened(asset.Name, notOpened, policy.PurviewLabelPspfMap) : Classifier(
                        sampleBytes,
                        asset.Name,
                        asset.MimeType,
                        new ClassifyOptions(
                            MaxBytes: maxSampleBytes,
                            CustomRules: effectiveCustomRules,
                            PurviewLabelPspfMap: policy.PurviewLabelPspfMap,
                            Parts: parts,
                            Ranged: ranged,
                            Pictures: Pictures));
                }
                catch (RangedFile.FetchException ex)
                {
                    ct.ThrowIfCancellationRequested();
                    return Unread(asset, ReadProblem.Describe(ex.InnerException ?? ex));
                }
                catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OutOfMemoryException)
                {
                    return Unread(asset, ex is System.Text.RegularExpressions.RegexMatchTimeoutException ? "it took too long to check" : $"it could not be checked ({ex.GetType().Name})");
                }

                if (disabledRuleSet.Count > 0)
                {
                    classification = PolicyFilters.WithoutDataKinds(classification, disabledRuleSet);
                }

                if (activeSuppressions.Count > 0 && classification.Hits.Count > 0)
                {
                    classification = PolicyFilters.WithoutIgnored(ItemRef.Of(asset), classification, activeSuppressions, out var assetSuppressed);
                    if (assetSuppressed > 0)
                    {
                        Interlocked.Add(ref suppressedHitsTotal, assetSuppressed);
                        hiddenByPolicy[asset.Id] = "an ignore rule covers it";
                    }
                }

                if (notOpened is not null && canUseCache && prev is not null) Interlocked.Increment(ref cacheHits);
                else Interlocked.Increment(ref freshlyClassified);
            }

            return (Asset: asset, Sha256: sha256, DuplicateKey: duplicateKey, Classification: classification, Inspection: DescribeInspection(asset, classification));

            // The file is taken apart in one go, so this waits for each piece on the thread that needs it.
            ReadOnlyMemory<byte> ReadPart(IPartReader reader, long from, int length)
            {
                for (var tries = 0; ; tries++)
                {
                    try
                    {
                        return reader.ReadAssetPartAsync(ctx, asset, from, length, ct).GetAwaiter().GetResult();
                    }
                    catch (Exception ex) when (tries < ReadProblem.Waits.Length && ReadProblem.MayPass(ex))
                    {
                        ct.WaitHandle.WaitOne(ReadProblem.Waits[tries]);
                    }
                }
            }
        }

        if (unreadableCount > MaxReadWarnings)
        {
            warnings.Add($"{Words.Count(unreadableCount - MaxReadWarnings, "more item")} could not be read.");
        }

        // 3. Build cross-store duplicate sensitive clusters (using normalised DuplicateKey)
        var duplicateClusters = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var item in classifiedPairs)
        {
            if (item.Classification.Hits.Count == 0) continue;
            var key = item.DuplicateKey ?? item.Sha256;
            if (string.IsNullOrWhiteSpace(key)) continue;

            if (!duplicateClusters.TryGetValue(key, out var uris))
            {
                uris = [];
                duplicateClusters[key] = uris;
            }

            if (!uris.Contains(item.Asset.CanonicalUri, StringComparer.Ordinal))
            {
                uris.Add(item.Asset.CanonicalUri);
            }
        }

        // 4. Always re-evaluate LIVE exposures, shadow signals, and preliminary risk score
        var preliminaryAssets = new List<ScannedAssetRecord>(classifiedPairs.Length);
        foreach (var item in classifiedPairs)
        {
            reposById.TryGetValue(item.Asset.RepositoryId, out var repo);
            var exposures = ExposureAnalyser.Analyse(item.Asset, repo, principalsById, policy.AllowedRegions);

            var dupKey = item.DuplicateKey ?? item.Sha256;
            var dupLocations = dupKey is not null && duplicateClusters.TryGetValue(dupKey, out var locs)
                ? locs
                : (IReadOnlyList<string>)[];

            var shadowSignals = ShadowDataDetector.DetectForAsset(
                item.Asset,
                repo,
                item.Classification,
                dupLocations.Count,
                dupLocations,
                now,
                staleDays);

            var (riskScore, riskSeverity) = RiskScorer.ScoreAsset(item.Classification, exposures, shadowSignals);
            var isSensitive = item.Classification.Hits.Count > 0;
            var isShadow = shadowSignals.Count > 0;

            // What was known about a table that could not be read this time includes how much of it was read before.
            var before = item.Inspection is InspectionStatuses.CarriedForward or InspectionStatuses.Unreadable ? previousAssetsById.GetValueOrDefault(item.Asset.Id) : null;
            var rows = before is { RowsRead: { } read, RowsHeld: { } held } ? (read, held) : item.Asset.Rows;

            var effectiveDeclaredLabel = item.Asset.DeclaredLabel;
            if (hasPurviewMap && string.IsNullOrWhiteSpace(effectiveDeclaredLabel) && item.Asset.Metadata is not null)
            {
                if (item.Asset.Metadata.TryGetValue("sensitivityLabelId", out var labelId))
                {
                    effectiveDeclaredLabel = PspfDetector.ResolveCustomPurviewLabel(labelId, policy.PurviewLabelPspfMap);
                }

                if (string.IsNullOrWhiteSpace(effectiveDeclaredLabel) &&
                    item.Asset.Metadata.TryGetValue("sensitivityLabel", out var labelName))
                {
                    effectiveDeclaredLabel = PspfDetector.ResolveCustomPurviewLabel(labelName, policy.PurviewLabelPspfMap);
                }
            }

            preliminaryAssets.Add(new ScannedAssetRecord(
                Id: item.Asset.Id,
                ScanId: scanId,
                SourceId: item.Asset.SourceId,
                ConnectorType: item.Asset.ConnectorType,
                RepositoryId: item.Asset.RepositoryId,
                RepositoryName: item.Asset.RepositoryName,
                CanonicalUri: item.Asset.CanonicalUri,
                Name: item.Asset.Name,
                Path: item.Asset.Path,
                MimeType: item.Asset.MimeType,
                SizeBytes: item.Asset.SizeBytes,
                ContentSha256: item.Sha256,
                DuplicateKey: item.DuplicateKey,
                LastModifiedAt: item.Asset.LastModifiedAt,
                OwnerPrincipalId: item.Asset.OwnerPrincipalId,
                OwnerDisplayName: item.Asset.OwnerDisplayName,
                DeclaredLabel: effectiveDeclaredLabel,
                Classification: item.Classification,
                Exposures: exposures,
                ShadowSignals: shadowSignals,
                IsSensitive: isSensitive,
                IsShadowData: isShadow,
                RiskScore: riskScore,
                RiskSeverity: riskSeverity,
                ReachablePrincipalCount: 0,
                AnonymousReachable: false,
                ExternalReachable: false,
                InspectionStatus: item.Inspection,
                LastObservedAt: item.Inspection == InspectionStatuses.CarriedForward
                    ? previousAssetsById.GetValueOrDefault(item.Asset.Id)?.LastObservedAt
                    : nowIso,
                Region: repo?.Region,
                RowsRead: rows?.Read,
                RowsHeld: rows?.Held));
        }

        // 5. Build cycle-safe Identity-to-Sensitive-Data Blast-Radius Graph
        var (graph, access) = BlastRadiusGraphBuilder.Build(
            scanId,
            allPrincipals,
            allRepositories,
            allDiscovered,
            preliminaryAssets);

        var finalAssets = preliminaryAssets.Select(a =>
        {
            if (access.ReachabilityOf(a.Id) is { } reach)
            {
                return a with
                {
                    ReachablePrincipalCount = reach.ReachablePrincipalCount,
                    AnonymousReachable = reach.AnonymousReachable,
                    ExternalReachable = reach.ExternalReachable,
                };
            }

            return a;
        }).ToList();

        // 6. Deduplicate findings, preserve prior triage state, and auto-remediate vanished findings!
        var existingFindingsByFp = _store.ListFindings(workspaceId)
            .GroupBy(static f => f.Fingerprint, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);

        var observedSources = observations
            .Where(static o => o.ObservedNow)
            .ToDictionary(static o => o.Source.Id, StringComparer.Ordinal);
        var currentFindingByAsset = new Dictionary<string, FindingRecord>(StringComparer.Ordinal);
        var seenFingerprints = new HashSet<string>(StringComparer.Ordinal);
        var newFindingsCount = 0;
        var resolvedFindingsCount = 0;
        foreach (var id in excludedAssetIds) hiddenByPolicy[id] = "it is in a path the policy skips";
        var alertCandidates = new List<FindingRecord>();

        foreach (var asset in finalAssets)
        {
            var principals = access.ReachabilityOf(asset.Id)?.ReachablePrincipals ?? [];

            var generated = RiskScorer.BuildFindingForAsset(asset, principals, nowIso, policy.Frameworks);
            if (generated is null) continue;
            if (generated.RiskScore < minRiskScore)
            {
                hiddenByPolicy[asset.Id] = $"its risk of {generated.RiskScore} is below the lowest the policy reports ({minRiskScore})";
                continue;
            }

            seenFingerprints.Add(generated.Fingerprint);
            currentFindingByAsset[asset.Id] = generated;

            // Nothing new was learnt about this item, so leave its finding exactly as triaged.
            if (asset.InspectionStatus == InspectionStatuses.CarriedForward &&
                existingFindingsByFp.ContainsKey(generated.Fingerprint))
            {
                continue;
            }

            if (existingFindingsByFp.TryGetValue(generated.Fingerprint, out var prior))
            {
                // Re-open if a previously remediated finding reappeared OR if a time-bound risk acceptance expired!
                var acceptanceExpired = prior.Status == FindingStatuses.AcceptedRisk &&
                                        !string.IsNullOrWhiteSpace(prior.AcceptedUntil) &&
                                        DateTimeOffset.TryParse(prior.AcceptedUntil, out var acceptedUntilDt) &&
                                        acceptedUntilDt <= now;

                // A risk is accepted for the exposure that existed at the time. If access has widened
                // since, the decision no longer covers the situation.
                var widenedExposures = prior.Status == FindingStatuses.AcceptedRisk
                    ? generated.Exposures.Except(prior.Exposures, StringComparer.Ordinal).ToList()
                    : [];

                var preservedStatus = prior.Status is FindingStatuses.Remediated or FindingStatuses.Ignored || acceptanceExpired || widenedExposures.Count > 0
                    ? FindingStatuses.Open
                    : prior.Status;

                var mergedNotes = prior.Notes;
                if (prior.Status == FindingStatuses.Ignored)
                {
                    mergedNotes = AddNote(mergedNotes, $"Reopened {Words.Day(nowIso)}: the policy no longer hides it.");
                }

                if (acceptanceExpired)
                {
                    var expNote = $"Reopened {Words.Day(nowIso)}: the risk was accepted until {Words.Day(prior.AcceptedUntil)}.";
                    mergedNotes = string.IsNullOrWhiteSpace(mergedNotes) ? expNote : $"{mergedNotes}\n{expNote}";
                }

                if (widenedExposures.Count > 0)
                {
                    var widenedNote = $"Reopened {Words.Day(nowIso)}: it is more exposed than when the risk was accepted ({Openings(widenedExposures)}).";
                    mergedNotes = string.IsNullOrWhiteSpace(mergedNotes) ? widenedNote : $"{mergedNotes}\n{widenedNote}";
                    _store.AppendAuditEvent(
                        "finding.acceptance_voided",
                        $"Reopened '{prior.Title}'. It is more exposed than when the risk was accepted ({Openings(widenedExposures)}).",
                        prior.Id,
                        "scanner",
                        workspaceId);
                }

                var preservedAcceptedUntil = preservedStatus == FindingStatuses.AcceptedRisk
                    ? prior.AcceptedUntil
                    : null;

                var merged = generated with
                {
                    Id = prior.Id,
                    Status = preservedStatus,
                    Assignee = prior.Assignee,
                    Notes = mergedNotes,
                    FirstSeenAt = prior.FirstSeenAt,
                    LastSeenAt = nowIso,
                    OccurrenceCount = prior.OccurrenceCount + 1,
                    AcceptedUntil = preservedAcceptedUntil,
                };
                _store.UpsertFinding(merged, workspaceId);

                if (acceptanceExpired)
                {
                    _store.AppendAuditEvent(
                        "finding.acceptance_expired",
                        $"Reopened '{merged.Title}'. The date it was accepted until has passed.",
                        merged.Id,
                        "scanner",
                        workspaceId);
                }

                var escalated = merged.Status is FindingStatuses.Open or FindingStatuses.InReview &&
                                (prior.Status is FindingStatuses.Remediated or FindingStatuses.Ignored ||
                                 acceptanceExpired ||
                                 merged.RiskScore > prior.RiskScore ||
                                 merged.Exposures.Count > prior.Exposures.Count);
                if (escalated) alertCandidates.Add(merged);
            }
            else
            {
                newFindingsCount++;
                _store.UpsertFinding(generated, workspaceId);
                alertCandidates.Add(generated);
            }
        }

        // Close findings that this scan proved are gone. Absence only counts as proof when the source
        // was fully listed, or when the item itself was seen and no longer warrants a finding.
        foreach (var prior in existingFindingsByFp.Values)
        {
            if (seenFingerprints.Contains(prior.Fingerprint)) continue;
            if (prior.Status is not (FindingStatuses.Open or FindingStatuses.InReview)) continue;
            if (!observedSources.TryGetValue(prior.SourceId, out var observation)) continue;

            // Hiding a finding does not fix it, so it must not count or read as fixed.
            var hidden = hiddenByPolicy.GetValueOrDefault(prior.AssetId) ??
                         (prior.DataClasses.Count > 0 && prior.DataClasses.All(disabledRuleSet.Contains) ? "the policy no longer looks for this kind of data" : null);
            if (hidden is not null && !currentFindingByAsset.ContainsKey(prior.AssetId))
            {
                _store.UpsertFinding(prior with
                {
                    Status = FindingStatuses.Ignored,
                    Notes = AddNote(prior.Notes, $"Hidden on scan {scanId} ({nowIso}), because {hidden}."),
                }, workspaceId);
                continue;
            }

            string reason;
            if (currentFindingByAsset.TryGetValue(prior.AssetId, out var replacement))
            {
                reason = $"replaced by {replacement.Id}, because the most sensitive data class in this item changed";
            }
            else if (discoveredIds.Contains(prior.AssetId))
            {
                resolvedFindingsCount++;
                reason = "issue no longer detected";
            }
            else if (observation.Gaps.Any(static g => g.Scope == CoverageScopes.Inventory))
            {
                continue;
            }
            else
            {
                resolvedFindingsCount++;
                reason = "the item is no longer in the source";
            }

            var note = $"Closed by a scan {Words.Day(nowIso)}: {reason}.";
            _store.UpsertFinding(prior with
            {
                Status = FindingStatuses.Remediated,
                Notes = string.IsNullOrWhiteSpace(prior.Notes) ? note : $"{prior.Notes}\n{note}",
                LastSeenAt = nowIso,
            }, workspaceId);
        }

        var allFindings = _store.ListFindings(workspaceId);
        var postureScore = RiskScorer.ComputePostureScore(allFindings, finalAssets.Count);

        sw.Stop();
        var activeFindings = allFindings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();

        var unreadableBySource = finalAssets
            .Where(static a => a.InspectionStatus == InspectionStatuses.Unreadable)
            .GroupBy(static a => a.SourceId, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.Ordinal);
        var outcomes = observations
            .Select(o => o.ToOutcome(unreadableBySource.GetValueOrDefault(o.Source.Id), nowIso))
            .ToList();
        var compliance = ComplianceEvaluator.Evaluate(scanId, allFindings, finalAssets.Count, outcomes, policy.Frameworks);
        var incompleteSources = outcomes.Count(static o => SourceCoverageStatuses.IsUnresolved(o.Status));

        var completedScan = runningScan with
        {
            Status = ScanStatuses.Completed,
            CompletedAt = DateTimeOffset.UtcNow.ToString("O"),
            AssetsScanned = finalAssets.Count - carriedAssetIds.Count,
            SensitiveAssetsFound = finalAssets.Count(static a => a.IsSensitive),
            ShadowAssetsFound = finalAssets.Count(static a => a.IsShadowData),
            ExposedAssetsFound = finalAssets.Count(static a => a.IsExposed),
            FindingsTotal = activeFindings.Count,
            FindingsCritical = activeFindings.Count(static f => f.Severity == Severities.Critical),
            FindingsHigh = activeFindings.Count(static f => f.Severity == Severities.High),
            FindingsMedium = activeFindings.Count(static f => f.Severity == Severities.Medium),
            FindingsLow = activeFindings.Count(static f => f.Severity == Severities.Low),
            PostureScore = postureScore,
            NewFindingsCount = newFindingsCount,
            ResolvedFindingsCount = resolvedFindingsCount,
            CacheHits = cacheHits,
            FreshlyClassified = freshlyClassified,
            DurationMs = sw.ElapsedMilliseconds,
            Warnings = warnings,
            SourceOutcomes = outcomes,
            AssetsUnreadable = unreadableCount,
            AssetsCarriedForward = carriedAssetIds.Count,
            AssetsNotInspected = finalAssets.Count(static a => a.InspectionStatus == InspectionStatuses.NotInspected),
            AssetsPartlyInspected = finalAssets.Count(static a => a.InspectionStatus == InspectionStatuses.PartlyInspected),
        };

        foreach (var observation in observedSources.Values)
        {
            _store.SaveSourceInventory(observation.ToPersistableSnapshot(), workspaceId);
        }

        _store.ReplaceScanAssets(scanId, finalAssets, workspaceId);
        _store.SaveGraph(graph, workspaceId);
        _accessIndexes[workspaceId] = (scanId, access);
        _store.UpsertScan(completedScan, workspaceId);
        _store.AppendAuditEvent(
            "scan.completed",
            $"Checked {Words.Count(completedScan.AssetsScanned, "item")}. {Words.Count(activeFindings.Count, "finding is", "findings are")} open, and the posture score is {postureScore} of 100." +
            (incompleteSources > 0 ? $" {Words.Count(incompleteSources, "source has", "sources have")} not been fully checked." : string.Empty),
            scanId,
            "scanner",
            workspaceId);

        if (suppressedHitsTotal > 0)
        {
            _store.AppendAuditEvent(
                "policy.suppressions_applied",
                $"Ignored {Words.Count(suppressedHitsTotal, "match", "matches")}, as {Words.Count(activeSuppressions.Count, "ignore rule asks", "ignore rules ask")}.",
                scanId,
                "scanner",
                workspaceId);
        }

        var retainCount = Math.Clamp(policy.RetainLastNScans <= 0 ? 50 : policy.RetainLastNScans, 5, 500);
        var prunedScans = _store.PruneOldScans(workspaceId, retainCount);
        if (prunedScans > 0)
        {
            _store.AppendAuditEvent(
                "retention.pruned",
                $"Removed {Words.Count(prunedScans, "old scan")}. The policy keeps the last {retainCount}.",
                workspaceId,
                "scanner",
                workspaceId);
        }

        if (!string.IsNullOrWhiteSpace(policy.AlertWebhookUrl))
        {
            var minRank = Severities.Rank(policy.AlertMinSeverity);
            if (minRank <= 0) minRank = Severities.Rank(Severities.High);

            var triggering = alertCandidates
                .Where(f => Severities.Rank(f.Severity) >= minRank)
                .ToList();

            var driftCount = policy.AlertOnExposureDrift ? GetScanDiff(scanId, workspaceId)?.ExposureChangeCount ?? 0 : 0;
            var problems = NewSourceProblems(completedScan, workspaceId);
            if (triggering.Count > 0 || driftCount > 0 || problems.Count > 0)
            {
                var alertPayload = WebhookAlertDispatcher.BuildScanAlertPayload(workspaceId, completedScan, triggering, driftCount, problems);
                var dispatch = await WebhookAlertDispatcher.DispatchAsync(policy, alertPayload, _httpHandler, cancellationToken);
                _store.AppendAuditEvent(
                    dispatch.Delivered ? "webhook.delivered" : "webhook.failed",
                    $"{dispatch.Message} It was about {Words.Join([.. About(alertPayload)])}.",
                    scanId,
                    "scanner",
                    workspaceId);
            }
        }

        return new ScanExecutionResult(completedScan, finalAssets, allFindings, graph, compliance);
    }

    /// <summary>Sources this scan could not fully check that the scan before could. One that stays broken is not raised every night.</summary>
    private List<string> NewSourceProblems(ScanRecord scan, string workspaceId)
    {
        var before = _store.ListScans(workspaceId, 50).FirstOrDefault(s => s.Status == ScanStatuses.Completed && s.Id != scan.Id);
        var known = (before?.SourceOutcomes ?? []).Where(static o => SourceCoverageStatuses.IsUnresolved(o.Status)).Select(static o => o.SourceId).ToHashSet(StringComparer.Ordinal);
        return (scan.SourceOutcomes ?? [])
            .Where(o => o.Targeted && SourceCoverageStatuses.IsUnresolved(o.Status) && !known.Contains(o.SourceId))
            .Select(static o => $"{o.SourceName} could not be fully checked. {o.ErrorMessage ?? o.Gaps.FirstOrDefault()?.Detail}".TrimEnd())
            .ToList();
    }

    private static IEnumerable<string> About(WebhookAlertPayload alert)
    {
        if (alert.TriggeringFindingsCount > 0) yield return Words.Count(alert.TriggeringFindingsCount, "finding");
        if (alert.Problems.Count > 0) yield return $"{Words.Count(alert.Problems.Count, "source")} that could not be fully checked";
        if (alert.ExposureDriftCount > 0) yield return $"a change in who can reach {Words.Count(alert.ExposureDriftCount, "item")}";
    }

    /// <summary>Scans run at night with nobody watching, so somebody has to be told when one fails.</summary>
    private async Task AlertThatScanFailedAsync(ScanRecord scan, string reason, string workspaceId)
    {
        var policy = _store.GetPolicy(workspaceId);
        if (string.IsNullOrWhiteSpace(policy.AlertWebhookUrl)) return;
        var alert = WebhookAlertDispatcher.BuildFailureAlertPayload(workspaceId, scan, reason, GetLatestScan(workspaceId)?.PostureScore ?? 0);
        var sent = await WebhookAlertDispatcher.DispatchAsync(policy, alert, _httpHandler);
        _store.AppendAuditEvent(sent.Delivered ? "webhook.delivered" : "webhook.failed", $"{sent.Message} It was about a scan that failed.", scan.Id, "scanner", workspaceId);
    }

    // ─── Workspace Policy, Presets, Scan Diff & Remediation Playbooks ──────

    private static readonly string[] SovereignAustralianRegions =
    [
        "ap-southeast-2",
        "ap-southeast-4",
        "australiaeast",
        "australiacentral",
        "australiacentral2",
        "australia-southeast1",
        "australia-southeast2",
        "sovereign-onprem",
    ];

    public static PolicyPresetsResponse GetPolicyPresets()
    {
        var presets = new List<PolicyPresetDefinition>
        {
            new(
                Id: "au-federal-pspf-protected",
                Name: "Australian Government (PSPF)",
                Sector: "Federal and state government",
                Description: "For entities that follow the PSPF. Fix critical findings in 3 days and high in 7. Data counts as old after 90 days.",
                TargetFrameworks: ["PSPF", "ASD_ISM", "PRIVACY_ACT_1988", "ESSENTIAL_EIGHT"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**", "**/dist/**"],
                    StaleThresholdDays: 90,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.High,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 50,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 3, HighDays: 7, MediumDays: 30, LowDays: 60),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "apra-cps234-financial",
                Name: "Banking, insurance and superannuation (CPS 234)",
                Sector: "Banking, insurance and superannuation",
                Description: "For entities that APRA regulates. Fix critical findings in 5 days and high in 14. Data counts as old after 120 days.",
                TargetFrameworks: ["APRA_CPS_234", "PRIVACY_ACT_1988", "ESSENTIAL_EIGHT", "ASD_ISM"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**", "**/fixtures/synthetic/**"],
                    StaleThresholdDays: 120,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.High,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 60,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 5, HighDays: 14, MediumDays: 30, LowDays: 60),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "soci-critical-infra",
                Name: "Critical infrastructure (SOCI Act)",
                Sector: "Energy, telecommunications, defence industry and transport",
                Description: "For entities that need a risk management program. Fix critical findings in 3 days and high in 10. Data counts as old after 90 days.",
                TargetFrameworks: ["SOCI_CIRMP", "ASD_ISM", "ESSENTIAL_EIGHT", "PRIVACY_ACT_1988"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**", "**/vendor/**"],
                    StaleThresholdDays: 90,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.High,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 60,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 3, HighDays: 10, MediumDays: 30, LowDays: 60),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "au-healthcare-myhealthrecord",
                Name: "Health and NDIS providers",
                Sector: "Health, aged care and the NDIS",
                Description: "For holders of health records, healthcare identifiers and NDIS participant records. Fix critical findings in 3 days and high in 7.",
                TargetFrameworks: ["HEALTH_RECORDS_AU", "PRIVACY_ACT_1988", "ASD_ISM", "ESSENTIAL_EIGHT", "STATE_CYBER_AU"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**"],
                    StaleThresholdDays: 90,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.Medium,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 40,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 3, HighDays: 7, MediumDays: 21, LowDays: 45),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "au-defence-disp",
                Name: "Defence industry (DISP)",
                Sector: "Suppliers to Defence",
                Description: "For members of the Defence Industry Security Program. Fix critical findings in 2 days and high in 7. Data counts as old after 60 days.",
                TargetFrameworks: ["DEFENCE_DISP", "PSPF", "ASD_ISM", "ESSENTIAL_EIGHT"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**"],
                    StaleThresholdDays: 60,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.Medium,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 90,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 2, HighDays: 7, MediumDays: 14, LowDays: 30),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "au-cdr-open-banking",
                Name: "Consumer Data Right recipients",
                Sector: "Data recipients and holders under the Consumer Data Right",
                Description: "For accredited data recipients. Fix critical findings in 3 days and high in 7. Data counts as old after 60 days.",
                TargetFrameworks: ["CDR_OPEN_BANKING", "PRIVACY_ACT_1988", "ASD_ISM", "ESSENTIAL_EIGHT"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**"],
                    StaleThresholdDays: 60,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.High,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 90,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 3, HighDays: 7, MediumDays: 14, LowDays: 30),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "au-apra-cps230",
                Name: "Operational risk (CPS 230 and CPS 234)",
                Sector: "Banking, superannuation and insurance that APRA regulates",
                Description: "For entities that APRA regulates, covering operational risk as well as information security. Fix critical findings in 3 days and high in 7.",
                TargetFrameworks: ["APRA_CPS_230", "APRA_CPS_234", "PRIVACY_ACT_1988", "ASD_ISM"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**"],
                    StaleThresholdDays: 60,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.High,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 90,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 3, HighDays: 7, MediumDays: 14, LowDays: 30),
                    AllowedRegions: SovereignAustralianRegions)),
            new(
                Id: "au-digital-id",
                Name: "Accredited Digital ID services",
                Sector: "Identity providers and services that rely on them",
                Description: "For entities accredited under the Digital ID Act 2024. Fix critical findings in 2 days and high in 7. Data counts as old after 60 days.",
                TargetFrameworks: ["DIGITAL_ID", "PRIVACY_ACT_1988", "PSPF", "ASD_ISM", "ESSENTIAL_EIGHT"],
                PolicyTemplate: new WorkspaceScanPolicy(
                    CustomRules: [],
                    DisabledRuleIds: [],
                    ExcludePathPatterns: ["**/node_modules/**", "**/.git/**"],
                    StaleThresholdDays: 60,
                    MinFindingRiskScore: 0,
                    AlertMinSeverity: Severities.High,
                    AlertOnExposureDrift: true,
                    RetainLastNScans: 90,
                    SlaPolicy: new FindingSlaPolicy(CriticalDays: 2, HighDays: 7, MediumDays: 14, LowDays: 30),
                    AllowedRegions: SovereignAustralianRegions)),
        };

        return new PolicyPresetsResponse("riffle.policy-presets.v1", presets);
    }

    public ApplyPolicyPresetResponse ApplyPolicyPreset(
        ApplyPolicyPresetRequest request,
        string workspaceId = "default",
        string actor = "operator")
    {
        if (string.IsNullOrWhiteSpace(request.PresetId))
        {
            throw new ArgumentException("Say which preset to apply, in 'presetId'.");
        }

        var preset = GetPolicyPresets().Presets.FirstOrDefault(
            p => p.Id.Equals(request.PresetId.Trim(), StringComparison.OrdinalIgnoreCase));
        if (preset is null)
        {
            throw new ArgumentException($"There is no preset '{request.PresetId}'. GET /api/v1/policy/presets lists them.");
        }

        var current = GetPolicy(workspaceId);
        var tpl = preset.PolicyTemplate;

        var mergedExclusions = current.ExcludePathPatterns
            .Concat(tpl.ExcludePathPatterns)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Anything a preset says nothing about, such as when to scan, stays as it is.
        var merged = current with
        {
            CustomRules = request.PreserveExistingCustomRules ? current.CustomRules : tpl.CustomRules,
            DisabledRuleIds = tpl.DisabledRuleIds,
            ExcludePathPatterns = mergedExclusions,
            StaleThresholdDays = tpl.StaleThresholdDays,
            MinFindingRiskScore = tpl.MinFindingRiskScore,
            AlertWebhookUrl = request.PreserveWebhookSettings ? current.AlertWebhookUrl : tpl.AlertWebhookUrl,
            AlertMinSeverity = request.PreserveWebhookSettings && !string.IsNullOrWhiteSpace(current.AlertWebhookUrl) ? current.AlertMinSeverity : tpl.AlertMinSeverity,
            AlertOnExposureDrift = tpl.AlertOnExposureDrift,
            AlertSecretEnvVar = request.PreserveWebhookSettings ? current.AlertSecretEnvVar : tpl.AlertSecretEnvVar,
            RetainLastNScans = tpl.RetainLastNScans,
            Suppressions = request.PreserveExistingSuppressions ? current.Suppressions : [],
            SlaPolicy = tpl.SlaPolicy,
            AllowedRegions = tpl.AllowedRegions,
            Frameworks = preset.TargetFrameworks,
        };

        var saved = SavePolicy(merged, workspaceId, actor);
        RecordAuditEvent(
            "policy.preset_applied",
            $"Applied the preset '{preset.Name}'.",
            preset.Id,
            actor,
            workspaceId);

        return new ApplyPolicyPresetResponse(workspaceId, preset.Id, preset.Name, saved);
    }

    public WorkspaceScanPolicy GetPolicy(string workspaceId = "default") =>
        _store.GetPolicy(workspaceId);

    public WorkspaceScanPolicy SavePolicy(WorkspaceScanPolicy incoming, string workspaceId = "default", string actor = "operator")
    {
        var policy = PolicyCheck.Tidy(incoming);
        var before = _store.GetPolicy(workspaceId);
        _store.SavePolicy(policy, workspaceId);
        _store.AppendAuditEvent(
            "policy.updated",
            ChangeNotes.Policy(before, policy),
            workspaceId,
            actor,
            workspaceId);
        return policy;
    }

    /// <summary>Works out what a policy would change, without saving it.</summary>
    public PolicyDryRunResult SimulatePolicyDryRun(WorkspaceScanPolicy candidate, string workspaceId = "default")
    {
        var scan = GetLatestScan(workspaceId);
        return PolicyPreview.Run(
            workspaceId,
            scan?.Id,
            PolicyCheck.Tidy(candidate),
            _store.GetPolicy(workspaceId),
            scan is null ? [] : _store.ListAssets(workspaceId, scan.Id),
            _store.ListFindings(workspaceId),
            DateTimeOffset.UtcNow);
    }

    public async Task<WebhookDispatchResult> TestAlertWebhookAsync(
        string workspaceId = "default",
        string actor = "operator",
        CancellationToken cancellationToken = default)
    {
        var policy = _store.GetPolicy(workspaceId);
        var dash = GetDashboardSummary(workspaceId);
        var payload = WebhookAlertDispatcher.BuildTestAlertPayload(workspaceId, dash.PostureScore);
        var result = await WebhookAlertDispatcher.DispatchAsync(policy, payload, _httpHandler, cancellationToken);
        _store.AppendAuditEvent(
            result.Delivered ? "webhook.tested" : "webhook.failed",
            result.Message,
            workspaceId,
            actor,
            workspaceId);
        return result;
    }

    /// <summary>
    /// The newest entries, optionally of one kind such as "scan". The total always counts the whole
    /// log, so a page of it is never mistaken for all of it.
    /// </summary>
    public AuditLogResponse GetAuditLog(string workspaceId = "default", int limit = 100, string? kind = null)
    {
        var events = _store.ListAuditEvents(workspaceId, limit, kind);
        return new AuditLogResponse(workspaceId, _store.VerifyAuditChain(workspaceId), _store.CountAuditEvents(workspaceId), events, _store.CountAuditEvents(workspaceId, kind));
    }

    public AuditLogEntry RecordAuditEvent(
        string action,
        string summary,
        string? targetId = null,
        string actor = "operator",
        string workspaceId = "default") =>
        _store.AppendAuditEvent(action, summary, targetId, actor, workspaceId);

    public RemediationPlaybook? GetRemediationPlaybook(string findingId, string workspaceId = "default")
    {
        var finding = _store.GetFinding(findingId, workspaceId);
        return finding is null ? null : RemediationPlaybookBuilder.Build(finding);
    }

    public FindingHistoryResponse? GetFindingHistory(string findingId, string workspaceId = "default")
    {
        var finding = _store.GetFinding(findingId, workspaceId);
        if (finding is null) return null;

        var events = _store.ListAuditEvents(workspaceId, 500, targetId: findingId);

        return new FindingHistoryResponse(findingId, workspaceId, events.Count, events);
    }

    public static FindingSlaSummary ComputeSlaSummary(
        IReadOnlyList<FindingRecord> findings,
        WorkspaceScanPolicy policy,
        DateTimeOffset? nowOverride = null)
    {
        var sla = policy.SlaPolicy ?? FindingSlaPolicy.Default();
        var now = nowOverride ?? DateTimeOffset.UtcNow;
        var breached = 0;
        var dueSoon = 0;
        var onTrack = 0;
        var breachedCritical = 0;
        var breachedHigh = 0;
        var oldestOpenDays = 0;

        foreach (var f in findings)
        {
            if (f.Status is not (FindingStatuses.Open or FindingStatuses.InReview)) continue;
            var firstSeen = DateTimeOffset.TryParse(f.FirstSeenAt, out var parsed) ? parsed : now;
            var ageDays = Math.Max(0, (int)Math.Floor((now - firstSeen).TotalDays));
            if (ageDays > oldestOpenDays) oldestOpenDays = ageDays;

            var targetDays = f.Severity switch
            {
                Severities.Critical => Math.Max(1, sla.CriticalDays),
                Severities.High => Math.Max(1, sla.HighDays),
                Severities.Medium => Math.Max(1, sla.MediumDays),
                _ => Math.Max(1, sla.LowDays),
            };

            if (ageDays > targetDays)
            {
                breached++;
                if (f.Severity == Severities.Critical) breachedCritical++;
                else if (f.Severity == Severities.High) breachedHigh++;
            }
            else if (targetDays - ageDays <= FindingSlaPolicy.DueSoonDays)
            {
                dueSoon++;
            }
            else
            {
                onTrack++;
            }
        }

        return new FindingSlaSummary(breached, dueSoon, onTrack, breachedCritical, breachedHigh, oldestOpenDays, sla);
    }

    public FindingSlaEscalationDigestResponse GetSlaEscalationDigest(
        string workspaceId = "default",
        int dueWithinDays = FindingSlaPolicy.DueSoonDays,
        string? connectorFilter = null,
        DateTimeOffset? nowOverride = null)
    {
        var policy = _store.GetPolicy(workspaceId);
        var sla = policy.SlaPolicy ?? FindingSlaPolicy.Default();
        var now = nowOverride ?? DateTimeOffset.UtcNow;
        var windowDays = Math.Clamp(dueWithinDays, 1, 30);

        IEnumerable<FindingRecord> query = _store.ListFindings(workspaceId)
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview);
        if (!string.IsNullOrWhiteSpace(connectorFilter))
        {
            var normConn = connectorFilter.Trim();
            query = query.Where(f => f.ConnectorType.Equals(normConn, StringComparison.OrdinalIgnoreCase));
        }

        var active = query.ToList();
        var breachedList = new List<FindingSlaEscalationItem>();
        var dueSoonList = new List<FindingSlaEscalationItem>();

        foreach (var f in active)
        {
            var firstSeen = DateTimeOffset.TryParse(f.FirstSeenAt, out var parsed) ? parsed : now;
            var ageDays = Math.Max(0, (int)Math.Floor((now - firstSeen).TotalDays));
            var targetDays = f.Severity switch
            {
                Severities.Critical => Math.Max(1, sla.CriticalDays),
                Severities.High => Math.Max(1, sla.HighDays),
                Severities.Medium => Math.Max(1, sla.MediumDays),
                _ => Math.Max(1, sla.LowDays),
            };

            var dueDate = firstSeen.AddDays(targetDays).UtcDateTime.ToString("yyyy-MM-dd");
            if (ageDays > targetDays)
            {
                var overdue = ageDays - targetDays;
                var tier = f.Severity == Severities.Critical || overdue >= 14 ? "executive" : "manager";
                breachedList.Add(new FindingSlaEscalationItem(
                    FindingId: f.Id,
                    Title: f.Title,
                    Severity: f.Severity,
                    RiskScore: f.RiskScore,
                    Status: f.Status,
                    ConnectorType: f.ConnectorType,
                    RepositoryName: f.RepositoryName,
                    AssetPath: f.AssetPath,
                    Assignee: f.Assignee,
                    FirstSeenAt: f.FirstSeenAt,
                    DueDate: dueDate,
                    TargetDays: targetDays,
                    AgeDays: ageDays,
                    DaysOverdue: overdue,
                    DaysRemaining: 0,
                    SlaState: "breached",
                    EscalationTier: tier));
            }
            else
            {
                var remaining = targetDays - ageDays;
                if (remaining <= Math.Max(windowDays, Math.Max(1, targetDays / 5)))
                {
                    dueSoonList.Add(new FindingSlaEscalationItem(
                        FindingId: f.Id,
                        Title: f.Title,
                        Severity: f.Severity,
                        RiskScore: f.RiskScore,
                        Status: f.Status,
                        ConnectorType: f.ConnectorType,
                        RepositoryName: f.RepositoryName,
                        AssetPath: f.AssetPath,
                        Assignee: f.Assignee,
                        FirstSeenAt: f.FirstSeenAt,
                        DueDate: dueDate,
                        TargetDays: targetDays,
                        AgeDays: ageDays,
                        DaysOverdue: 0,
                        DaysRemaining: remaining,
                        SlaState: "due-soon",
                        EscalationTier: "upcoming"));
                }
            }
        }

        var orderedBreached = breachedList
            .OrderByDescending(static b => b.EscalationTier == "executive")
            .ThenByDescending(static b => b.DaysOverdue)
            .ThenByDescending(static b => Severities.Rank(b.Severity))
            .ThenByDescending(static b => b.RiskScore)
            .ToList();

        var orderedDueSoon = dueSoonList
            .OrderBy(static d => d.DaysRemaining)
            .ThenByDescending(static d => Severities.Rank(d.Severity))
            .ThenByDescending(static d => d.RiskScore)
            .ToList();

        return new FindingSlaEscalationDigestResponse(
            SchemaVersion: "riffle.sla-escalation-digest.v1",
            WorkspaceId: workspaceId,
            GeneratedAt: now.ToString("O"),
            Policy: sla,
            TotalActiveFindings: active.Count,
            BreachedCount: orderedBreached.Count,
            DueSoonCount: orderedDueSoon.Count,
            ExecutiveEscalationsCount: orderedBreached.Count(static b => b.EscalationTier == "executive"),
            BreachedFindings: orderedBreached,
            DueSoonFindings: orderedDueSoon);
    }

    public ScanDiffReport? GetScanDiff(string scanId, string workspaceId = "default", string? againstScanId = null)
    {
        var scans = _store.ListScans(workspaceId, 50)
            .Where(static s => s.Status == "completed")
            .ToList();

        var idx = scans.FindIndex(s => s.Id.Equals(scanId, StringComparison.Ordinal));
        if (idx < 0) return null;

        var currentScan = scans[idx];
        ScanRecord? previousScan;
        if (!string.IsNullOrWhiteSpace(againstScanId))
        {
            previousScan = scans.FirstOrDefault(s => s.Id.Equals(againstScanId.Trim(), StringComparison.Ordinal));
        }
        else
        {
            previousScan = idx + 1 < scans.Count ? scans[idx + 1] : null;
        }

        var currentAssets = _store.ListAssets(workspaceId, currentScan.Id);
        var previousAssets = previousScan is not null
            ? _store.ListAssets(workspaceId, previousScan.Id)
            : [];

        var currentSensById = currentAssets.Where(static a => a.IsSensitive).ToDictionary(static a => a.Id, StringComparer.Ordinal);
        var prevSensById = previousAssets.Where(static a => a.IsSensitive).ToDictionary(static a => a.Id, StringComparer.Ordinal);
        var prevAllById = previousAssets.ToDictionary(static a => a.Id, StringComparer.Ordinal);

        static ScanDiffAssetRef ToRef(ScannedAssetRecord a) => new(
            a.Id,
            a.Name,
            a.RepositoryName,
            a.ConnectorType,
            a.RiskScore,
            a.Exposures.Select(static e => e.Type).ToList(),
            a.Classification.UniqueRuleIds);

        var newSensitive = currentSensById.Values
            .Where(a => !prevSensById.ContainsKey(a.Id))
            .OrderByDescending(static a => a.RiskScore)
            .Select(ToRef)
            .ToList();

        var removedSensitive = prevSensById.Values
            .Where(a => !currentSensById.ContainsKey(a.Id))
            .OrderByDescending(static a => a.RiskScore)
            .Select(ToRef)
            .ToList();

        var exposureChanges = new List<ScanExposureDriftItem>();
        foreach (var curr in currentAssets)
        {
            if (!prevAllById.TryGetValue(curr.Id, out var prev)) continue;
            var currExp = curr.Exposures.Select(static e => e.Type).ToHashSet(StringComparer.Ordinal);
            var prevExp = prev.Exposures.Select(static e => e.Type).ToHashSet(StringComparer.Ordinal);

            var added = currExp.Except(prevExp, StringComparer.Ordinal).OrderBy(static x => x, StringComparer.Ordinal).ToList();
            var removed = prevExp.Except(currExp, StringComparer.Ordinal).OrderBy(static x => x, StringComparer.Ordinal).ToList();

            if (added.Count > 0 || removed.Count > 0)
            {
                exposureChanges.Add(new ScanExposureDriftItem(
                    curr.Id,
                    curr.Name,
                    curr.RepositoryName,
                    added,
                    removed,
                    prev.RiskScore,
                    curr.RiskScore));
            }
        }

        return new ScanDiffReport(
            CurrentScanId: currentScan.Id,
            PreviousScanId: previousScan?.Id,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            CurrentPostureScore: currentScan.PostureScore,
            PreviousPostureScore: previousScan?.PostureScore,
            PostureScoreDelta: previousScan is not null ? currentScan.PostureScore - previousScan.PostureScore : 0,
            NewSensitiveCount: newSensitive.Count,
            RemovedSensitiveCount: removedSensitive.Count,
            ExposureChangeCount: exposureChanges.Count,
            NewSensitiveAssets: newSensitive,
            RemovedSensitiveAssets: removedSensitive,
            ExposureChanges: exposureChanges.OrderByDescending(static c => c.CurrentRiskScore).ToList());
    }

    /// <summary>
    /// Combines what several sources know about one identity. A group may be fully expanded by one
    /// source and only named by another.
    /// </summary>
    private static PrincipalRecord MergePrincipals(PrincipalRecord a, PrincipalRecord b)
    {
        var (fuller, other) = (b.MemberIds?.Count ?? 0) > (a.MemberIds?.Count ?? 0) ? (b, a) : (a, b);
        var named = fuller.NameUnresolved ? other : fuller;
        return fuller with
        {
            DisplayName = named.DisplayName,
            Type = named.Type,
            NameUnresolved = named.NameUnresolved,
            Email = fuller.Email ?? other.Email,
            External = fuller.External || other.External,
            BroadScope = fuller.BroadScope || other.BroadScope,
            MemberIds = fuller.MemberIds is null && other.MemberIds is null
                ? null
                : (fuller.MemberIds ?? []).Union(other.MemberIds ?? [], StringComparer.Ordinal).ToList(),
            MemberCount = fuller.MemberCount is null && other.MemberCount is null ? null : Math.Max(fuller.MemberCount ?? 0, other.MemberCount ?? 0),
        };
    }

    private static string AddNote(string? notes, string note) => string.IsNullOrWhiteSpace(notes) ? note : $"{notes}\n{note}";

    private readonly struct Completion(Action onDispose) : IDisposable
    {
        public void Dispose() => onDispose();
    }

    /// <summary>What a policy finds in one file, the same as a scan with that policy would.</summary>
    /// <param name="ranged">The whole file, when it is too large for all of it to be in <paramref name="content"/>.</param>
    public static ClassificationResult Classify(ReadOnlyMemory<byte> content, string name, WorkspaceScanPolicy policy, int maxBytes = DocumentExtractor.DefaultMaxBytes, RangedFile? ranged = null, FileParts? parts = null, IPictureReader? pictures = null)
    {
        var result = AustralianClassifierEngine.ClassifyBuffer(content, name, options: new ClassifyOptions(
            MaxBytes: maxBytes, CustomRules: policy.CustomRules, PurviewLabelPspfMap: policy.PurviewLabelPspfMap, Parts: parts, Ranged: ranged, Pictures: pictures));
        return policy.DisabledRuleIds.Count == 0 ? result : PolicyFilters.WithoutDataKinds(result, new HashSet<string>(policy.DisabledRuleIds, StringComparer.Ordinal));
    }

    private static string? DescribeInspection(DiscoveredAsset asset, ClassificationResult classification) =>
        !DocumentExtractor.CouldInspect(classification.FormatInspected) ? InspectionStatuses.NotInspected
        : classification.Truncated || asset.Metadata?.ContainsKey(DiscoveredAsset.SampledKey) == true ? InspectionStatuses.PartlyInspected
        : null;

    /// <summary>
    /// About how much memory it takes to read and check an item. Text grows to many times its size while it is
    /// taken apart, and a packed file by more. One that does not say how large it is counts as middling.
    /// </summary>
    internal static long MemoryFor(DiscoveredAsset asset, int maxSampleBytes)
    {
        const long Middling = 1024 * 1024;
        const long MostForOne = 256 * 1024 * 1024;
        if (MediaFiles.KindOf(asset.Name) is not null) return Middling;
        var limit = DocumentExtractor.SampleBytesFor(asset.Name, maxSampleBytes, asset.MimeType);
        var isPacked = limit > maxSampleBytes;

        // Files that are kept in a table come packed, and nothing says how large they are.
        var read = Math.Min(asset.SizeBytes > 0 ? asset.SizeBytes : isPacked && asset.MimeType == "application/zip" ? limit : Middling, limit);

        // The rows of a workbook are packed much more tightly than the text of a document.
        var isWorkbook = Path.GetExtension(asset.Name).StartsWith(".xls", StringComparison.OrdinalIgnoreCase);
        return Math.Min(MostForOne, read * (isWorkbook ? 40 : isPacked ? 14 : 30));
    }

    private static ClassificationResult UnreadClassification(DiscoveredAsset asset) =>
        new("unread", 0, 0, false, [], [], [], null, new PspfMarkingSummary(null, 0, [], [], []), [$"'{asset.Name}' has not been read yet."]);

    // ─── Triage & Queries ────────────────────────────────────────────────────

    /// <summary>
    /// Changes a finding. A field left null keeps its value, and an empty string clears it.
    /// </summary>
    public FindingRecord? UpdateFinding(string id, UpdateFindingRequest patch, string workspaceId = "default", string actor = "operator")
    {
        var existing = _store.GetFinding(id, workspaceId);
        if (existing is null) return null;

        if (patch.Status is not null && !FindingStatuses.IsValid(patch.Status))
        {
            throw new ArgumentException($"'{patch.Status}' is not a status. Use open, in_review, accepted_risk, remediated or false_positive.");
        }

        var status = patch.Status ?? existing.Status;
        var notes = patch.Notes is null ? existing.Notes : TextOrNull(patch.Notes);
        var acceptanceTouched = patch.Status is not null || patch.Notes is not null || patch.AcceptedUntil is not null;
        var updated = existing with
        {
            Status = status,
            Assignee = patch.Assignee is null ? existing.Assignee : TextOrNull(patch.Assignee),
            Notes = notes,
            AcceptedUntil = status != FindingStatuses.AcceptedRisk ? null
                : acceptanceTouched ? RequireAcceptance(patch.AcceptedUntil ?? existing.AcceptedUntil, notes)
                : existing.AcceptedUntil,
        };

        _store.UpsertFinding(updated, workspaceId);
        _store.AppendAuditEvent("finding.triaged", DescribeChange(existing, updated), updated.Id, actor, workspaceId);
        return updated;
    }

    /// <summary>
    /// Accepting a risk leaves real data exposed, so it needs a reason that can be read later and a
    /// day it will be looked at again.
    /// </summary>
    private static string RequireAcceptance(string? acceptedUntil, string? reason)
    {
        if (string.IsNullOrWhiteSpace(acceptedUntil) || string.IsNullOrWhiteSpace(reason))
        {
            throw new ArgumentException("To accept a risk, give a reason in 'notes' and an end date in 'acceptedUntil'.");
        }

        if (!DateTimeOffset.TryParse(acceptedUntil, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var until))
        {
            throw new ArgumentException($"'{acceptedUntil}' is not a date Riffle can read. Use one like 2027-06-30.");
        }

        if (until <= DateTimeOffset.UtcNow)
        {
            throw new ArgumentException("The date to accept a risk until must be in the future.");
        }

        return until.ToUniversalTime().ToString("O");
    }

    private static string Openings(IEnumerable<string> exposures) => Names.Join(exposures.Select(Names.Exposure));

    private static string? TextOrNull(string value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string DescribeChange(FindingRecord before, FindingRecord after)
    {
        var changes = new List<string>();
        if (before.Status != after.Status) changes.Add($"status from {Words.Sentence(before.Status).ToLowerInvariant()} to {Words.Sentence(after.Status).ToLowerInvariant()}");
        if (before.AcceptedUntil != after.AcceptedUntil && after.AcceptedUntil is not null) changes.Add($"accepted until {Words.Day(after.AcceptedUntil)}");
        if (before.Assignee != after.Assignee) changes.Add($"assigned to {after.Assignee ?? "nobody"}");
        if (before.Notes != after.Notes) changes.Add(after.Notes is null ? "notes cleared" : "notes edited");
        return changes.Count == 0
            ? $"Saved '{after.Title}' with no changes."
            : $"Changed '{after.Title}': {string.Join(", ", changes)}.";
    }

    /// <summary>
    /// Promotes a verified finding directly into a time-bound workspace SuppressionRule,
    /// hides the finding until it ends, and records an ISM-1815 audit entry.
    /// </summary>
    public SuppressFindingResponse? SuppressFinding(
        string id,
        SuppressFindingRequest request,
        string workspaceId = "default",
        string actor = "operator")
    {
        var existing = _store.GetFinding(id, workspaceId);
        if (existing is null) return null;

        if (string.IsNullOrWhiteSpace(request.Reason))
        {
            throw new ArgumentException("Give a reason to ignore it.");
        }

        if (string.IsNullOrWhiteSpace(request.ExpiresAt) || !DateTimeOffset.TryParse(request.ExpiresAt, out var parsedExpiry))
        {
            throw new ArgumentException("Give the date to ignore it until in 'expiresAt', like 2027-06-30.");
        }

        var expiryUtc = parsedExpiry.ToUniversalTime();
        if (expiryUtc <= DateTimeOffset.UtcNow)
        {
            throw new ArgumentException("The date to ignore it until must be in the future.");
        }

        // Without a pattern, only this item is ignored. The same path can exist in other sources.
        var assetId = string.IsNullOrWhiteSpace(request.PathPattern) ? existing.AssetId : null;
        var pathPattern = assetId is null ? request.PathPattern!.Trim() : existing.AssetPath;
        var ruleScope = string.IsNullOrWhiteSpace(request.RuleId) ? null : request.RuleId.Trim();
        var cleanReason = request.Reason.Trim();
        if (cleanReason.Length > 240) cleanReason = cleanReason[..240];

        var ruleIdKey = $"sup-{SecurityHelpers.Sha256Hex($"{workspaceId}|{existing.Id}|{pathPattern}|{ruleScope ?? "*"}|{expiryUtc:O}")[..10]}";
        var newRule = new SuppressionRule(
            Id: ruleIdKey,
            PathPattern: pathPattern,
            RuleId: ruleScope,
            Reason: cleanReason,
            CreatedBy: actor,
            ExpiresAt: expiryUtc.ToString("O"),
            AssetId: assetId);

        var policy = _store.GetPolicy(workspaceId);
        var nextSuppressions = (policy.Suppressions ?? [])
            .Where(r => !r.Id.Equals(ruleIdKey, StringComparison.Ordinal))
            .Append(newRule)
            .ToList();
        var savedPolicy = SavePolicy(policy with { Suppressions = nextSuppressions }, workspaceId, actor);

        // A rule for one kind of data leaves the finding open if the file holds others.
        var nothingLeft = ruleScope is null || existing.DataClasses.All(c => c.Equals(ruleScope, StringComparison.OrdinalIgnoreCase));
        var updatedFinding = existing with
        {
            Status = nothingLeft ? FindingStatuses.Ignored : existing.Status,
            Notes = AddNote(existing.Notes, $"Ignored until {expiryUtc:yyyy-MM-dd} by rule {newRule.Id} ({(newRule.RuleId is null ? "all data" : ClassifierRuleIds.Label(newRule.RuleId))}): {newRule.Reason}"),
            AcceptedUntil = nothingLeft ? null : existing.AcceptedUntil,
        };
        _store.UpsertFinding(updatedFinding, workspaceId);

        _store.AppendAuditEvent(
            "policy.suppression_created_from_finding",
            $"Ignored '{existing.Title}': {ChangeNotes.Rule(newRule)}.",
            existing.Id,
            actor,
            workspaceId);

        return new SuppressFindingResponse(updatedFinding, newRule, savedPolicy.Suppressions?.Count ?? 0);
    }

    /// <summary>One page of the findings that match.</summary>
    public FindingsListResponse SearchFindings(FindingQuery query, string workspaceId = "default")
    {
        var all = _store.ListFindings(workspaceId);
        var found = ResultSearch.Match(all, query, _store.GetPolicy(workspaceId).SlaPolicy ?? FindingSlaPolicy.Default(), DateTimeOffset.UtcNow);
        var page = found.Skip(query.Offset).Take(query.Limit).ToList();
        return new FindingsListResponse(
            page, found.Count, query.Offset, query.Limit, all.Count, all.Count(ResultSearch.IsActive),
            ResultSearch.ConnectorTypes(all.Select(static f => f.ConnectorType)), Unconfirmed(page.Select(static f => f.AssetId), workspaceId));
    }

    /// <summary>The ID of every finding that matches, for a change to all of them.</summary>
    public FindingIdsResponse MatchingFindingIds(FindingQuery query, string workspaceId = "default") =>
        new(ResultSearch.Match(_store.ListFindings(workspaceId), query, _store.GetPolicy(workspaceId).SlaPolicy ?? FindingSlaPolicy.Default(), DateTimeOffset.UtcNow).Select(static f => f.Id).ToList());

    public FindingDetailResponse? GetFindingDetail(string id, string workspaceId = "default") =>
        _store.GetFinding(id, workspaceId) is { } finding ? new FindingDetailResponse(finding, Unconfirmed([finding.AssetId], workspaceId).FirstOrDefault()) : null;

    /// <summary>One page of the items that match, from the latest scan.</summary>
    public AssetsListResponse SearchAssets(AssetQuery query, string workspaceId = "default")
    {
        var all = _store.ListAssets(workspaceId);
        var found = ResultSearch.Match(all, query);
        return new AssetsListResponse(
            found.Skip(query.Offset).Take(query.Limit).ToList(), found.Count, query.Offset, query.Limit, all.Count, ResultSearch.ConnectorTypes(all.Select(static a => a.ConnectorType)));
    }

    /// <summary>One page of the sensitive files that exist in more than one place, riskiest first.</summary>
    public CopiesListResponse SearchCopies(CopiesQuery query, string workspaceId = "default")
    {
        var all = GetDuplicateClusters(workspaceId).Clusters;
        var found = ResultSearch.Match(all, query);
        return new CopiesListResponse(
            found.Skip(query.Offset).Take(query.Limit).Select(static c => c with { Copies = c.Copies.Take(ResultSearch.CopiesShown).ToList() }).ToList(),
            found.Count, query.Offset, query.Limit, all.Count, ResultSearch.ConnectorTypes(all.SelectMany(static c => c.ConnectorsInvolved)));
    }

    private List<UnconfirmedItem> Unconfirmed(IEnumerable<string> assetIds, string workspaceId)
    {
        var wanted = assetIds.ToHashSet(StringComparer.Ordinal);
        return wanted.Count == 0 ? [] : _store.ListAssets(workspaceId)
            .Where(a => a.InspectionStatus is InspectionStatuses.CarriedForward or InspectionStatuses.Unreadable && wanted.Contains(a.Id))
            .Select(static a => new UnconfirmedItem(a.Id, a.InspectionStatus!, a.LastObservedAt)).ToList();
    }

    public BulkTriageResponse BulkTriageFindings(BulkTriageRequest request, string workspaceId = "default", string actor = "operator")
    {
        if (!FindingStatuses.IsValid(request.Status))
        {
            throw new ArgumentException($"'{request.Status}' is not a status. Use open, in_review, accepted_risk, remediated or false_positive.");
        }

        var note = request.Notes is null ? null : TextOrNull(request.Notes);
        var acceptedUntil = request.Status == FindingStatuses.AcceptedRisk ? RequireAcceptance(request.AcceptedUntil, note) : null;

        var updated = new List<FindingRecord>();
        var notFound = new List<string>();

        foreach (var id in request.FindingIds.Distinct(StringComparer.Ordinal))
        {
            var existing = _store.GetFinding(id, workspaceId);
            if (existing is null)
            {
                notFound.Add(id);
                continue;
            }

            var next = existing with
            {
                Status = request.Status,
                Assignee = request.Assignee is null ? existing.Assignee : TextOrNull(request.Assignee),
                // Each finding keeps the notes it already had.
                Notes = note is null ? existing.Notes : AddNote(existing.Notes, note),
                AcceptedUntil = acceptedUntil,
            };

            _store.UpsertFinding(next, workspaceId);
            // One entry each, so the change shows in every finding's own history.
            _store.AppendAuditEvent("finding.triaged", DescribeChange(existing, next), next.Id, actor, workspaceId);
            updated.Add(next);
        }

        return new BulkTriageResponse(updated.Count, notFound, updated);
    }

    public BlastRadiusGraph GetGraph(string workspaceId = "default") =>
        _store.GetLatestGraph(workspaceId) ?? new BlastRadiusGraph(
            ScanId: null,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            Nodes: [],
            Edges: [],
            Paths: [],
            TopIdentities: [],
            ExposedAssets: []);

    /// <summary>
    /// Everyone's access to every sensitive item in the latest snapshot. Rebuilt from the stored
    /// inventories after a restart, and null if none are stored.
    /// </summary>
    public AccessIndex? GetAccessIndex(string workspaceId = "default")
    {
        if (GetLatestScan(workspaceId) is not { } scan) return null;
        if (_accessIndexes.TryGetValue(workspaceId, out var held) && held.ScanId == scan.Id) return held.Index;

        var inventories = _store.ListSources(workspaceId).Select(s => _store.GetSourceInventory(s.Id, workspaceId)).OfType<ConnectorInventory>().ToList();
        if (inventories.Count == 0) return null;
        var index = new AccessIndex(
            inventories.SelectMany(static i => i.Principals).GroupBy(static p => p.Id, StringComparer.Ordinal).Select(static g => g.Aggregate(MergePrincipals)).ToList(),
            inventories.SelectMany(static i => i.Repositories).ToList(),
            inventories.SelectMany(static i => i.Assets).ToList(),
            _store.ListAssets(workspaceId, scan.Id));
        _accessIndexes[workspaceId] = (scan.Id, index);
        return index;
    }

    /// <summary>Searches everyone's access, not only the part the graph draws.</summary>
    public AccessSearchResponse SearchAccess(string? text, string? scope, int limit, string workspaceId = "default") =>
        GetAccessIndex(workspaceId)?.Search(text, scope?.Trim().ToLowerInvariant(), limit) ?? new AccessSearchResponse([], 0, [], 0);

    /// <summary>The most rows an entitlement export holds. Beyond this it is no longer reviewable.</summary>
    public const int MaxEntitlementRows = 100_000;

    public EntitlementMatrixExport GetEntitlementMatrix(
        string workspaceId = "default",
        string? scope = null,
        string? connectorType = null)
    {
        var graph = GetGraph(workspaceId);
        var index = GetAccessIndex(workspaceId);
        var conn = connectorType?.Trim();
        bool InScope(string connector) => string.IsNullOrEmpty(conn) || connector.Equals(conn, StringComparison.OrdinalIgnoreCase);
        var wanted = scope?.Trim().ToLowerInvariant();
        var kept = index is not null
            ? index.AllPaths(a => InScope(a.ConnectorType), wanted).Take(MaxEntitlementRows).ToList()
            : graph.Paths.Where(p => InScope(p.ConnectorType) && wanted switch { "anonymous" => p.Anonymous, "external" => p.External && !p.Anonymous, "broad" => graph.TopIdentities.Any(i => i.BroadScope && i.IdentityId == p.IdentityId), _ => true }).ToList();
        var total = index?.CountPaths(a => InScope(a.ConnectorType), wanted) ?? kept.Count;

        var rows = kept
            .Select(static p => new EntitlementMatrixRow(
                IdentityId: p.IdentityId,
                IdentityName: p.IdentityName,
                IdentityType: p.IdentityType,
                Anonymous: p.Anonymous,
                External: p.External,
                AccessMechanism: p.AccessMechanism,
                HopCount: Math.Max(1, p.Hops.Count - 1),
                AccessPath: string.Join(" -> ", p.Hops),
                AssetId: p.AssetId,
                AssetName: p.AssetName,
                RepositoryName: p.RepositoryName,
                ConnectorType: p.ConnectorType,
                RiskScore: p.RiskScore,
                Severity: p.Severity,
                PspfLevel: p.PspfLevel,
                DataClasses: p.DataClasses))
            .ToList();

        return new EntitlementMatrixExport(
            WorkspaceId: workspaceId,
            ScanId: graph.ScanId,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalEntitlements: total,
            Entitlements: rows,
            Truncated: total > rows.Count);
    }

    public AssetDetailResponse? GetAssetDetail(string assetId, string workspaceId = "default")
    {
        var assets = _store.ListAssets(workspaceId);
        var asset = assets.FirstOrDefault(a => a.Id.Equals(assetId, StringComparison.Ordinal));
        if (asset is null) return null;

        var findings = _store.ListFindings(workspaceId)
            .Where(f => f.AssetId.Equals(assetId, StringComparison.Ordinal))
            .ToList();

        var graph = GetGraph(workspaceId);
        var paths = (GetAccessIndex(workspaceId)?.PathsToAsset(assetId) ?? graph.Paths.Where(p => p.AssetId.Equals(assetId, StringComparison.Ordinal)))
            .OrderByDescending(static p => p.Anonymous)
            .ThenByDescending(static p => p.External)
            .ThenBy(static p => p.IdentityName, StringComparer.Ordinal)
            .ToList();

        var key = asset.DuplicateKey ?? asset.ContentSha256;
        IReadOnlyList<DuplicateClusterCopy> siblings = [];
        if (!string.IsNullOrWhiteSpace(key))
        {
            siblings = assets
                .Where(a => !a.Id.Equals(assetId, StringComparison.Ordinal) &&
                            string.Equals(a.DuplicateKey ?? a.ContentSha256, key, StringComparison.Ordinal))
                .OrderByDescending(static a => a.RiskScore)
                .Select(static a => new DuplicateClusterCopy(
                    AssetId: a.Id,
                    Name: a.Name,
                    ConnectorType: a.ConnectorType,
                    RepositoryName: a.RepositoryName,
                    Path: a.Path,
                    CanonicalUri: a.CanonicalUri,
                    RiskScore: a.RiskScore,
                    RiskSeverity: a.RiskSeverity,
                    Exposures: a.Exposures.Select(static e => e.Type).ToList(),
                    LastModifiedAt: a.LastModifiedAt,
                    IsShadowData: a.IsShadowData))
                .ToList();
        }

        return new AssetDetailResponse(asset, findings, paths.Count, siblings.Count, paths, siblings);
    }

    public IdentityDetailResponse? GetIdentityDetail(string identityId, string workspaceId = "default")
    {
        if (string.IsNullOrWhiteSpace(identityId)) return null;
        var graph = GetGraph(workspaceId);
        var index = GetAccessIndex(workspaceId);
        var paths = (index?.PathsFromIdentity(identityId) ?? graph.Paths.Where(p => p.IdentityId.Equals(identityId, StringComparison.Ordinal)))
            .OrderByDescending(static p => p.RiskScore)
            .ThenBy(static p => p.Hops.Count)
            .ThenBy(static p => p.AssetName, StringComparer.Ordinal)
            .ToList();

        var summary = graph.TopIdentities.FirstOrDefault(i => i.IdentityId.Equals(identityId, StringComparison.Ordinal))
            ?? index?.Summarise(identityId, samplePaths: 6);
        if (summary is null && paths.Count == 0)
        {
            return null;
        }

        if (summary is null)
        {
            var first = paths[0];
            var distinctAssets = paths.GroupBy(static p => p.AssetId, StringComparer.Ordinal).Select(static g => g.First()).ToList();
            summary = new IdentityReachSummary(
                IdentityId: identityId,
                DisplayName: first.IdentityName,
                Type: first.IdentityType,
                External: paths.Any(static p => p.External),
                Anonymous: paths.Any(static p => p.Anonymous),
                BroadScope: first.IdentityType is "group" or "anonymous-link",
                ReachableSensitiveAssetCount: distinctAssets.Count,
                CriticalAssetCount: distinctAssets.Count(static p => p.Severity == Severities.Critical),
                HighestRiskScore: distinctAssets.Max(static p => p.RiskScore),
                HighestPspfLevel: distinctAssets
                    .Where(static p => !string.IsNullOrWhiteSpace(p.PspfLevel))
                    .OrderByDescending(static p => PspfLevels.Rank(p.PspfLevel))
                    .Select(static p => p.PspfLevel)
                    .FirstOrDefault(),
                DataClassesReachable: distinctAssets
                    .SelectMany(static p => p.DataClasses)
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(static r => r, StringComparer.Ordinal)
                    .ToList(),
                SamplePaths: paths.Take(5).ToList());
        }

        var reachableAssetIds = paths.Select(static p => p.AssetId).ToHashSet(StringComparer.Ordinal);
        var linkedFindings = _store.ListFindings(workspaceId)
            .Where(f => reachableAssetIds.Contains(f.AssetId))
            .OrderByDescending(static f => f.RiskScore)
            .ToList();

        var distinctByAsset = paths
            .GroupBy(static p => p.AssetId, StringComparer.Ordinal)
            .Select(static g => g.First())
            .ToList();

        var byConnector = distinctByAsset
            .GroupBy(static p => p.ConnectorType, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.Ordinal);

        var byPspf = distinctByAsset
            .Where(static p => !string.IsNullOrWhiteSpace(p.PspfLevel))
            .GroupBy(static p => p.PspfLevel!, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.Ordinal);

        return new IdentityDetailResponse(
            Identity: summary,
            TotalReachablePaths: paths.Count,
            LinkedFindingCount: linkedFindings.Count,
            Paths: paths,
            LinkedFindings: linkedFindings,
            ByConnector: byConnector,
            ByPspfLevel: byPspf);
    }

    public PostureAnalyticsResponse GetPostureAnalytics(string workspaceId = "default")
    {
        var latestScan = GetLatestScan(workspaceId);
        var assets = _store.ListAssets(workspaceId, latestScan?.Id);
        var openFindings = _store.ListFindings(workspaceId)
            .Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            .ToList();

        var dataClassCounts = new Dictionary<string, (int Sens, int Exp, int Shad, int OpenFnd)>(StringComparer.Ordinal);
        foreach (var a in assets.Where(static x => x.IsSensitive))
        {
            var isExp = a.Exposures.Count > 0;
            foreach (var rule in a.Classification.UniqueRuleIds)
            {
                var cur = dataClassCounts.GetValueOrDefault(rule);
                dataClassCounts[rule] = (cur.Sens + 1, cur.Exp + (isExp ? 1 : 0), cur.Shad + (a.IsShadowData ? 1 : 0), cur.OpenFnd);
            }
        }

        foreach (var f in openFindings)
        {
            foreach (var rule in f.DataClasses)
            {
                var cur = dataClassCounts.GetValueOrDefault(rule);
                dataClassCounts[rule] = (cur.Sens, cur.Exp, cur.Shad, cur.OpenFnd + 1);
            }
        }

        var byDataClass = dataClassCounts
            .Select(static kv => new DataClassAnalyticsItem(
                RuleId: kv.Key,
                Label: ClassifierRuleIds.Label(kv.Key),
                SensitiveAssetCount: kv.Value.Sens,
                ExposedAssetCount: kv.Value.Exp,
                ShadowAssetCount: kv.Value.Shad,
                OpenFindingCount: kv.Value.OpenFnd))
            .OrderByDescending(static x => x.ExposedAssetCount)
            .ThenByDescending(static x => x.SensitiveAssetCount)
            .ThenBy(static x => x.RuleId, StringComparer.Ordinal)
            .ToList();

        var openByRepo = openFindings
            .GroupBy(static f => f.RepositoryId, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.Ordinal);

        var topRepos = assets
            .GroupBy(static a => a.RepositoryId, StringComparer.Ordinal)
            .Select(g =>
            {
                var list = g.ToList();
                var first = list[0];
                var highestPspf = list
                    .Select(static a => a.Classification.Pspf.HighestLevel)
                    .Where(static l => !string.IsNullOrWhiteSpace(l))
                    .OrderByDescending(static l => PspfLevels.Rank(l))
                    .FirstOrDefault();

                return new RepositoryRiskItem(
                    RepositoryId: g.Key,
                    RepositoryName: first.RepositoryName,
                    ConnectorType: first.ConnectorType,
                    TotalAssets: list.Count,
                    SensitiveAssets: list.Count(static a => a.IsSensitive),
                    ExposedAssets: list.Count(static a => a.IsExposed),
                    OpenFindings: openByRepo.GetValueOrDefault(g.Key),
                    PeakRiskScore: list.Max(static a => a.RiskScore),
                    HighestPspfLevel: highestPspf,
                    OffshoreFlagged: list.Any(static a => a.Exposures.Any(static e => e.Type == "offshore-region")));
            })
            .OrderByDescending(static r => r.PeakRiskScore)
            .ThenByDescending(static r => r.ExposedAssets)
            .ThenByDescending(static r => r.SensitiveAssets)
            .Take(15)
            .ToList();

        var byFormat = assets
            .Where(static a => a.IsSensitive)
            .GroupBy(static a => string.IsNullOrWhiteSpace(a.Classification.FormatInspected) ? "unknown" : a.Classification.FormatInspected, StringComparer.Ordinal)
            .OrderByDescending(static g => g.Count())
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.Ordinal);

        var byExposureType = assets
            .Where(static a => a.IsSensitive)
            .SelectMany(static a => a.Exposures.Select(static e => e.Type).Distinct(StringComparer.Ordinal))
            .GroupBy(static t => t, StringComparer.Ordinal)
            .OrderByDescending(static g => g.Count())
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.Ordinal);

        return new PostureAnalyticsResponse(
            WorkspaceId: workspaceId,
            ScanId: latestScan?.Id,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            ByDataClass: byDataClass,
            TopRiskRepositories: topRepos,
            ByFormat: byFormat,
            ByExposureType: byExposureType);
    }

    public PostureTrendsResponse GetPostureTrends(string workspaceId = "default", int limit = 50)
    {
        var completed = _store.ListScans(workspaceId, Math.Clamp(limit, 1, 100))
            .Where(static s => string.Equals(s.Status, "completed", StringComparison.OrdinalIgnoreCase))
            .OrderBy(static s => s.CompletedAt ?? s.StartedAt, StringComparer.Ordinal)
            .ToList();

        var points = completed.Select(static s =>
        {
            var totalChecked = s.CacheHits + s.FreshlyClassified;
            var cacheRate = totalChecked > 0 ? (int)Math.Round(100.0 * s.CacheHits / totalChecked) : 0;
            return new PostureTrendPoint(
                ScanId: s.Id,
                CompletedAt: s.CompletedAt ?? s.StartedAt,
                PostureScore: s.PostureScore,
                AssetsScanned: s.AssetsScanned,
                SensitiveAssetsFound: s.SensitiveAssetsFound,
                ShadowAssetsFound: s.ShadowAssetsFound,
                ExposedAssetsFound: s.ExposedAssetsFound,
                FindingsTotal: s.FindingsTotal,
                FindingsCritical: s.FindingsCritical,
                FindingsHigh: s.FindingsHigh,
                NewFindingsCount: s.NewFindingsCount,
                ResolvedFindingsCount: s.ResolvedFindingsCount,
                CacheHitRatePercent: cacheRate,
                DurationMs: s.DurationMs);
        }).ToList();

        int? firstScore = points.Count > 0 ? points[0].PostureScore : null;
        int? latestScore = points.Count > 0 ? points[^1].PostureScore : null;
        var delta = (firstScore.HasValue && latestScore.HasValue) ? latestScore.Value - firstScore.Value : 0;
        var trajectory = points.Count < 2
            ? "insufficient-data"
            : delta > 0 ? "improving" : delta < 0 ? "degrading" : "stable";
        var peakCritical = points.Count > 0 ? points.Max(static p => p.FindingsCritical) : 0;
        var avgCache = points.Count > 0 ? (int)Math.Round(points.Average(static p => p.CacheHitRatePercent)) : 0;

        return new PostureTrendsResponse(
            WorkspaceId: workspaceId,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalCompletedScans: points.Count,
            LatestPostureScore: latestScore,
            FirstPostureScore: firstScore,
            PostureDelta: delta,
            Trajectory: trajectory,
            PeakOpenCriticalFindings: peakCritical,
            AverageCacheHitRatePercent: avgCache,
            Points: points);
    }

    public ComplianceSummary GetComplianceSummary(string workspaceId = "default")
    {
        var latest = GetLatestScan(workspaceId);
        var findings = _store.ListFindings(workspaceId);
        return ComplianceEvaluator.Evaluate(latest?.Id, findings, latest is null ? 0 : latest.AssetsScanned + latest.AssetsCarriedForward, latest?.SourceOutcomes, _store.GetPolicy(workspaceId).Frameworks);
    }

    public NdbTriageReport GetNdbTriageReport(string workspaceId = "default", string organisationName = RiffleDefaults.Organisation)
    {
        var latest = GetLatestScan(workspaceId);
        var assets = _store.ListAssets(workspaceId, latest?.Id);
        var findings = _store.ListFindings(workspaceId);
        return NdbTriageEvaluator.Evaluate(workspaceId, organisationName, latest?.Id, assets, findings, latest?.SourceOutcomes);
    }

    public RemediationPlanResponse GetRemediationPlan(
        string workspaceId = "default",
        string organisationName = RiffleDefaults.Organisation,
        string? severity = null,
        string? connectorType = null)
    {
        var latest = GetLatestScan(workspaceId);
        var findings = _store.ListFindings(workspaceId);
        return RemediationRunbook.BuildConsolidatedPlan(workspaceId, organisationName, latest?.Id, findings, severity, connectorType);
    }

    public FindingTicketDraftResponse? GetFindingTicketDraft(
        string findingId,
        string format = "jira",
        string workspaceId = "default")
    {
        var finding = _store.GetFinding(findingId, workspaceId);
        if (finding is null) return null;
        var policy = _store.GetPolicy(workspaceId);
        return RemediationRunbook.BuildTicketDraft(finding, workspaceId, policy, format);
    }

    public PruneScansResponse PruneScanHistory(
        int? retainLastN = null,
        string workspaceId = "default",
        string actor = "operator")
    {
        var ws = string.IsNullOrWhiteSpace(workspaceId) ? "default" : workspaceId.Trim();
        if (_activeScans.ContainsKey(ws))
        {
            throw new WorkspaceScanInProgressException("A scan is running. Wait for it to finish before you remove old ones.");
        }

        var policy = _store.GetPolicy(ws);
        var target = retainLastN ?? policy.RetainLastNScans;
        if (target < 1 || target > 500)
        {
            throw new ArgumentException("'retainLastN' must be from 1 to 500.", nameof(retainLastN));
        }

        var pruned = _store.PruneOldScans(ws, target);
        var remaining = _store.ListScans(ws, 500).Count;
        var ts = DateTimeOffset.UtcNow.ToString("O");
        _store.AppendAuditEvent(
            "retention.manual_prune",
            $"Removed {Words.Count(pruned, "old scan")}, and kept the last {remaining}.",
            null,
            actor,
            ws);

        return new PruneScansResponse(ws, target, pruned, remaining, ts);
    }

    /// <summary>When the policy says the workspace is scanned next, or null when it has no schedule or nothing to scan.</summary>
    private string? NextScan(string workspaceId) =>
        _store.GetPolicy(workspaceId).Schedule is { } schedule && _store.ListSources(workspaceId).Any(static s => s.Enabled) ? ScanTimes.Next(schedule, DateTimeOffset.UtcNow)?.ToString("O") : null;

    public SchedulerStatusResponse GetSchedulerStatus(int intervalMinutes)
    {
        var workspaces = _store.ListWorkspaces();
        var items = new List<SchedulerWorkspaceStatus>(workspaces.Count);
        foreach (var ws in workspaces)
        {
            var enabledSources = _store.ListSources(ws).Count(static s => s.Enabled);
            var latest = GetLatestScan(ws);
            items.Add(new SchedulerWorkspaceStatus(
                WorkspaceId: ws,
                EnabledSources: enabledSources,
                ScanInProgress: _activeScans.ContainsKey(ws),
                LatestScanId: latest?.Id,
                LatestScanCompletedAt: latest?.CompletedAt ?? latest?.StartedAt,
                NextScanAt: NextScan(ws)));
        }

        return new SchedulerStatusResponse(
            Enabled: intervalMinutes >= 5,
            IntervalMinutes: intervalMinutes >= 5 ? intervalMinutes : 0,
            ActiveScanWorkspaces: ActiveScanWorkspaces,
            Workspaces: items,
            Timestamp: DateTimeOffset.UtcNow.ToString("O"));
    }

    public FleetExecutiveSummaryResponse GetFleetExecutiveSummary(string organisationName = RiffleDefaults.Organisation)
    {
        var workspaceIds = _store.ListWorkspaces();
        if (workspaceIds.Count == 0)
        {
            workspaceIds = ["default"];
        }

        var items = new List<FleetWorkspaceSummary>(workspaceIds.Count);
        var fwTotals = new Dictionary<string, int>(StringComparer.Ordinal);
        var fwCounts = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var ws in workspaceIds)
        {
            var sources = _store.ListSources(ws);
            var latestScan = GetLatestScan(ws);
            var assets = _store.ListAssets(ws, latestScan?.Id);
            var findings = _store.ListFindings(ws);
            var policy = _store.GetPolicy(ws);
            var compliance = GetComplianceSummary(ws);
            var sla = ComputeSlaSummary(findings, policy);
            var ndb = NdbTriageEvaluator.Evaluate(ws, organisationName, latestScan?.Id, assets, findings, latestScan?.SourceOutcomes);
            var chainOk = _store.VerifyAuditChain(ws);

            var open = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
            var posture = latestScan?.PostureScore ?? RiskScorer.ComputePostureScore(findings, assets.Count);

            foreach (var (fw, stats) in compliance.ByFramework)
            {
                fwTotals[fw] = fwTotals.TryGetValue(fw, out var sum) ? sum + stats.ReadinessPercent : stats.ReadinessPercent;
                fwCounts[fw] = fwCounts.TryGetValue(fw, out var cnt) ? cnt + 1 : 1;
            }

            items.Add(new FleetWorkspaceSummary(
                WorkspaceId: ws,
                SourcesConfigured: sources.Count,
                AssetsScanned: assets.Count,
                SensitiveAssets: assets.Count(static a => a.IsSensitive),
                ExposedAssets: assets.Count(static a => a.IsExposed),
                OpenFindings: open.Count,
                CriticalFindings: open.Count(static f => f.Severity == Severities.Critical),
                HighFindings: open.Count(static f => f.Severity == Severities.High),
                BreachedSlaFindings: sla.BreachedCount,
                PostureScore: posture,
                NdbRiskTier: ndb.RiskTier,
                LikelyEligibleDataBreach: ndb.LikelyEligibleDataBreach,
                AuditChainVerified: chainOk,
                LatestScanAt: latestScan?.CompletedAt ?? latestScan?.StartedAt));
        }

        var ordered = items
            .OrderByDescending(static w => w.LikelyEligibleDataBreach)
            .ThenByDescending(static w => w.CriticalFindings)
            .ThenBy(static w => w.PostureScore)
            .ThenBy(static w => w.WorkspaceId, StringComparer.Ordinal)
            .ToList();

        var avgFrameworkReadiness = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var (fw, sum) in fwTotals.OrderBy(static kv => kv.Key, StringComparer.Ordinal))
        {
            avgFrameworkReadiness[fw] = (int)Math.Round((double)sum / Math.Max(1, fwCounts[fw]));
        }

        return new FleetExecutiveSummaryResponse(
            SchemaVersion: "riffle.fleet-summary.v1",
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalWorkspaces: ordered.Count,
            AveragePostureScore: ordered.Count == 0 ? 100 : (int)Math.Round(ordered.Average(static w => w.PostureScore)),
            LowestPostureScore: ordered.Count == 0 ? 100 : ordered.Min(static w => w.PostureScore),
            HighestPostureScore: ordered.Count == 0 ? 100 : ordered.Max(static w => w.PostureScore),
            TotalSources: ordered.Sum(static w => w.SourcesConfigured),
            TotalAssetsScanned: ordered.Sum(static w => w.AssetsScanned),
            TotalSensitiveAssets: ordered.Sum(static w => w.SensitiveAssets),
            TotalExposedAssets: ordered.Sum(static w => w.ExposedAssets),
            TotalOpenFindings: ordered.Sum(static w => w.OpenFindings),
            TotalCriticalFindings: ordered.Sum(static w => w.CriticalFindings),
            TotalHighFindings: ordered.Sum(static w => w.HighFindings),
            TotalBreachedSlaFindings: ordered.Sum(static w => w.BreachedSlaFindings),
            WorkspacesWithLikelyNdbBreach: ordered.Count(static w => w.LikelyEligibleDataBreach),
            AllAuditChainsVerified: ordered.All(static w => w.AuditChainVerified),
            FrameworkAverageReadiness: avgFrameworkReadiness,
            Workspaces: ordered);
    }

    /// <summary>Checks a policy without saving it.</summary>
    public static PolicyValidationResult ValidatePolicyDocument(WorkspaceScanPolicy incoming, string? policyFile = null)
    {
        var problems = PolicyCheck.Problems(incoming);
        return new PolicyValidationResult(
            Valid: problems.Count == 0,
            PolicyFile: policyFile,
            CustomRulesCount: incoming.CustomRules?.Count ?? 0,
            SuppressionsCount: incoming.Suppressions?.Count ?? 0,
            ExcludePatternsCount: incoming.ExcludePathPatterns?.Count ?? 0,
            Errors: problems,
            Warnings: PolicyCheck.Notes(incoming));
    }

    public DuplicateClustersResponse GetDuplicateClusters(string workspaceId = "default")
    {
        var latest = GetLatestScan(workspaceId);
        var assets = _store.ListAssets(workspaceId, latest?.Id);

        var clusters = assets
            .Where(static a => a.IsSensitive)
            .Select(static a => (Asset: a, Key: a.DuplicateKey ?? a.ContentSha256))
            .Where(static x => !string.IsNullOrWhiteSpace(x.Key))
            .GroupBy(static x => x.Key!, StringComparer.Ordinal)
            .Where(static g => g.Count() >= 2)
            .Select(static g =>
            {
                var members = g.Select(static x => x.Asset)
                    .OrderByDescending(static a => a.RiskScore)
                    .ThenBy(static a => a.CanonicalUri, StringComparer.Ordinal)
                    .ToList();

                var connectors = members
                    .Select(static a => a.ConnectorType)
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(static c => c, StringComparer.Ordinal)
                    .ToList();

                var dataClasses = members
                    .SelectMany(static a => a.Classification.UniqueRuleIds)
                    .Distinct(StringComparer.Ordinal)
                    .ToList();

                var highestPspf = members
                    .Select(static a => a.Classification.Pspf.HighestLevel)
                    .Where(static l => l is not null)
                    .OrderByDescending(static l => PspfLevels.Rank(l))
                    .FirstOrDefault();

                var copies = members
                    .Select(static a => new DuplicateClusterCopy(
                        AssetId: a.Id,
                        Name: a.Name,
                        ConnectorType: a.ConnectorType,
                        RepositoryName: a.RepositoryName,
                        Path: a.Path,
                        CanonicalUri: a.CanonicalUri,
                        RiskScore: a.RiskScore,
                        RiskSeverity: a.RiskSeverity,
                        Exposures: a.Exposures.Select(static e => e.Type).ToList(),
                        LastModifiedAt: a.LastModifiedAt,
                        IsShadowData: a.IsShadowData))
                    .ToList();

                return new DuplicateClusterSummary(
                    ClusterFingerprint: g.Key[..Math.Min(16, g.Key.Length)],
                    PrimaryAssetName: members[0].Name,
                    CopyCount: copies.Count,
                    ConnectorsInvolved: connectors,
                    DataClasses: dataClasses,
                    HighestPspfLevel: highestPspf,
                    HighestRiskScore: members[0].RiskScore,
                    Copies: copies);
            })
            .OrderByDescending(static c => c.HighestRiskScore)
            .ThenByDescending(static c => c.CopyCount)
            .ToList();

        return new DuplicateClustersResponse(
            WorkspaceId: workspaceId,
            ScanId: latest?.Id,
            TotalClusters: clusters.Count,
            TotalDuplicateAssets: clusters.Sum(static c => c.CopyCount),
            Clusters: clusters);
    }

    public DashboardSummary GetDashboardSummary(string workspaceId = "default")
    {
        var sources = _store.ListSources(workspaceId);
        var scans = _store.ListScans(workspaceId, 10);
        var latestScan = GetLatestScan(workspaceId);
        var prevScan = scans.FirstOrDefault(s => s.Status == ScanStatuses.Completed && s.Id != latestScan?.Id);
        var assets = _store.ListAssets(workspaceId, latestScan?.Id);
        var findings = _store.ListFindings(workspaceId);
        var graph = GetGraph(workspaceId);

        var postureScore = RiskScorer.ComputePostureScore(findings, assets.Count);
        var prevScore = prevScan?.PostureScore;
        var totalEvaluated = (latestScan?.CacheHits ?? 0) + (latestScan?.FreshlyClassified ?? 0);
        var cacheHitRate = totalEvaluated > 0
            ? (int)Math.Round(((latestScan?.CacheHits ?? 0) / (double)totalEvaluated) * 100.0)
            : 0;

        var trend = new ScanTrendSummary(
            PreviousPostureScore: prevScore,
            PostureScoreDelta: prevScore.HasValue ? postureScore - prevScore.Value : 0,
            NewFindingsCount: latestScan?.NewFindingsCount ?? 0,
            ResolvedFindingsCount: latestScan?.ResolvedFindingsCount ?? 0,
            CacheHitRatePercent: cacheHitRate);

        var duplicateClusters = assets
            .Where(static a => a.IsSensitive)
            .Select(static a => a.DuplicateKey ?? a.ContentSha256)
            .Where(static k => !string.IsNullOrWhiteSpace(k))
            .GroupBy(static k => k!, StringComparer.Ordinal)
            .Count(static g => g.Count() >= 2);

        var bySeverity = new Dictionary<string, int>(StringComparer.Ordinal)
        {
            [Severities.Critical] = 0,
            [Severities.High] = 0,
            [Severities.Medium] = 0,
            [Severities.Low] = 0,
            [Severities.Info] = 0,
        };
        var byStatus = new Dictionary<string, int>(StringComparer.Ordinal)
        {
            [FindingStatuses.Open] = 0,
            [FindingStatuses.InReview] = 0,
            [FindingStatuses.AcceptedRisk] = 0,
            [FindingStatuses.Remediated] = 0,
            [FindingStatuses.FalsePositive] = 0,
            [FindingStatuses.Ignored] = 0,
        };

        foreach (var f in findings)
        {
            if (byStatus.ContainsKey(f.Status)) byStatus[f.Status]++;
            if (f.Status is FindingStatuses.Open or FindingStatuses.InReview && bySeverity.ContainsKey(f.Severity))
            {
                bySeverity[f.Severity]++;
            }
        }

        // Data class breakdown
        var ruleAssets = new Dictionary<string, int>(StringComparer.Ordinal);
        var ruleHits = new Dictionary<string, int>(StringComparer.Ordinal);
        var pspfCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        var exposureCounts = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var a in assets)
        {
            foreach (var r in a.Classification.UniqueRuleIds)
            {
                ruleAssets[r] = ruleAssets.GetValueOrDefault(r) + 1;
            }

            foreach (var (r, count) in a.Classification.CountsByRule)
            {
                ruleHits[r] = ruleHits.GetValueOrDefault(r) + count;
            }

            if (a.Classification.Pspf.HighestLevel is not null)
            {
                pspfCounts[a.Classification.Pspf.HighestLevel] = pspfCounts.GetValueOrDefault(a.Classification.Pspf.HighestLevel) + 1;
            }

            if (!a.IsExposed) continue;
            foreach (var e in a.Exposures)
            {
                exposureCounts[e.Type] = exposureCounts.GetValueOrDefault(e.Type) + 1;
            }
        }

        var dcBreakdown = ruleAssets
            .OrderByDescending(static kv => kv.Value)
            .Select(kv => new DataClassBreakdownItem(kv.Key, ClassifierRuleIds.Label(kv.Key), kv.Value, ruleHits.GetValueOrDefault(kv.Key)))
            .ToList();

        var pspfBreakdown = pspfCounts
            .OrderByDescending(static kv => PspfLevels.Rank(kv.Key))
            .Select(static kv => new PspfBreakdownItem(kv.Key, kv.Value))
            .ToList();

        var expBreakdown = exposureCounts
            .OrderByDescending(static kv => kv.Value)
            .Select(static kv => new ExposureBreakdownItem(kv.Key, kv.Value))
            .ToList();

        var connectorTypesPresent = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in sources) connectorTypesPresent.Add(s.ConnectorType);
        foreach (var a in assets) connectorTypesPresent.Add(a.ConnectorType);
        foreach (var f in findings) connectorTypesPresent.Add(f.ConnectorType);

        var connectorBreakdown = connectorTypesPresent
            .Select(ct =>
            {
                var connAssets = assets.Where(a => a.ConnectorType.Equals(ct, StringComparison.Ordinal)).ToList();
                var connOpen = findings
                    .Where(f => f.ConnectorType.Equals(ct, StringComparison.Ordinal) &&
                                f.Status is FindingStatuses.Open or FindingStatuses.InReview)
                    .ToList();
                return new ConnectorPostureItem(
                    ConnectorType: ct,
                    AssetCount: connAssets.Count,
                    SensitiveAssets: connAssets.Count(static a => a.IsSensitive),
                    ExposedAssets: connAssets.Count(static a => a.IsExposed),
                    OpenFindings: connOpen.Count,
                    CriticalFindings: connOpen.Count(static f => f.Severity == Severities.Critical));
            })
            .OrderByDescending(static c => c.CriticalFindings)
            .ThenByDescending(static c => c.OpenFindings)
            .ThenByDescending(static c => c.SensitiveAssets)
            .ThenBy(static c => c.ConnectorType, StringComparer.Ordinal)
            .ToList();

        var slaSummary = ComputeSlaSummary(findings, _store.GetPolicy(workspaceId));

        return new DashboardSummary(
            Sovereignty: new SovereigntyPosture(true, false, false, _dataResidency),
            LatestScan: latestScan,
            ScanTrend: trend,
            PostureScore: postureScore,
            SourcesConfigured: sources.Count,
            AssetsScanned: assets.Count,
            SensitiveAssets: assets.Count(static a => a.IsSensitive),
            ShadowAssets: assets.Count(static a => a.IsShadowData),
            ExposedAssets: assets.Count(static a => a.IsExposed),
            DuplicateSensitiveClusters: duplicateClusters,
            FindingsBySeverity: bySeverity,
            FindingsByStatus: byStatus,
            DataClassBreakdown: dcBreakdown,
            PspfBreakdown: pspfBreakdown,
            ExposureBreakdown: expBreakdown,
            TopBlastRadiusIdentities: graph.TopIdentities.Take(8).ToList(),
            RecentScans: scans,
            ConnectorBreakdown: connectorBreakdown,
            SlaSummary: slaSummary,
            ScoreIfWorstFixed: RiskScorer.ScoreWithoutWorst(findings, assets.Count),
            NextScanAt: NextScan(workspaceId));
    }

    public AssetLabelRecommendation? GetAssetLabelRecommendation(string assetId, string workspaceId = "default")
    {
        var latestScan = GetLatestScan(workspaceId);
        var asset = _store.ListAssets(workspaceId, latestScan?.Id)
            .FirstOrDefault(a => a.Id.Equals(assetId, StringComparison.Ordinal));
        return asset is null ? null : EvaluateAssetLabelRecommendation(asset);
    }

    public LabellingAuditResponse GetLabellingAudit(
        string workspaceId = "default",
        string organisationName = RiffleDefaults.Organisation,
        string? connectorFilter = null)
    {
        var latestScan = GetLatestScan(workspaceId);
        IEnumerable<ScannedAssetRecord> query = _store.ListAssets(workspaceId, latestScan?.Id);
        if (!string.IsNullOrWhiteSpace(connectorFilter))
        {
            var normConn = connectorFilter.Trim();
            query = query.Where(a => a.ConnectorType.Equals(normConn, StringComparison.OrdinalIgnoreCase));
        }

        var assets = query.ToList();
        var compliant = 0;
        var unlabelled = 0;
        var underLabelled = 0;
        var overLabelled = 0;
        var actionRequired = 0;
        var notInspected = 0;
        var mismatched = new List<LabellingAuditAssetItem>();

        foreach (var asset in assets)
        {
            var rec = EvaluateAssetLabelRecommendation(asset);
            switch (rec.AlignmentStatus)
            {
                case "compliant":
                    compliant++;
                    break;
                case "unlabelled":
                    unlabelled++;
                    break;
                case "under-labelled":
                    underLabelled++;
                    break;
                case "over-labelled":
                    overLabelled++;
                    break;
                case LabelNotInspected:
                    notInspected++;
                    break;
            }

            if (rec.ActionRequired)
            {
                actionRequired++;
                mismatched.Add(new LabellingAuditAssetItem(
                    AssetId: asset.Id,
                    AssetName: asset.Name,
                    AssetPath: asset.Path,
                    RepositoryName: asset.RepositoryName,
                    ConnectorType: asset.ConnectorType,
                    RiskScore: asset.RiskScore,
                    RiskSeverity: asset.RiskSeverity,
                    CurrentDeclaredLabel: asset.DeclaredLabel,
                    RecommendedPspfLevel: rec.RecommendedPspfLevel,
                    RecommendedPurviewLabel: rec.RecommendedPurviewLabel,
                    AlignmentStatus: rec.AlignmentStatus,
                    RemediationCommand: rec.RemediationCommand));
            }
        }

        var orderedMismatched = mismatched
            .OrderByDescending(static m => m.RiskScore)
            .ThenByDescending(static m => PspfLevels.Rank(m.RecommendedPspfLevel))
            .ThenBy(static m => m.AssetPath, StringComparer.Ordinal)
            .ToList();

        // Rounded down, so one wrong label among thousands never shows as 100%.
        var checkedAssets = assets.Count - notInspected;
        var alignmentPct = checkedAssets == 0 ? 0 : (int)((checkedAssets - actionRequired) * 100L / checkedAssets);

        return new LabellingAuditResponse(
            SchemaVersion: "riffle.labelling-audit.v1",
            WorkspaceId: workspaceId,
            OrganisationName: organisationName,
            ScanId: latestScan?.Id,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalAssets: assets.Count,
            SensitiveAssets: assets.Count(static a => a.IsSensitive),
            CompliantCount: compliant,
            UnlabelledCount: unlabelled,
            UnderLabelledCount: underLabelled,
            OverLabelledCount: overLabelled,
            ActionRequiredCount: actionRequired,
            AlignmentPercent: alignmentPct,
            MismatchedAssets: orderedMismatched,
            NotInspectedCount: notInspected);
    }

    public DataResidencyAuditResponse GetDataResidencyAudit(
        string workspaceId = "default",
        string organisationName = RiffleDefaults.Organisation,
        string? connectorFilter = null)
    {
        var policy = GetPolicy(workspaceId);
        var allowedRegions = policy.AllowedRegions is { Count: > 0 }
            ? policy.AllowedRegions
            : SovereignAustralianRegions;

        var latestScan = GetLatestScan(workspaceId);

        IEnumerable<ScannedAssetRecord> query = _store.ListAssets(workspaceId, latestScan?.Id);

        if (!string.IsNullOrWhiteSpace(connectorFilter) &&
            !connectorFilter.Equals("all", StringComparison.OrdinalIgnoreCase))
        {
            var normConn = connectorFilter.Trim();
            query = query.Where(a => a.ConnectorType.Equals(normConn, StringComparison.OrdinalIgnoreCase));
        }

        var assets = query.ToList();
        var regionMap = new Dictionary<string, (bool IsAllowed, int Total, int Sensitive, int Exposed, HashSet<string> Connectors)>(StringComparer.OrdinalIgnoreCase);
        var offshoreItems = new List<OffshoreSensitiveAssetItem>();
        var sensitiveCount = 0;
        var sovereignSensitive = 0;
        var offshoreSensitive = 0;
        var unknownSensitive = 0;

        foreach (var asset in assets)
        {
            // The scan judged the region against the policy of the time. Judge it again here so the
            // audit reflects the current policy.
            var isKnown = !string.IsNullOrWhiteSpace(asset.Region);
            var region = isKnown ? asset.Region! : AssuranceStatuses.UnknownRegion;
            var isOffshore = isKnown && !ExposureAnalyser.IsAllowedSovereignRegion(region, policy.AllowedRegions);

            if (!regionMap.TryGetValue(region, out var stats))
            {
                stats = (isKnown && !isOffshore, 0, 0, 0, new HashSet<string>(StringComparer.Ordinal));
            }

            stats.Total++;
            if (asset.IsSensitive) stats.Sensitive++;
            if (asset.IsExposed) stats.Exposed++;
            stats.Connectors.Add(asset.ConnectorType);
            regionMap[region] = stats;

            if (!asset.IsSensitive) continue;
            sensitiveCount++;

            if (isOffshore)
            {
                offshoreSensitive++;
                offshoreItems.Add(new OffshoreSensitiveAssetItem(
                    AssetId: asset.Id,
                    AssetName: asset.Name,
                    AssetPath: asset.Path,
                    RepositoryName: asset.RepositoryName,
                    ConnectorType: asset.ConnectorType,
                    Region: region,
                    RiskScore: asset.RiskScore,
                    RiskSeverity: asset.RiskSeverity,
                    HighestPspfLevel: asset.Classification.Pspf.HighestLevel,
                    DataClasses: asset.Classification.UniqueRuleIds,
                    MigrationGuidance: BuildOnshoreMigrationGuidance(asset)));
            }
            else if (isKnown)
            {
                sovereignSensitive++;
            }
            else
            {
                unknownSensitive++;
            }
        }

        var regions = regionMap
            .Select(static kv => new ResidencyRegionSummary(
                Region: kv.Key,
                IsSovereignAllowed: kv.Value.IsAllowed,
                TotalAssets: kv.Value.Total,
                SensitiveAssets: kv.Value.Sensitive,
                ExposedAssets: kv.Value.Exposed,
                Connectors: kv.Value.Connectors.OrderBy(static c => c, StringComparer.Ordinal).ToList()))
            .OrderBy(static r => r.IsSovereignAllowed ? 1 : 0)
            .ThenByDescending(static r => r.SensitiveAssets)
            .ThenBy(static r => r.Region, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var orderedOffshore = offshoreItems
            .OrderByDescending(static i => i.RiskScore)
            .ThenByDescending(static i => PspfLevels.Rank(i.HighestPspfLevel))
            .ThenBy(static i => i.AssetPath, StringComparer.Ordinal)
            .ToList();

        // Round down, so that 100% is only ever claimed when it is exactly true.
        var residencyPct = assets.Count == 0
            ? 0
            : sensitiveCount == 0 ? 100 : (int)Math.Floor(100.0 * sovereignSensitive / sensitiveCount);

        var complianceStatus = assets.Count == 0 ? AssuranceStatuses.NotAssessed
            : offshoreSensitive > 0 ? AssuranceStatuses.NonCompliant
            : unknownSensitive > 0 || latestScan?.SourceOutcomes?.Any(static o => SourceCoverageStatuses.IsUnresolved(o.Status)) == true ? AssuranceStatuses.Unverified
            : AssuranceStatuses.Compliant;

        return new DataResidencyAuditResponse(
            SchemaVersion: "riffle.residency-audit.v1",
            WorkspaceId: workspaceId,
            OrganisationName: organisationName,
            ScanId: latestScan?.Id,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            AllowedRegions: allowedRegions,
            TotalAssets: assets.Count,
            SensitiveAssets: sensitiveCount,
            SovereignSensitiveAssets: sovereignSensitive,
            OffshoreSensitiveAssets: offshoreSensitive,
            SovereignResidencyPercent: residencyPct,
            ComplianceStatus: complianceStatus,
            Regions: regions,
            OffshoreAssets: orderedOffshore,
            UnknownLocationSensitiveAssets: unknownSensitive);
    }

    private static string BuildOnshoreMigrationGuidance(ScannedAssetRecord asset) =>
        asset.ConnectorType switch
        {
            ConnectorTypes.AwsS3 => "Copy the bucket to Sydney (ap-southeast-2) or Melbourne (ap-southeast-4) with aws s3 sync, then delete the original and its older versions. A service control policy can stop new buckets being made elsewhere.",
            ConnectorTypes.AzureBlob => "Copy the container to an Australian region with azcopy, then delete the original. The Azure Policy \"Allowed locations\" can stop new accounts being made elsewhere.",
            ConnectorTypes.GcsBucket => "Copy the bucket to Sydney (australia-southeast1) or Melbourne (australia-southeast2) with gcloud storage rsync, then delete the original. The constraint gcp.resourceLocations can stop new buckets being made elsewhere.",
            _ => "Move it to a region your policy approves, or record why it may stay overseas (Privacy Act, APP 8.1).",
        };

    public IrapReadinessReport GetIrapReadinessReport(
        string workspaceId = "default",
        string organisationName = RiffleDefaults.Organisation)
    {
        var latestScan = GetLatestScan(workspaceId);
        var assets = _store.ListAssets(workspaceId, latestScan?.Id);
        var findings = _store.ListFindings(workspaceId);
        var openFindings = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
        var policy = _store.GetPolicy(workspaceId);
        var sla = ComputeSlaSummary(findings, policy);
        var audit = GetAuditLog(workspaceId, 1);
        var graph = GetGraph(workspaceId);
        var ndb = NdbTriageEvaluator.Evaluate(workspaceId, organisationName, latestScan?.Id, assets, findings, latestScan?.SourceOutcomes);
        var labelling = GetLabellingAudit(workspaceId, organisationName);

        var sensitiveAssets = assets.Where(static a => a.IsSensitive).ToList();
        var offshoreCount = sensitiveAssets.Count(static a => a.Exposures.Any(static e => e.Type == "offshore-region"));
        var unknownRegionCount = sensitiveAssets.Count(static a => string.IsNullOrWhiteSpace(a.Region));
        var unencryptedCount = sensitiveAssets.Count(static a => a.Exposures.Any(static e => e.Type == "unencrypted-storage"));
        var publicProtectedCount = sensitiveAssets.Count(static a =>
            PspfLevels.Rank(a.Classification.Pspf.HighestLevel) >= PspfLevels.Rank(PspfLevels.Protected) &&
            a.Exposures.Any(static e => PublicExposures.Contains(e.Type)));
        var publicAnySensitiveCount = sensitiveAssets.Count(static a =>
            a.Exposures.Any(static e => PublicExposures.Contains(e.Type)));
        var secretFindings = openFindings.Where(static f => f.DataClasses.Any(static r => r.StartsWith("SECRET-", StringComparison.Ordinal))).ToList();
        var exposedSecretFindings = secretFindings.Count(static f => f.Exposures.Count > 0 || f.Severity == Severities.Critical);
        var extOrAnonPrincipals = GetAccessIndex(workspaceId)?.ExternalOrAnonymousIdentities ?? graph.TopIdentities.Count(static i => i.Anonymous || i.External);
        var broadGroupFindings = openFindings.Count(static f => f.Exposures.Contains("overly-broad-group") || f.Exposures.Contains("tenant-wide-link"));

        var checks = new List<IrapReadinessCheck>
        {
            new(
                CheckId: "IRAP-01",
                Domain: "Hosting",
                ControlReference: "About Riffle itself",
                Title: "Riffle keeps its results on this server",
                Status: "pass",
                Weight: 10,
                Evidence: "Riffle sends no telemetry, and stores matches only in masked form.",
                Recommendation: "Keep Riffle inside your own environment."),
            new(
                CheckId: "IRAP-02",
                Domain: "Data Residency",
                ControlReference: "ISM-1572, PSPF Requirement 0111",
                Title: "Sensitive data is held in approved locations",
                Status: offshoreCount > 0 ? "fail" : unknownRegionCount > 0 ? "warning" : "pass",
                Weight: 10,
                Evidence: offshoreCount > 0
                    ? $"{Words.Count(offshoreCount, "sensitive item is", "sensitive items are")} held outside the approved regions."
                    : unknownRegionCount > 0
                        ? $"The location of {unknownRegionCount} of {Words.Count(sensitiveAssets.Count, "sensitive item")} is not known."
                        : sensitiveAssets.Count == 0 ? "No sensitive items were found." : $"{Words.Count(sensitiveAssets.Count, "sensitive item is", "sensitive items are")} held in approved regions, and none outside them.",
                Recommendation: offshoreCount == 0 && unknownRegionCount > 0
                    ? "Confirm where each of these sources is hosted and set its region."
                    : offshoreCount == 0
                    ? "Keep the approved regions in your policy up to date."
                    : "Move this data to an approved region, or record why it may be held overseas under APP 8.1."),
            new(
                CheckId: "IRAP-03",
                Domain: "Audit",
                ControlReference: "ISM-1815",
                Title: "Riffle's audit log has not been altered",
                Status: !audit.ChainVerified ? "fail" : audit.TotalEvents > 0 ? "pass" : "warning",
                Weight: 10,
                Evidence: audit.ChainVerified
                    ? $"Each of its {Words.Count(audit.TotalEvents, "entry", "entries")} is linked to the one before, and none has been changed."
                    : $"An entry has been changed or removed ({Words.Count(audit.TotalEvents, "entry", "entries")} checked).",
                Recommendation: "Export the audit log regularly, and check the copies with './Riffle.Server audit-verify'."),
            new(
                CheckId: "IRAP-04",
                Domain: "Information Protection",
                ControlReference: "ISM-0133, PSPF Requirement 0075",
                Title: "No sensitive data is open to the public",
                Status: publicProtectedCount > 0 ? "fail" : publicAnySensitiveCount > 0 ? "warning" : "pass",
                Weight: 10,
                Evidence: publicProtectedCount > 0
                    ? $"{Words.Count(publicProtectedCount, "item")} marked PROTECTED or higher can be opened by anyone, of {Words.Count(publicAnySensitiveCount, "sensitive item")} open to the public."
                    : publicAnySensitiveCount > 0
                        ? $"{Words.Count(publicAnySensitiveCount, "sensitive item")} can be opened by anyone. None is marked PROTECTED or higher."
                        : "No sensitive item can be opened without signing in.",
                Recommendation: "Remove public access now. Each finding lists the steps."),
            new(
                CheckId: "IRAP-05",
                Domain: "Protective Marking",
                ControlReference: "PSPF Requirement 0061",
                Title: "Labels match the content",
                Status: labelling.AlignmentPercent >= 90 ? "pass" : labelling.AlignmentPercent >= 60 ? "warning" : "fail",
                Weight: 10,
                Evidence: $"{labelling.AlignmentText} of labels match the content. {Words.Count(labelling.ActionRequiredCount, "item needs", "items need")} a label or a higher one, of {labelling.TotalAssets} scanned.",
                Recommendation: "Apply the suggested labels. They are listed under Compliance and reports."),
            new(
                CheckId: "IRAP-06",
                Domain: "Cryptography",
                ControlReference: "ISM-1080",
                Title: "Sensitive data is encrypted where it is stored",
                Status: unencryptedCount == 0 ? "pass" : "fail",
                Weight: 10,
                Evidence: unencryptedCount == 0
                    ? "No sensitive item was found in storage that reported no encryption."
                    : $"{Words.Count(unencryptedCount, "sensitive item is", "sensitive items are")} in storage that is not encrypted, or that accepts plain HTTP.",
                Recommendation: "Turn on encryption for each of these stores, and accept only HTTPS or TLS connections."),
            new(
                CheckId: "IRAP-07",
                Domain: "Credential Hygiene",
                ControlReference: "ISM-1402, ISM-1875",
                Title: "No credentials are stored in the clear",
                Status: exposedSecretFindings > 0 ? "fail" : secretFindings.Count > 0 ? "warning" : "pass",
                Weight: 10,
                Evidence: secretFindings.Count == 0 ? "No open finding shows a credential." : $"{Words.Count(secretFindings.Count, "open finding shows", "open findings show")} a credential, {exposedSecretFindings} of them critical or exposed.",
                Recommendation: "Change each exposed credential now, and keep the new one in a secrets manager. './Riffle.Server classify --fail-on high' can stop new ones in a build."),
            new(
                CheckId: "IRAP-08",
                Domain: "Access Control",
                ControlReference: "ISM-1852, PSPF Requirement 0131",
                Title: "Access is limited to people who need it",
                Status: extOrAnonPrincipals > 0 ? "fail" : broadGroupFindings > 0 ? "warning" : "pass",
                Weight: 10,
                Evidence: $"{Words.Count(extOrAnonPrincipals, "outside or public identity", "outside or public identities")} can reach sensitive items, and {Words.Count(broadGroupFindings, "open finding shows", "open findings show")} access for a large group.",
                Recommendation: "Review who can reach each item, and replace wide access with groups that hold only the people who need it."),
            new(
                CheckId: "IRAP-09",
                Domain: "Operational Governance",
                ControlReference: "Your own remediation targets",
                Title: "Findings are fixed on time",
                Status: (sla.BreachedCriticalCount > 0 || sla.BreachedHighCount > 0) ? "fail" : sla.BreachedCount > 0 ? "warning" : "pass",
                Weight: 10,
                Evidence: sla.BreachedCount == 0
                    ? "No finding is overdue."
                    : $"{Words.Count(sla.BreachedCount, "finding is", "findings are")} overdue ({sla.BreachedCriticalCount} critical, {sla.BreachedHighCount} high). The oldest has been open for {Words.Count(sla.OldestOpenDays, "day")}.",
                Recommendation: "Fix overdue findings first. Due and overdue under Findings lists them."),
            new(
                CheckId: "IRAP-10",
                Domain: "Privacy Incident Readiness",
                ControlReference: "Privacy Act 1988, Part IIIC",
                Title: "No sign of a notifiable data breach",
                Status: ndb.RiskTier is "likely-eligible" or "expedited-assessment" ? "fail" : ndb.RiskTier == "containment-monitoring" ? "warning" : "pass",
                Weight: 10,
                Evidence: $"{Words.Count(ndb.ExposedPersonalInfoAssets, "item holds", "items hold")} exposed personal information.",
                Recommendation: "Contain the exposure, and assess it within 30 days (Privacy Act, s.26WH)."),
        };

        // Without evidence every check about the data would pass by default.
        if (assets.Count == 0)
        {
            checks = checks
                .Select(static c => c.CheckId is "IRAP-01" or "IRAP-03"
                    ? c
                    : c with { Status = "warning", Evidence = "No scan has inspected any data yet, so this has not been assessed.", Recommendation = "Add a data source and run a scan." })
                .ToList();
        }

        else if (latestScan?.SourceOutcomes?.Where(static o => SourceCoverageStatuses.IsUnresolved(o.Status)).Select(static o => o.SourceName).ToList() is { Count: > 0 } unresolved)
        {
            // A pass needs evidence from every source, and these could hold what the check looks for.
            checks = checks
                .Select(c => c.Status != "pass" || c.CheckId is "IRAP-01" or "IRAP-03"
                    ? c
                    : c with { Status = "warning", Evidence = $"{c.Evidence} Not verified, because {Words.Count(unresolved.Count, "source has", "sources have")} not been fully checked: {string.Join(", ", unresolved)}." })
                .ToList();
        }

        var passed = checks.Count(static c => c.Status == "pass");
        var warning = checks.Count(static c => c.Status == "warning");
        var failed = checks.Count(static c => c.Status == "fail");
        var score = checks.Sum(static c => c.Status == "pass" ? c.Weight : c.Status == "warning" ? c.Weight / 2 : 0);
        var band = assets.Count == 0
            ? AssuranceStatuses.NotAssessed
            : score >= 80 && failed == 0
            ? "assessment-ready"
            : score >= 50
                ? "remediation-required"
                : "critical-gaps";

        return new IrapReadinessReport(
            SchemaVersion: "riffle.irap-readiness.v1",
            WorkspaceId: workspaceId,
            OrganisationName: organisationName,
            ScanId: latestScan?.Id,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            OverallScore: score,
            ReadinessBand: band,
            PassedCount: passed,
            WarningCount: warning,
            FailedCount: failed,
            Checks: checks);
    }

    public FleetIrapSummaryResponse GetFleetIrapSummary(
        string organisationName = RiffleDefaults.Organisation)
    {
        var workspaceIds = _store.ListWorkspaces()
            .Union(["default"], StringComparer.Ordinal)
            .OrderBy(static w => w, StringComparer.Ordinal)
            .ToList();

        var rows = new List<FleetIrapWorkspaceRow>(workspaceIds.Count);
        foreach (var ws in workspaceIds)
        {
            var irap = GetIrapReadinessReport(ws, organisationName);
            var labelling = GetLabellingAudit(ws, organisationName);
            var findings = _store.ListFindings(ws);
            var openFindings = findings.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
            var policy = _store.GetPolicy(ws);
            var sla = ComputeSlaSummary(findings, policy);
            var latestScan = GetLatestScan(ws);

            rows.Add(new FleetIrapWorkspaceRow(
                WorkspaceId: ws,
                IrapScore: irap.OverallScore,
                ReadinessBand: irap.ReadinessBand,
                PassedGates: irap.PassedCount,
                WarningGates: irap.WarningCount,
                FailedGates: irap.FailedCount,
                LabellingAlignmentPercent: labelling.AlignmentPercent,
                OpenCriticalFindings: openFindings.Count(static f => f.Severity == Severities.Critical),
                OpenHighFindings: openFindings.Count(static f => f.Severity == Severities.High),
                BreachedSlaFindings: sla.BreachedCount,
                LatestScanAt: latestScan?.CompletedAt ?? latestScan?.StartedAt));
        }

        var ordered = rows
            .OrderBy(static r => r.IrapScore)
            .ThenByDescending(static r => r.FailedGates)
            .ThenBy(static r => r.WorkspaceId, StringComparer.Ordinal)
            .ToList();

        var avgScore = ordered.Count == 0
            ? 100
            : (int)Math.Round(ordered.Average(static r => (double)r.IrapScore));

        return new FleetIrapSummaryResponse(
            SchemaVersion: "riffle.fleet-irap-summary.v1",
            OrganisationName: organisationName,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalWorkspaces: ordered.Count,
            AverageIrapScore: avgScore,
            AssessmentReadyWorkspaces: ordered.Count(static r => r.ReadinessBand == "assessment-ready"),
            RemediationRequiredWorkspaces: ordered.Count(static r => r.ReadinessBand == "remediation-required"),
            CriticalGapsWorkspaces: ordered.Count(static r => r.ReadinessBand == "critical-gaps"),
            LowestScoringWorkspaceId: ordered.FirstOrDefault()?.WorkspaceId,
            Workspaces: ordered);
    }

    public FleetResidencySummaryResponse GetFleetResidencySummary(
        string organisationName = RiffleDefaults.Organisation)
    {
        var workspaceIds = _store.ListWorkspaces()
            .Union(["default"], StringComparer.Ordinal)
            .OrderBy(static w => w, StringComparer.Ordinal)
            .ToList();

        var rows = new List<FleetResidencyWorkspaceRow>(workspaceIds.Count);
        var allOffshoreRegions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ws in workspaceIds)
        {
            var audit = GetDataResidencyAudit(ws, organisationName);
            var latestScan = GetLatestScan(ws);
            var wsOffshoreRegions = audit.Regions
                .Where(static r => !r.IsSovereignAllowed && r.SensitiveAssets > 0 && r.Region != AssuranceStatuses.UnknownRegion)
                .Select(static r => r.Region)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(static r => r, StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var reg in wsOffshoreRegions)
            {
                allOffshoreRegions.Add(reg);
            }

            rows.Add(new FleetResidencyWorkspaceRow(
                WorkspaceId: ws,
                ComplianceStatus: audit.ComplianceStatus,
                SovereignResidencyPercent: audit.SovereignResidencyPercent,
                TotalAssets: audit.TotalAssets,
                SensitiveAssets: audit.SensitiveAssets,
                SovereignSensitiveAssets: audit.SovereignSensitiveAssets,
                OffshoreSensitiveAssets: audit.OffshoreSensitiveAssets,
                OffshoreRegions: wsOffshoreRegions,
                AllowedRegions: audit.AllowedRegions,
                LatestScanAt: latestScan?.CompletedAt ?? latestScan?.StartedAt,
                UnknownLocationSensitiveAssets: audit.UnknownLocationSensitiveAssets));
        }

        var ordered = rows
            .OrderByDescending(static r => r.OffshoreSensitiveAssets)
            .ThenByDescending(static r => r.UnknownLocationSensitiveAssets)
            .ThenBy(static r => r.SovereignResidencyPercent)
            .ThenBy(static r => r.WorkspaceId, StringComparer.Ordinal)
            .ToList();

        var totalSensitive = ordered.Sum(static r => r.SensitiveAssets);
        var totalSovereign = ordered.Sum(static r => r.SovereignSensitiveAssets);
        var totalOffshore = ordered.Sum(static r => r.OffshoreSensitiveAssets);
        var fleetPct = ordered.All(static r => r.TotalAssets == 0)
            ? 0
            : totalSensitive == 0 ? 100 : (int)Math.Floor(100.0 * totalSovereign / totalSensitive);

        return new FleetResidencySummaryResponse(
            SchemaVersion: "riffle.fleet-residency-summary.v1",
            OrganisationName: organisationName,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"),
            TotalWorkspaces: ordered.Count,
            CompliantWorkspaces: ordered.Count(static r => r.ComplianceStatus == "compliant"),
            NonCompliantWorkspaces: ordered.Count(static r => r.ComplianceStatus == "non-compliant"),
            TotalSensitiveAssets: totalSensitive,
            TotalSovereignSensitiveAssets: totalSovereign,
            TotalOffshoreSensitiveAssets: totalOffshore,
            FleetSovereignResidencyPercent: fleetPct,
            HighestOffshoreWorkspaceId: ordered.FirstOrDefault(static r => r.OffshoreSensitiveAssets > 0)?.WorkspaceId,
            OffshoreRegionsObserved: allOffshoreRegions.OrderBy(static r => r, StringComparer.OrdinalIgnoreCase).ToList(),
            Workspaces: ordered,
            UnverifiedWorkspaces: ordered.Count(static r => r.ComplianceStatus is AssuranceStatuses.Unverified or AssuranceStatuses.NotAssessed),
            TotalUnknownLocationSensitiveAssets: ordered.Sum(static r => r.UnknownLocationSensitiveAssets));
    }

    /// <param name="listed">How many findings to list, open ones first and then by risk. The counts cover them all.</param>
    public ComplianceControlDrilldownResponse? GetComplianceControlDrilldown(
        string controlId,
        string workspaceId = "default",
        int listed = ResultSearch.UsualPage)
    {
        if (string.IsNullOrWhiteSpace(controlId)) return null;
        var def = ComplianceCatalogue.Controls.FirstOrDefault(
            c => c.ControlId.Equals(controlId.Trim(), StringComparison.OrdinalIgnoreCase));
        if (def is null) return null;

        var allFindings = _store.ListFindings(workspaceId);
        var matching = allFindings
            .Where(f => def.Applies(ComplianceEvaluator.FactsOf(f)))
            .ToList();

        var openMatching = matching.Where(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview).ToList();
        var remediatedCount = matching.Count(static f => f.Status == FindingStatuses.Remediated);
        var acceptedCount = matching.Count(static f => f.Status is FindingStatuses.AcceptedRisk or FindingStatuses.FalsePositive or FindingStatuses.Ignored);

        var latestScan = GetLatestScan(workspaceId);
        var inspected = latestScan is null ? 0 : latestScan.AssetsScanned + latestScan.AssetsCarriedForward;
        var status = ComplianceEvaluator.StatusOf(def, openMatching, ComplianceEvaluator.WhenNothingFound(latestScan?.Id, inspected, latestScan?.SourceOutcomes));

        var seenCmds = new HashSet<string>(StringComparer.Ordinal);
        var priorityCmds = new List<RemediationCommand>();
        var items = new List<ControlDrilldownFindingItem>();

        foreach (var f in matching
                     .OrderByDescending(static f => f.Status is FindingStatuses.Open or FindingStatuses.InReview ? 1 : 0)
                     .ThenByDescending(static f => f.RiskScore)
                     .ThenBy(static f => f.AssetPath, StringComparer.Ordinal)
                     .Take(listed))
        {
            var playbook = RemediationPlaybookBuilder.Build(f);
            var primaryCmd = playbook.Commands.FirstOrDefault()?.Command;

            if (f.Status is FindingStatuses.Open or FindingStatuses.InReview)
            {
                foreach (var cmd in playbook.Commands)
                {
                    if (priorityCmds.Count >= 10) break;
                    var sig = $"{cmd.Platform}|{cmd.Title}|{cmd.Command}";
                    if (seenCmds.Add(sig))
                    {
                        priorityCmds.Add(cmd);
                    }
                }
            }

            items.Add(new ControlDrilldownFindingItem(
                FindingId: f.Id,
                Severity: f.Severity,
                Status: f.Status,
                RiskScore: f.RiskScore,
                ConnectorType: f.ConnectorType,
                RepositoryName: f.RepositoryName,
                AssetName: f.AssetName,
                AssetPath: f.AssetPath,
                HighestPspfLevel: f.PspfLevel,
                DataClasses: f.DataClasses,
                ExposureTypes: f.Exposures,
                PrimaryRemediationCommand: primaryCmd));
        }

        var frameworkLabel = ComplianceCatalogue.FrameworkLabels.TryGetValue(def.Framework, out var lbl)
            ? lbl
            : def.Framework;

        return new ComplianceControlDrilldownResponse(
            SchemaVersion: "riffle.compliance-control-drilldown.v1",
            WorkspaceId: workspaceId,
            Framework: def.Framework,
            FrameworkLabel: frameworkLabel,
            ControlId: def.ControlId,
            Section: def.Section,
            Title: def.Title,
            Obligation: def.Obligation,
            Status: status,
            OpenFindingCount: openMatching.Count,
            RemediatedFindingCount: remediatedCount,
            AcceptedOrSuppressedCount: acceptedCount,
            AffectedConnectors: openMatching.Select(static f => f.ConnectorType).Distinct(StringComparer.Ordinal).OrderBy(static c => c, StringComparer.Ordinal).ToList(),
            AffectedRepositories: openMatching.Select(static f => f.RepositoryName).Distinct(StringComparer.Ordinal).OrderBy(static r => r, StringComparer.Ordinal).ToList(),
            Findings: items,
            PriorityRemediationCommands: priorityCmds,
            GeneratedAt: DateTimeOffset.UtcNow.ToString("O"));
    }

    private const string LabelNotInspected = "not-inspected";

    internal static AssetLabelRecommendation EvaluateAssetLabelRecommendation(ScannedAssetRecord asset)
    {
        var rules = new HashSet<string>(asset.Classification.UniqueRuleIds, StringComparer.Ordinal);
        var contentLevel = asset.Classification.Pspf.HighestLevel;
        var caveats = new HashSet<string>(asset.Classification.Pspf.Caveats, StringComparer.OrdinalIgnoreCase);
        var rationale = new List<string>();

        var recLevel = contentLevel ?? PspfLevels.Official;
        if (contentLevel is not null)
        {
            rationale.Add($"The document itself is marked {contentLevel}.");
        }

        var hasSecrets = rules.Any(static r => r.StartsWith("SECRET-", StringComparison.Ordinal));
        var hasHighHarmPii = rules.Overlaps([
            ClassifierRuleIds.AuTfn,
            ClassifierRuleIds.AuMedicare,
            ClassifierRuleIds.AuIhi,
            ClassifierRuleIds.AuHpi,
            ClassifierRuleIds.AuPassport,
            ClassifierRuleIds.AuDva,
            ClassifierRuleIds.AuCrn,
            ClassifierRuleIds.AuNdis,
            ClassifierRuleIds.AuVisaGrant,
            ClassifierRuleIds.AuDin,
            ClassifierRuleIds.HealthInformation,
            ClassifierRuleIds.SensitiveInformation,
        ]);
        var hasFinancialOrLicence = rules.Overlaps([
            ClassifierRuleIds.AuBsbAccount,
            ClassifierRuleIds.PaymentCardLuhn,
            ClassifierRuleIds.AuSuperUsi,
            ClassifierRuleIds.AuDriverLicence,
            ClassifierRuleIds.ContactDetails,
            ClassifierRuleIds.AuStudentId,
        ]);

        if (hasSecrets)
        {
            if (PspfLevels.Rank(recLevel) < PspfLevels.Rank(PspfLevels.OfficialSensitive)) recLevel = PspfLevels.OfficialSensitive;
            rationale.Add("It contains credentials. Change them and move them to a secrets manager, because a label does not protect them.");
        }

        if (hasHighHarmPii)
        {
            caveats.Add("PERSONAL PRIVACY");
            if (PspfLevels.Rank(recLevel) < PspfLevels.Rank(PspfLevels.OfficialSensitive))
            {
                recLevel = PspfLevels.OfficialSensitive;
            }

            rationale.Add("It contains government identifiers or health information. If they were disclosed, the people they are about could be harmed.");
        }
        else if (hasFinancialOrLicence && PspfLevels.Rank(recLevel) < PspfLevels.Rank(PspfLevels.OfficialSensitive))
        {
            recLevel = PspfLevels.OfficialSensitive;
            caveats.Add("PERSONAL PRIVACY");
            rationale.Add("It contains contact, banking, payment, superannuation or driver licence details.");
        }

        // Finding nothing in a file that was never read says nothing about its label.
        var contentUnknown = rationale.Count == 0 &&
                             (asset.InspectionStatus is InspectionStatuses.Unreadable or InspectionStatuses.NotInspected);
        if (contentUnknown)
        {
            rationale.Add("The content could not be read, so no label can be suggested. Check this file by hand.");
        }
        else if (rationale.Count == 0)
        {
            rationale.Add("No personal identifiers, credentials or protective markings were found, so OFFICIAL is enough.");
        }

        var orderedCaveats = caveats.OrderBy(static c => c, StringComparer.Ordinal).ToList();
        var purviewLabel = orderedCaveats.Count > 0 && recLevel != PspfLevels.Official
            ? $"{recLevel} ({string.Join(", ", orderedCaveats.Take(2))})"
            : recLevel;

        var declaredNorm = PspfLevels.TryParseLabel(asset.DeclaredLabel);
        var declaredRank = PspfLevels.Rank(declaredNorm);
        var recRank = PspfLevels.Rank(recLevel);

        string alignment;
        bool actionRequired;
        if (contentUnknown)
        {
            alignment = LabelNotInspected;
            actionRequired = false;
        }
        else if (string.IsNullOrWhiteSpace(declaredNorm))
        {
            if (recRank > PspfLevels.Rank(PspfLevels.Official))
            {
                alignment = "unlabelled";
                actionRequired = true;
                rationale.Add($"It has no label. Apply {purviewLabel}, so that people and systems know how to handle it.");
            }
            else
            {
                alignment = "compliant";
                actionRequired = false;
            }
        }
        else if (declaredRank < recRank)
        {
            alignment = "under-labelled";
            actionRequired = true;
            rationale.Add($"Its label says {declaredNorm}, and what is in it needs {recLevel}.");
        }
        else if (declaredRank > recRank)
        {
            alignment = "over-labelled";
            actionRequired = false;
            rationale.Add($"Its label says {declaredNorm}, which is higher than what was found in it needs ({recLevel}). Keep the label unless the owner agrees to lower it.");
        }
        else
        {
            alignment = "compliant";
            actionRequired = false;
        }

        var safePath = asset.Path.Replace("'", "", StringComparison.Ordinal);
        var cmd = asset.ConnectorType switch
        {
            ConnectorTypes.M365SharePoint or ConnectorTypes.M365TeamsMail =>
                $"# Apply the '{purviewLabel}' sensitivity label to a synced or downloaded copy.\n# 'Get-Label | Format-Table Name, Guid' lists the label IDs.\nSet-FileLabel -Path '<LOCAL COPY OF {safePath}>' -LabelId '<LABEL ID>'",
            ConnectorTypes.AwsS3 =>
                $"# This replaces every tag on the object. List the current tags first, and add any you want to keep.\naws s3api get-object-tagging --bucket '<BUCKET>' --key '{safePath.TrimStart('/')}'\naws s3api put-object-tagging --bucket '<BUCKET>' --key '{safePath.TrimStart('/')}' --tagging '{{\"TagSet\":[{{\"Key\":\"PSPF\",\"Value\":\"{recLevel}\"}}]}}'",
            ConnectorTypes.AzureBlob =>
                $"# This replaces all metadata on the blob. Show the current metadata first, and add any you want to keep.\naz storage blob metadata show --account-name '<ACCOUNT>' --container-name '<CONTAINER>' --name '{safePath.TrimStart('/')}' --auth-mode login\naz storage blob metadata update --account-name '<ACCOUNT>' --container-name '<CONTAINER>' --name '{safePath.TrimStart('/')}' --metadata PSPF='{recLevel}' --auth-mode login",
            ConnectorTypes.GcsBucket =>
                $"# Record the PSPF level on the object. Other metadata is kept.\ngcloud storage objects update 'gs://<BUCKET>/{safePath.TrimStart('/')}' --update-custom-metadata=pspf='{recLevel}'",
            _ =>
                $"# Apply PSPF protective marking banner '{recLevel}'{(orderedCaveats.Count > 0 ? $" // {string.Join(" // ", orderedCaveats)}" : "")} and restrict repository ACLs for '{safePath}'.",
        };

        return new AssetLabelRecommendation(
            SchemaVersion: "riffle.label-recommendation.v1",
            AssetId: asset.Id,
            AssetName: asset.Name,
            RepositoryName: asset.RepositoryName,
            ConnectorType: asset.ConnectorType,
            CurrentDeclaredLabel: asset.DeclaredLabel,
            ContentDetectedPspfLevel: contentLevel,
            RecommendedPspfLevel: recLevel,
            RecommendedPurviewLabel: purviewLabel,
            RecommendedCaveats: orderedCaveats,
            AlignmentStatus: alignment,
            ActionRequired: actionRequired,
            Rationale: rationale,
            RemediationCommand: cmd);
    }

    private static string? ResolveDemoFixturesPath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath) && Directory.Exists(explicitPath))
        {
            return Path.GetFullPath(explicitPath);
        }

        var candidates = new[]
        {
            Path.Combine(Directory.GetCurrentDirectory(), "fixtures", "demo-tenancy"),
            Path.Combine(AppContext.BaseDirectory, "fixtures", "demo-tenancy"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "fixtures", "demo-tenancy")),
        };

        return candidates.FirstOrDefault(Directory.Exists);
    }
}
