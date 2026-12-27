using Riffle.Connectors;
using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>Raised when no targeted source could be observed, so there is no new posture to report.</summary>
public sealed class ScanSourcesUnavailableException(string message, IReadOnlyList<ScanSourceOutcome> outcomes)
    : InvalidOperationException(message)
{
    public IReadOnlyList<ScanSourceOutcome> Outcomes { get; } = outcomes;
}

/// <summary>
/// What a scan knows about one source: items observed now, plus last known items that could not be
/// confirmed. Carrying unconfirmed items forward is what stops an expired credential or a network
/// fault from being reported as a successful clean-up.
/// </summary>
internal sealed record SourceObservation(
    DataSourceConfig Source,
    string Status,
    ConnectorInventory? Inventory,
    HashSet<string> CarriedAssetIds,
    IReadOnlyList<CoverageGap> Gaps,
    string? SnapshotCollectedAt = null,
    string? ErrorMessage = null,
    ScanSourceOutcome? LastOutcome = null)
{
    private const string EmptyResultMarker = "returned no items";

    /// <summary>
    /// Metadata that later scans need for shadow-data and label checks. Everything else is dropped
    /// before a snapshot is stored, because connectors keep raw content in metadata while scanning.
    /// </summary>
    private static readonly HashSet<string> PersistableMetadata = new(StringComparer.Ordinal)
    {
        "gitHistoricalCommit", "gitCommitSha", "gitDeletedFromHead", "sensitivityLabelId", "sensitivityLabel",
    };

    public bool ObservedNow => Status is SourceCoverageStatuses.Complete or SourceCoverageStatuses.Partial;

    public static async Task<SourceObservation> CollectAsync(
        DataSourceConfig source,
        IDataConnector connector,
        int maxSampleBytes,
        HttpMessageHandler? httpHandler,
        ConnectorInventory? snapshot,
        ScanSourceOutcome? previousOutcome,
        CancellationToken cancellationToken)
    {
        var recorder = new CoverageRecorder();
        ConnectorInventory fresh;
        try
        {
            fresh = await connector.DiscoverAsync(
                new ConnectorContext(source, maxSampleBytes, httpHandler, recorder),
                cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            return FromSnapshot(
                source,
                SourceCoverageStatuses.Failed,
                snapshot,
                recorder.Summarise(includeMissing: true),
                ex.Message);
        }

        fresh = fresh with { Repositories = StateOnlyKnownLocations(fresh.Repositories, source, connector) };
        if (!connector.SharesAccounts) fresh = KeepAccountsApart(fresh, source);
        var gaps = new List<CoverageGap>(recorder.Summarise());
        gaps.AddRange(fresh.Gaps ?? []);

        if (snapshot is not null) fresh = fresh with { Repositories = HoldUnverifiedPosture(fresh.Repositories, snapshot) };

        // An unmounted share or a revoked listing permission often looks like an empty store.
        // Believe it only when a second scan in a row agrees.
        if (fresh.Assets.Count == 0 && snapshot is { Assets.Count: > 0 })
        {
            var alreadySeenEmpty = previousOutcome?.Gaps.Any(static g => g.Detail.Contains(EmptyResultMarker, StringComparison.Ordinal)) == true;
            if (!alreadySeenEmpty || recorder.AnyFailure)
            {
                gaps.Add(new CoverageGap(
                    CoverageScopes.Inventory,
                    $"The source {EmptyResultMarker}, but {snapshot.Assets.Count} were known previously. Existing findings are held until another scan confirms this."));
            }
        }

        if (!gaps.Any(static g => g.Scope == CoverageScopes.Inventory) || snapshot is null)
        {
            var status = gaps.Count == 0 ? SourceCoverageStatuses.Complete : SourceCoverageStatuses.Partial;
            return new SourceObservation(source, status, fresh, new HashSet<string>(StringComparer.Ordinal), gaps);
        }

        // Some of the listing failed: keep the last known state of anything that was not listed.
        var seenAssets = fresh.Assets.Select(static a => a.Id).ToHashSet(StringComparer.Ordinal);
        var seenRepositories = fresh.Repositories.Select(static r => r.Id).ToHashSet(StringComparer.Ordinal);
        var seenPrincipals = fresh.Principals.Select(static p => p.Id).ToHashSet(StringComparer.Ordinal);
        var carried = snapshot.Assets.Where(a => !seenAssets.Contains(a.Id)).ToList();

        return new SourceObservation(
            source,
            SourceCoverageStatuses.Partial,
            fresh with
            {
                Assets = [.. fresh.Assets, .. carried],
                Repositories = [.. fresh.Repositories, .. snapshot.Repositories.Where(r => !seenRepositories.Contains(r.Id))],
                Principals = [.. fresh.Principals, .. snapshot.Principals.Where(p => !seenPrincipals.Contains(p.Id))],
            },
            carried.Select(static a => a.Id).ToHashSet(StringComparer.Ordinal),
            gaps,
            carried.Count > 0 ? snapshot.CollectedAt : null);
    }

    /// <summary>
    /// Removes any location that nobody has stated. Many connectors fill in an Australian region by
    /// default, which would certify offshore services as onshore.
    /// </summary>
    private static List<RepositoryRecord> StateOnlyKnownLocations(IReadOnlyList<RepositoryRecord> repositories, DataSourceConfig source, IDataConnector connector)
    {
        var assumed = !connector.ObservesLocation &&
                      !SourceModes.IsSample(source.Settings.Mode) &&
                      string.IsNullOrWhiteSpace(source.Settings.Region);
        return repositories
            .Select(r => assumed || string.IsNullOrWhiteSpace(r.Region) || r.Region.Equals("unknown", StringComparison.OrdinalIgnoreCase) ? r with { Region = null } : r)
            .ToList();
    }

    /// <summary>
    /// Adds the server to the identifier of every account on it, so that accounts with the same name
    /// on two servers are not taken for one person with the access of both.
    /// </summary>
    private static ConnectorInventory KeepAccountsApart(ConnectorInventory inventory, DataSourceConfig source)
    {
        if (SourceModes.IsSample(source.Settings.Mode) || !Uri.TryCreate(source.Settings.EndpointUrl, UriKind.Absolute, out var server)) return inventory;

        // Anyone who has not signed in is the same everywhere.
        var everywhere = inventory.Principals.Where(static p => p.Type.StartsWith("anonymous", StringComparison.Ordinal)).Select(static p => p.Id).ToHashSet(StringComparer.Ordinal);

        // Many items share one list of grants, and must go on sharing it.
        var done = new Dictionary<IReadOnlyList<AccessGrant>, IReadOnlyList<AccessGrant>>(ReferenceEqualityComparer.Instance);
        return inventory with
        {
            Principals = [.. inventory.Principals.Select(p => p with { Id = OnServer(p.Id), MemberIds = p.MemberIds?.Select(OnServer).ToList() })],
            Repositories = [.. inventory.Repositories.Select(r => r with { Grants = Grants(r.Grants) })],
            Assets = [.. inventory.Assets.Select(a => a with { Grants = Grants(a.Grants), OwnerPrincipalId = a.OwnerPrincipalId is { } owner ? OnServer(owner) : null })],
        };

        string OnServer(string id) => everywhere.Contains(id) ? id : $"{id}@{server.Authority}";

        IReadOnlyList<AccessGrant> Grants(IReadOnlyList<AccessGrant> grants)
        {
            if (!done.TryGetValue(grants, out var known)) done[grants] = known = grants.Select(g => g with { PrincipalId = OnServer(g.PrincipalId) }).ToList();
            return known;
        }
    }

    /// <summary>
    /// Keeps the last known exposure of a repository whose settings could not all be read, so losing
    /// a permission never makes a public bucket look private.
    /// </summary>
    private static List<RepositoryRecord> HoldUnverifiedPosture(IReadOnlyList<RepositoryRecord> fresh, ConnectorInventory snapshot)
    {
        var known = snapshot.Repositories.GroupBy(static r => r.Id, StringComparer.Ordinal).ToDictionary(static g => g.Key, static g => g.First(), StringComparer.Ordinal);
        return fresh.Select(repository =>
        {
            var unverified = repository.UnverifiedPosture ?? [];
            if (!unverified.Any(static p => p != "encryption") || !known.TryGetValue(repository.Id, out var last)) return repository;
            var current = repository.Grants.Select(static g => g.Id).ToHashSet(StringComparer.Ordinal);
            return repository with
            {
                PublicAccessEnabled = repository.PublicAccessEnabled || last.PublicAccessEnabled,
                PublicAccessReason = repository.PublicAccessReason ?? last.PublicAccessReason,
                Encrypted = repository.Encrypted && last.Encrypted,
                Grants = [.. repository.Grants, .. last.Grants.Where(g => !current.Contains(g.Id) && (g.Anonymous || g.External))],
            };
        }).ToList();
    }

    public static SourceObservation FromSnapshot(
        DataSourceConfig source,
        string status,
        ConnectorInventory? snapshot,
        IReadOnlyList<CoverageGap>? gaps = null,
        string? errorMessage = null) =>
        new(
            source,
            status,
            snapshot,
            snapshot?.Assets.Select(static a => a.Id).ToHashSet(StringComparer.Ordinal) ?? new HashSet<string>(StringComparer.Ordinal),
            gaps ?? [],
            snapshot?.CollectedAt,
            errorMessage);

    /// <summary>A source this scan was not asked to look at, with what the last scan of it found.</summary>
    public static SourceObservation NotTargeted(DataSourceConfig source, ConnectorInventory? snapshot, ScanSourceOutcome? lastOutcome) =>
        FromSnapshot(source, SourceCoverageStatuses.NotTargeted, snapshot) with { LastOutcome = lastOutcome };

    public static ScanSourceOutcome NeverObserved(DataSourceConfig source) =>
        new(source.Id, source.Name, source.ConnectorType, SourceCoverageStatuses.NeverObserved, 0, 0, 0, [], Targeted: false, SampleData: SourceModes.HoldsSampleData(source.Settings));

    /// <summary>The form of this inventory that is safe to keep on disk.</summary>
    public ConnectorInventory ToPersistableSnapshot() =>
        Inventory! with
        {
            Warnings = [],
            Gaps = null,
            Assets = Inventory.Assets
                .Select(static a => a.Metadata is null
                    ? a
                    : a with
                    {
                        Metadata = a.Metadata
                            .Where(static kv => PersistableMetadata.Contains(kv.Key))
                            .ToDictionary(StringComparer.Ordinal),
                    })
                .ToList(),
            Repositories = Inventory.Repositories
                .Select(static r => r with { Tags = new Dictionary<string, string>(StringComparer.Ordinal) })
                .ToList(),
        };

    public ScanSourceOutcome ToOutcome(int unreadable, string scannedAt)
    {
        if (Status == SourceCoverageStatuses.NotTargeted)
        {
            if (LastOutcome is null && Inventory is null) return NeverObserved(Source);
            var unresolved = LastOutcome is not null && SourceCoverageStatuses.IsUnresolved(LastOutcome.Status) ? LastOutcome : null;
            return new ScanSourceOutcome(
                Source.Id,
                Source.Name,
                Source.ConnectorType,
                unresolved?.Status ?? SourceCoverageStatuses.NotTargeted,
                AssetsObserved: 0,
                AssetsUnreadable: unresolved?.AssetsUnreadable ?? 0,
                AssetsCarriedForward: CarriedAssetIds.Count,
                Gaps: unresolved?.Gaps ?? [],
                SnapshotCollectedAt: SnapshotCollectedAt,
                ErrorMessage: unresolved?.ErrorMessage,
                Targeted: false,
                AttemptedAt: LastOutcome?.AttemptedAt ?? SnapshotCollectedAt,
                SampleData: SourceModes.HoldsSampleData(Source.Settings));
        }

        var gaps = Gaps.ToList();
        if (unreadable > 0)
        {
            gaps.Add(new CoverageGap(CoverageScopes.Content, "Item content could not be read", Count: unreadable));
        }

        var total = Inventory?.Assets.Count ?? 0;
        return new ScanSourceOutcome(
            SourceId: Source.Id,
            SourceName: Source.Name,
            ConnectorType: Source.ConnectorType,
            Status: Status == SourceCoverageStatuses.Complete && unreadable > 0 ? SourceCoverageStatuses.Partial : Status,
            AssetsObserved: ObservedNow ? total - CarriedAssetIds.Count : 0,
            AssetsUnreadable: unreadable,
            AssetsCarriedForward: CarriedAssetIds.Count,
            Gaps: gaps,
            SnapshotCollectedAt: SnapshotCollectedAt,
            ErrorMessage: ErrorMessage,
            AttemptedAt: scannedAt,
            SampleData: SourceModes.HoldsSampleData(Source.Settings));
    }
}
