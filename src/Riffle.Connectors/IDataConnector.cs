using Riffle.Core.Models;

namespace Riffle.Connectors;

public sealed record ConnectorContext(
    DataSourceConfig Source,
    int MaxSampleBytes = 2 * 1024 * 1024,
    HttpMessageHandler? HttpHandler = null,
    CoverageRecorder? Coverage = null)
{
    /// <summary>How many items to list per bucket, container, or drive before stopping.</summary>
    public int MaxItemsPerRepository => Math.Clamp(Source.Settings.MaxItemsPerRepository ?? 5_000, 1, 1_000_000);

    /// <summary>How many rows to read from each table, which is a sample of most tables.</summary>
    public int SampleRows => Math.Clamp(Source.Settings.MaxSampleRows ?? 200, 1, 10_000);

    public CoverageGap ListingStoppedAtLimit(string repositoryName) => new(
        CoverageScopes.Inventory,
        $"{repositoryName} holds more than {MaxItemsPerRepository:N0} items and listing stopped there. Raise maxItemsPerRepository on this source to cover the rest");

    // Shared pools: a scan reads thousands of objects, and a handler per read would open a new
    // TLS connection each time. Cookies stay off so nothing leaks between sources.
    private static readonly SocketsHttpHandler SharedHandler = new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };

    public HttpClient CreateHttpClient(bool allowAutoRedirect = true)
    {
        var handler = HttpHandler ?? SharedHandler;
        if (allowAutoRedirect) handler = new SafeRedirectHandler(handler);
        if (Coverage is not null) handler = new CoverageObservingHandler(handler, Coverage);

        var client = new HttpClient(handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(30);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Riffle-DSPM/0.1 (Sovereign-ReadOnly)");
        return client;
    }
}

/// <summary>
/// Strictly read-only connector contract implemented by all Riffle data source connectors.
/// </summary>
public interface IDataConnector
{
    string ConnectorType { get; }

    /// <summary>
    /// True when the platform itself says where data is held. For every other connector only the
    /// operator knows, so a live source without a configured region has an unknown location.
    /// </summary>
    bool ObservesLocation => false;

    /// <summary>
    /// True when accounts come from a cloud directory, where one identifier means one person
    /// everywhere. On other products "mina" on one server and "mina" on another can be two people.
    /// </summary>
    bool SharesAccounts => ObservesLocation;

    Task<ConnectorTestResult> TestConnectionAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default);

    Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default);

    Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default);
}

/// <summary>A connector that can read any part of a file, which some large files need because their contents are listed at the end.</summary>
public interface IPartReader
{
    /// <summary>
    /// True where asking for a little of a file costs next to nothing. Other sources limit how often they answer,
    /// so Riffle asks them less often, and for more at a time.
    /// </summary>
    bool IsQuick => true;

    Task<byte[]> ReadAssetPartAsync(ConnectorContext context, DiscoveredAsset asset, long from, int length, CancellationToken cancellationToken = default);
}
