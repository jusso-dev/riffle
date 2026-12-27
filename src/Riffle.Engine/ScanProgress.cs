using Riffle.Core.Models;

namespace Riffle.Engine;

/// <summary>How far a running scan has got. Updated by many workers and safe to read at any time.</summary>
internal sealed class ScanProgress(CancellationTokenSource cancellation)
{
    private int _sourcesListed;
    private int _itemsInspected;
    private int _itemsTotal;
    private int _sourcesTotal;

    public string? ScanId { get; private set; }
    public string StartedAt { get; } = DateTimeOffset.UtcNow.ToString("O");

    public void Started(string scanId, int sources) => (ScanId, _sourcesTotal) = (scanId, sources);

    public void SourceListed() => Interlocked.Increment(ref _sourcesListed);

    public void Inspecting(int items) => Volatile.Write(ref _itemsTotal, items);

    public void ItemInspected() => Interlocked.Increment(ref _itemsInspected);

    public void Cancel()
    {
        try
        {
            cancellation.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The scan ended a moment before it was asked to stop.
        }
    }

    public ScanProgressResponse Describe(string workspaceId)
    {
        var total = Volatile.Read(ref _itemsTotal);
        var inspected = Volatile.Read(ref _itemsInspected);
        var phase = cancellation.IsCancellationRequested ? "cancelling" : total == 0 ? "listing" : inspected < total ? "inspecting" : "finishing";
        return new ScanProgressResponse(workspaceId, Running: true, ScanId, phase, Volatile.Read(ref _sourcesListed), _sourcesTotal, inspected, total, StartedAt);
    }
}
