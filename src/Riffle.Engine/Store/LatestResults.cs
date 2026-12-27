using System.Collections.Concurrent;
using Riffle.Core.Models;

namespace Riffle.Engine.Store;

/// <summary>
/// Keeps the latest results of the workspaces in use, because opening one screen asks for them a dozen
/// times and reading them from disk is slow for a large organisation. A workspace that nobody has looked
/// at for a while is let go.
/// </summary>
internal sealed class LatestResults : IDisposable
{
    private static readonly TimeSpan Kept = TimeSpan.FromMinutes(15);

    private readonly ConcurrentDictionary<string, Shelf> _shelves = new(StringComparer.Ordinal);
    private readonly Timer _timer;

    public LatestResults() => _timer = new Timer(static state => ((LatestResults)state!).LetGo(), this, Kept, Kept);

    public IReadOnlyList<ScannedAssetRecord> Assets(string workspace, string scanId, Func<IReadOnlyList<ScannedAssetRecord>> read)
    {
        var shelf = Open(workspace);
        lock (shelf.AssetsLock)
        {
            if (shelf.Assets is { } held && held.ScanId == scanId) return held.Items;
            var changes = Volatile.Read(ref shelf.AssetChanges);
            var items = read();

            // If they changed while they were being read, the next request reads them again.
            if (changes == Volatile.Read(ref shelf.AssetChanges)) shelf.Assets = (scanId, items);
            return items;
        }
    }

    public IReadOnlyList<FindingRecord> Findings(string workspace, Func<IReadOnlyList<FindingRecord>> read)
    {
        var shelf = Open(workspace);
        lock (shelf.FindingsLock)
        {
            var changes = Volatile.Read(ref shelf.FindingChanges);
            if (shelf.Findings is { } held && held.Changes == changes) return held.Items;
            var items = read();
            shelf.Findings = (changes, items);
            return items;
        }
    }

    public void AssetsChanged(string workspace)
    {
        if (!_shelves.TryGetValue(workspace, out var shelf)) return;
        Interlocked.Increment(ref shelf.AssetChanges);
        lock (shelf.AssetsLock) shelf.Assets = null;
    }

    public void FindingsChanged(string workspace)
    {
        if (_shelves.TryGetValue(workspace, out var shelf)) Interlocked.Increment(ref shelf.FindingChanges);
    }

    public void Dispose()
    {
        _timer.Dispose();
        _shelves.Clear();
    }

    private Shelf Open(string workspace)
    {
        var shelf = _shelves.GetOrAdd(workspace, static _ => new Shelf());
        shelf.UsedAt = Environment.TickCount64;
        return shelf;
    }

    private void LetGo()
    {
        foreach (var (_, shelf) in _shelves)
        {
            if (Environment.TickCount64 - shelf.UsedAt < Kept.TotalMilliseconds) continue;

            // The shelf itself stays, because a change to it must still be seen by a read that has started.
            lock (shelf.AssetsLock) shelf.Assets = null;
            lock (shelf.FindingsLock) shelf.Findings = null;
        }
    }

    private sealed class Shelf
    {
        public readonly Lock AssetsLock = new();
        public readonly Lock FindingsLock = new();
        public (string ScanId, IReadOnlyList<ScannedAssetRecord> Items)? Assets;
        public (int Changes, IReadOnlyList<FindingRecord> Items)? Findings;
        public int AssetChanges;
        public int FindingChanges;
        public long UsedAt;
    }
}
