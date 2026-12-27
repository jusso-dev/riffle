using System.Text;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// The rows that are read from a table, taken one at a time. Rows can be far larger than the few that are wanted, so
/// this says when there is enough and never waits for them all.
/// </summary>
internal sealed class RowSample(DiscoveredAsset asset, int wanted, int maxBytes)
{
    private readonly StringBuilder _text = new();
    private bool _hasMore;

    public int Count { get; private set; }

    /// <summary>True when there is no room for another row.</summary>
    public bool IsFull => _text.Length >= maxBytes;

    /// <param name="isCut">True when part of the row was too long to read.</param>
    public void Add(string row, bool isCut = false)
    {
        // One more row than is wanted shows that there are more, and is not kept.
        if (Count == wanted || IsFull)
        {
            _hasMore = true;
            return;
        }

        if (isCut) asset.MarkSampled();
        _text.Append(row).Append('\n');
        Count++;
    }

    /// <summary>Forgets what was read, to read the table in another way.</summary>
    public void Restart()
    {
        _text.Clear();
        Count = 0;
        _hasMore = false;
    }

    /// <param name="isPart">True when only a part of the table was asked for.</param>
    public byte[] Finish(bool isPart)
    {
        if (_hasMore || IsFull || isPart)
        {
            asset.MarkSampled();
            asset.CountRows(Count);
        }

        // A table with no rows is not the same as one that sent nothing.
        return _text.Length == 0 ? "\n"u8.ToArray() : LiveInventory.Cut(Encoding.UTF8.GetBytes(_text.ToString()), maxBytes);
    }
}
