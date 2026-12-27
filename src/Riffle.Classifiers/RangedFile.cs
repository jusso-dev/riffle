namespace Riffle.Classifiers;

/// <summary>
/// A file that is read a piece at a time, from wherever it is. An Outlook file or a database can be gigabytes, and
/// what matters in it is spread all over, so it is never fetched whole.
/// </summary>
/// <param name="length">The size of the whole file.</param>
/// <param name="read">Reads so many bytes from a place in the file.</param>
/// <param name="mostRequests">How often to ask for a piece before stopping.</param>
/// <param name="fewestAtOnce">How many pieces to ask for at once. More is better where each request is slow.</param>
public sealed class RangedFile(long length, Func<long, int, ReadOnlyMemory<byte>> read, int mostRequests = 5_000, int fewestAtOnce = 1)
{
    /// <summary>How much of the start shows what the file is, and whether it has changed.</summary>
    public const int Start = 4096;

    /// <summary>Small enough that most of a piece is wanted, and large enough not to ask too often.</summary>
    private const int Piece = 64 * 1024;

    /// <summary>The most pieces to ask for at once, when they are wanted one after another.</summary>
    private const int MostAtOnce = 16;

    private const int PiecesKept = 256;

    private readonly Dictionary<long, LinkedListNode<(long Number, ReadOnlyMemory<byte> Data)>> _kept = [];
    private readonly LinkedList<(long Number, ReadOnlyMemory<byte> Data)> _recent = new();
    private int _requestsLeft = mostRequests;
    private long _next = -1;
    private int _atOnce;

    public long Length { get; } = length;

    /// <summary>A file that is already in memory.</summary>
    public static RangedFile Whole(ReadOnlyMemory<byte> file) => new(file.Length, (from, count) => file.Slice((int)from, count), int.MaxValue);

    /// <summary>Whether a file has to be read this way: Outlook files and Access databases are, unless they are small.</summary>
    public static bool Needs(string filename, long length, int limit) => length > limit && Path.GetExtension(filename).ToLowerInvariant() is ".pst" or ".ost" or ".mdb" or ".accdb";

    /// <summary>Whether the start of a file shows that Riffle can read it this way.</summary>
    public static bool CanRead(ReadOnlySpan<byte> start) => OutlookStore.IsMatch(start) || AccessReader.IsMatch(start);

    /// <summary>Whether the start of a file changes each time that anything in it does. Outlook sees to that, and Access does not.</summary>
    public static bool StartShowsChanges(ReadOnlySpan<byte> start) => OutlookStore.IsMatch(start);

    /// <exception cref="InvalidDataException">The place is outside the file.</exception>
    /// <exception cref="SpentException">As much as is allowed has been fetched.</exception>
    /// <exception cref="FetchException">The source did not send it.</exception>
    public ReadOnlyMemory<byte> Read(long from, int count)
    {
        if (from < 0 || count < 0 || from > Length - count) throw new InvalidDataException("The file refers to a place outside itself.");
        if (count == 0) return default;
        var first = from / Piece;
        var last = (from + count - 1) / Piece;
        if (first == last) return Fetch(first).Slice((int)(from % Piece), count);

        var joined = new byte[count];
        for (var number = first; number <= last; number++)
        {
            var piece = Fetch(number);
            var start = Math.Max(from, number * Piece);
            var end = Math.Min(from + count, (number * Piece) + piece.Length);
            piece.Slice((int)(start - (number * Piece)), (int)(end - start)).CopyTo(joined.AsMemory((int)(start - from)));
        }

        return joined;
    }

    private ReadOnlyMemory<byte> Fetch(long number)
    {
        if (_kept.TryGetValue(number, out var known))
        {
            _recent.Remove(known);
            _recent.AddFirst(known);
            return known.Value.Data;
        }

        if (_requestsLeft <= 0) throw new SpentException();

        // A long attachment is kept in one place, so each time that the next piece is wanted, more is fetched at once.
        _atOnce = number == _next ? Math.Min(_atOnce * 2, MostAtOnce) : fewestAtOnce;
        var from = number * Piece;
        var wanted = (int)Math.Min((long)_atOnce * Piece, Length - from);
        ReadOnlyMemory<byte> data;
        try
        {
            data = read(from, wanted);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new FetchException(ex);
        }

        _requestsLeft--;
        _next = number + _atOnce;
        if (data.Length < wanted) throw new FetchException(new IOException("The file became shorter while it was being read"));
        for (var i = _atOnce - 1; i >= 0; i--)
        {
            if (i * Piece < wanted) Keep(number + i, data.Slice(i * Piece, Math.Min(Piece, wanted - (i * Piece))));
        }

        return _kept[number].Value.Data;
    }

    private void Keep(long number, ReadOnlyMemory<byte> data)
    {
        if (_kept.ContainsKey(number)) return;
        _kept[number] = _recent.AddFirst((number, data));
        if (_recent.Count <= PiecesKept) return;
        _kept.Remove(_recent.Last!.Value.Number);
        _recent.RemoveLast();
    }

    /// <summary>As much of the file was read as Riffle reads from one.</summary>
    internal sealed class SpentException() : IOException("As much of the file was read as Riffle reads from one.");

    /// <summary>The source did not send a part of the file, which says nothing about the file itself.</summary>
    public sealed class FetchException(Exception why) : IOException(why.Message, why);
}
