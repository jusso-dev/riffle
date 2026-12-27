using System.Buffers.Binary;

namespace Riffle.Classifiers;

/// <summary>The parts of a file that were read, and where each one belongs. A small file is one part.</summary>
public sealed class FileParts(long length, IReadOnlyList<(long From, ReadOnlyMemory<byte> Data)> parts)
{
    public long Length { get; } = length;

    public IReadOnlyList<(long From, ReadOnlyMemory<byte> Data)> Parts { get; } = parts;

    public bool IsWhole => Parts.Sum(static p => (long)p.Data.Length) >= Length;

    public static FileParts Whole(ReadOnlyMemory<byte> file) => new(file.Length, [(0, file)]);

    /// <summary>Up to so many bytes from a place in the file. Shorter, or empty, where the file was not read.</summary>
    internal ReadOnlyMemory<byte> Read(long from, long count)
    {
        foreach (var (start, data) in Parts)
        {
            if (from < start || from >= start + data.Length) continue;
            var at = (int)(from - start);
            return data.Slice(at, (int)Math.Clamp(count, 0, data.Length - at));
        }

        return default;
    }

    /// <summary>All the bytes that were read, one part after another, to tell whether the file has changed.</summary>
    public byte[] Join()
    {
        var joined = new byte[Parts.Sum(static p => p.Data.Length)];
        var at = 0;
        foreach (var (_, data) in Parts)
        {
            data.CopyTo(joined.AsMemory(at));
            at += data.Length;
        }

        return joined;
    }
}

/// <summary>
/// Reads the useful parts of a Parquet file that is too large to read whole. The end of the file says where
/// each column is, so Riffle reads that first, and then the first rows of every column.
/// </summary>
public static class LargeParquetFile
{
    private const int EndLength = 256 * 1024;
    private const int SmallestShare = 64 * 1024;

    /// <summary>Two reads this close together are cheaper as one.</summary>
    private const int SmallGap = 128 * 1024;

    /// <summary>Whether a file has to be read this way.</summary>
    public static bool Needs(string filename, long length, int limit) => length > limit && IsNamed(filename);

    public static bool IsNamed(string filename) => Path.GetExtension(filename).Equals(".parquet", StringComparison.OrdinalIgnoreCase);

    /// <param name="read">Reads so many bytes from a place in the file.</param>
    /// <param name="limit">The most to read in all.</param>
    public static Task<FileParts> ReadAsync(Func<long, int, Task<byte[]>> read, long length, int limit) => ReadAsync(read, length, limit, EndLength, SmallestShare);

    internal static async Task<FileParts> ReadAsync(Func<long, int, Task<byte[]>> read, long length, int limit, int endLength, int smallestShare)
    {
        endLength = (int)Math.Min(endLength, length);
        var end = await read(length - endLength, endLength);
        var parts = new List<(long From, ReadOnlyMemory<byte> Data)> { (length - end.Length, end) };
        if (end.Length < 12) return new FileParts(length, parts);
        var needed = BinaryPrimitives.ReadInt32LittleEndian(end.AsSpan(end.Length - 8)) + 8L;
        if (needed > end.Length && needed <= limit)
        {
            end = await read(length - needed, (int)needed);
            parts[0] = (length - end.Length, end);
        }

        foreach (var (from, count) in Together(ParquetReader.WhereRowsAre(new FileParts(length, parts), limit - end.Length, smallestShare)))
        {
            parts.Add((from, await read(from, count)));
        }

        return new FileParts(length, parts);
    }

    private static List<(long From, int Count)> Together(IEnumerable<(long From, int Count)> ranges)
    {
        var joined = new List<(long From, int Count)>();
        foreach (var (from, count) in ranges.OrderBy(static r => r.From))
        {
            if (joined.Count > 0 && joined[^1] is var last && from - (last.From + last.Count) <= SmallGap) joined[^1] = (last.From, (int)(Math.Max(last.From + last.Count, from + count) - last.From));
            else joined.Add((from, count));
        }

        return joined;
    }

    /// <summary>Shares out what may be read between the columns of the first rows, then the next rows while there is enough left.</summary>
    internal static IEnumerable<(long From, int Count)> Share(IEnumerable<IReadOnlyList<(long From, long Length)>> groups, int limit, int smallestShare)
    {
        var left = limit;
        foreach (var columns in groups)
        {
            var isWhole = true;
            for (var i = 0; i < columns.Count; i++)
            {
                var take = (int)Math.Min(columns[i].Length, Math.Max(smallestShare, left / (columns.Count - i)));
                if (take > left) yield break;
                if (take > 0) yield return (columns[i].From, take);
                left -= take;
                isWhole &= take == columns[i].Length;
            }

            if (!isWhole || left < smallestShare * Math.Max(1, columns.Count)) yield break;
        }
    }
}
