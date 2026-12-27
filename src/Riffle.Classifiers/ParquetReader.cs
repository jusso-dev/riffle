using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the rows of an Apache Parquet file, the usual form of a table in a data lake. The layout is in
/// parquet.thrift and Encodings.md of the Parquet format. Column names and types are at the end of the file.
/// </summary>
internal static class ParquetReader
{
    private const int Mark = 0x31524150; // "PAR1"
    private const int EncryptedMark = 0x45524150; // "PARE"

    /// <summary>More than any real page holds. A damaged count must not reserve all the memory there is.</summary>
    private const int MostValues = 16 * 1024 * 1024;

    public static bool IsMatch(ReadOnlySpan<byte> start) => start.Length >= 4 && BinaryPrimitives.ReadInt32LittleEndian(start) is Mark or EncryptedMark;

    public static ExtractionResult Read(FileParts file, int limit, List<(string Name, byte[] Content)>? files = null) =>
        DataFileRows.Read("Parquet", (int)Math.Min(int.MaxValue, file.Length), limit, rows => ReadRows(file, rows), files);

    /// <summary>Where the first rows of each column are, as far as the limit allows. Empty when the end of the file is not one Riffle reads.</summary>
    internal static List<(long From, int Count)> WhereRowsAre(FileParts file, int limit, int smallestShare)
    {
        try
        {
            return LargeParquetFile.Share(Details(file).List(4).OfType<ThriftStruct>().Select(static group => (IReadOnlyList<(long, long)>)group.List(1).OfType<ThriftStruct>().Select(Place).ToList()), limit, smallestShare)
                .Where(r => r.From >= 0 && r.From + r.Count <= file.Length)
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException or IndexOutOfRangeException or OverflowException)
        {
            return [];
        }
    }

    /// <summary>What the end of the file says about the rest of it.</summary>
    private static ThriftStruct Details(FileParts file)
    {
        var last = file.Read(file.Length - 8, 8).Span;
        var ending = last.Length < 8 ? 0 : BinaryPrimitives.ReadInt32LittleEndian(last[4..]);
        if (ending == EncryptedMark) throw new DataFileRows.UnreadableException("The Parquet file is encrypted, so its contents were not inspected");
        var length = ending == Mark ? BinaryPrimitives.ReadInt32LittleEndian(last) : 0;
        var details = length > 0 ? file.Read(file.Length - 8 - length, length) : default;
        if (details.Length < Math.Max(1, length))
        {
            throw new DataFileRows.UnreadableException("The end of the Parquet file is missing, and it says what the columns are. It is damaged, or larger than Riffle reads");
        }

        return new ThriftReader(details).ReadStruct();
    }

    /// <summary>Where a column is kept. Its list of values, if there is one, comes first.</summary>
    private static (long From, long Length) Place(ThriftStruct chunk)
    {
        var details = chunk.Struct(3) ?? new ThriftStruct();
        var from = details.Long(11) is > 0 and var dictionaryAt ? Math.Min(dictionaryAt, details.Long(9)) : details.Long(9);
        return (from, Math.Max(0, details.Long(7)));
    }

    private static void ReadRows(FileParts file, DataFileRows rows)
    {
        var details = Details(file);
        var columns = Columns(details.List(2));
        foreach (var group in details.List(4).OfType<ThriftStruct>())
        {
            var chunks = columns.Zip(group.List(1).OfType<ThriftStruct>()).ToList();
            if (!file.IsWhole && chunks.All(c => file.Read(Place(c.Second).From, 1).Length == 0))
            {
                rows.StopEarly();
                break;
            }

            var open = new List<(Column Column, IEnumerator<string> Rows)>();
            foreach (var (column, chunk) in chunks) open.Add((column, ReadColumn(file, column, chunk, rows).GetEnumerator()));
            for (var left = group.Long(3); left > 0 && open.Count > 0; left--)
            {
                if (rows.IsFull)
                {
                    rows.StopEarly();
                    break;
                }

                for (var i = 0; i < open.Count; i++)
                {
                    var (column, values) = open[i];
                    try
                    {
                        if (values.MoveNext())
                        {
                            rows.Add(column.Name, values.Current);
                            continue;
                        }
                    }
                    catch (Exception ex) when (ex is DataFileRows.UnreadableException or InvalidDataException or ArgumentException or IndexOutOfRangeException or OverflowException)
                    {
                        rows.Miss(column.Name, ex is DataFileRows.UnreadableException ? ex.Message : "is damaged and could not be read in full");
                    }

                    open.RemoveAt(i--);
                }

                rows.EndRow();
            }

            if (rows.WasCut && rows.IsFull) break;
        }
    }

    private sealed record Column(string Name, int Type, int Width, int Definitions, int Repetitions, int Places, Meaning Meaning);

    private enum Meaning { Plain, Decimal, Date, Milliseconds, Microseconds, Nanoseconds, Unsigned, Uuid, Skipped }

    /// <summary>The columns that hold values, in the order they are stored. The tree is written from the top down.</summary>
    private static List<Column> Columns(IReadOnlyList<object> schema)
    {
        var columns = new List<Column>();
        var at = 0;
        Walk([], 0, 0, 0);
        return columns;

        void Walk(string[] path, int definitions, int repetitions, int depth)
        {
            if (at >= schema.Count || depth > 64 || schema[at++] is not ThriftStruct element) throw new InvalidDataException("The columns could not be read.");
            var isRoot = depth == 0;
            var repetition = isRoot ? 0 : element.Int(3);
            if (repetition != 0) definitions++;
            if (repetition == 2) repetitions++;
            var name = element.Text(4);

            // "phones.list.element" is how a list named "phones" is stored.
            if (!isRoot && !(path.Length > 0 && name is "list" or "element" or "array" or "bag" or "key_value" or "item")) path = [.. path, DataFileRows.Readable(name)];
            if (element.Int(5) is > 0 and var children)
            {
                for (var i = 0; i < children; i++) Walk(path, definitions, repetitions, depth + 1);
                return;
            }

            if (isRoot) return;
            var logical = element.Struct(10);
            var converted = element.Has(6) ? element.Int(6) : -1;
            var meaning = converted switch
            {
                5 => Meaning.Decimal,
                6 => Meaning.Date,
                7 or 8 or 21 => Meaning.Skipped,
                9 => Meaning.Milliseconds,
                10 => Meaning.Microseconds,
                13 or 14 => Meaning.Unsigned,
                _ => Meaning.Plain,
            };
            if (logical?.Struct(5) is not null) meaning = Meaning.Decimal;
            else if (logical?.Struct(6) is not null) meaning = Meaning.Date;
            else if (logical?.Struct(7) is not null || logical?.Struct(15) is not null) meaning = Meaning.Skipped;
            else if (logical?.Struct(14) is not null) meaning = Meaning.Uuid;
            else if (logical?.Struct(8)?.Struct(2) is { } unit) meaning = unit.Has(1) ? Meaning.Milliseconds : unit.Has(2) ? Meaning.Microseconds : Meaning.Nanoseconds;
            columns.Add(new Column(string.Join(' ', path), element.Int(1), element.Int(2), definitions, repetitions, logical?.Struct(5)?.Int(1) ?? element.Int(7), meaning));
        }
    }

    /// <summary>The value of one column in each row. Several values in a row are given together.</summary>
    private static IEnumerable<string> ReadColumn(FileParts file, Column column, ThriftStruct chunk, DataFileRows notes)
    {
        var details = chunk.Struct(3) ?? throw new DataFileRows.UnreadableException("is encrypted, so it was not inspected");
        if (chunk.Text(1).Length > 0) throw new DataFileRows.UnreadableException("is kept in another file, so it was not inspected here");
        var codec = details.Int(4);
        var (from, length) = Place(chunk);
        var stored = file.Read(from, length);
        if (stored.Length == 0 && length > 0) throw new DataFileRows.UnreadableException("was not read, because the file is too large to read every column");
        var at = 0;
        var left = details.Long(5);
        string[]? dictionary = null;
        var row = new StringBuilder();
        var isOpen = false;

        while (left > 0 && at < stored.Length)
        {
            if (!TryReadPage(stored, ref at, out var header, out var body))
            {
                if (stored.Length == length) throw new InvalidDataException("A page of the column is damaged.");
                notes.StopEarly();
                break;
            }

            if (header.Struct(7) is { } dictionaryPage)
            {
                dictionary = Plain(column, Unpack(codec, body, header.Int(2)), 0, dictionaryPage.Int(1), notes);
                continue;
            }

            int count;
            int encoding;
            int[]? repeats = null, defined = null;
            ReadOnlyMemory<byte> data;
            var valuesAt = 0;
            if (header.Struct(8) is { } second)
            {
                (count, encoding) = (second.Int(1), second.Int(4));
                var (definedLength, repeatsLength) = (second.Int(5), second.Int(6));
                if (column.Repetitions > 0) repeats = Runs(body.Span[..repeatsLength], BitsFor(column.Repetitions), count);
                if (column.Definitions > 0) defined = Runs(body.Span.Slice(repeatsLength, definedLength), BitsFor(column.Definitions), count);
                data = body[(repeatsLength + definedLength)..];
                if (!second.Has(7) || second.Flag(7)) data = Unpack(codec, data, header.Int(2) - repeatsLength - definedLength);
            }
            else if (header.Struct(5) is { } page)
            {
                (count, encoding) = (page.Int(1), page.Int(2));
                data = Unpack(codec, body, header.Int(2));
                if (column.Repetitions > 0) repeats = Levels(data.Span, ref valuesAt, column.Repetitions, count, page.Int(4));
                if (column.Definitions > 0) defined = Levels(data.Span, ref valuesAt, column.Definitions, count, page.Int(3));
            }
            else
            {
                continue;
            }

            var present = defined is null ? count : defined.Count(d => d == column.Definitions);
            var values = Decode(column, encoding, data, valuesAt, present, dictionary, notes);
            var next = 0;
            for (var i = 0; i < count; i++)
            {
                if (repeats is null || repeats[i] == 0)
                {
                    if (isOpen) yield return row.ToString();
                    row.Clear();
                    isOpen = true;
                }

                if ((defined is null || defined[i] == column.Definitions) && values[next++] is { Length: > 0 } value) row.Append(row.Length > 0 ? ", " : string.Empty).Append(value);
            }

            left -= count;
        }

        if (isOpen) yield return row.ToString();
    }

    /// <summary>One page of a column. False when it goes past the end of what was read.</summary>
    private static bool TryReadPage(ReadOnlyMemory<byte> stored, ref int at, out ThriftStruct header, out ReadOnlyMemory<byte> body)
    {
        (header, body) = (new ThriftStruct(), default);
        try
        {
            var reader = new ThriftReader(stored[at..]);
            header = reader.ReadStruct();
            body = stored.Slice(at + reader.Position, header.Int(3));
            at += reader.Position + body.Length;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or InvalidDataException or OverflowException)
        {
            return false;
        }
    }

    private static ReadOnlyMemory<byte> Unpack(int codec, ReadOnlyMemory<byte> data, int size) => codec switch
    {
        _ when data.Length == 0 => data,
        0 => data,
        1 => BlockCompression.Snappy(data.Span),
        2 => BlockCompression.Gzip(data),
        4 => BlockCompression.Brotli(data),
        5 or 7 => BlockCompression.Lz4(data.Span, size),
        6 => BlockCompression.Zstandard(data),
        _ => throw new DataFileRows.UnreadableException("is compressed in a way that Riffle does not read"),
    };

    private static string[] Decode(Column column, int encoding, ReadOnlyMemory<byte> data, int at, int count, string[]? dictionary, DataFileRows notes)
    {
        var span = data.Span;
        switch (encoding)
        {
            case 0:
                return Plain(column, data, at, count, notes);
            case 2 or 8:
                if (dictionary is null) throw new InvalidDataException("The list of values is missing.");
                if (count == 0) return [];
                return Array.ConvertAll(Runs(span[(at + 1)..], span[at], count), i => dictionary[i]);
            case 3 when column.Type == 0:
                return Array.ConvertAll(Runs(span[(at + 4)..], 1, count), static v => v == 1 ? "true" : "false");
            case 5:
                return Array.ConvertAll(Deltas(span, ref at, count), v => Whole(column, v));
            case 6:
                return Pieces(span, ref at, Deltas(span, ref at, count)).ConvertAll(b => Bytes(column, b, notes)).ToArray();
            case 7:
                var shared = Deltas(span, ref at, count);
                var rest = Pieces(span, ref at, Deltas(span, ref at, count));
                var before = Array.Empty<byte>();
                var values = new string[count];
                for (var i = 0; i < count; i++)
                {
                    before = [.. before.AsSpan(0, checked((int)shared[i])), .. rest[i]];
                    values[i] = Bytes(column, before, notes);
                }

                return values;
            case 9:
                var width = WidthOf(column);
                var joined = new byte[checked(count * width)];
                for (var i = 0; i < count; i++)
                {
                    for (var part = 0; part < width; part++) joined[(i * width) + part] = span[at + (part * count) + i];
                }

                return Plain(column, joined, 0, count, notes);
            default:
                throw new DataFileRows.UnreadableException("is encoded in a way that Riffle does not read");
        }
    }

    private static int WidthOf(Column column) => column.Type switch { 1 or 4 => 4, 2 or 5 => 8, 3 => 12, 7 when column.Width > 0 => column.Width, _ => throw new InvalidDataException("The column has no width.") };

    private static string[] Plain(Column column, ReadOnlyMemory<byte> data, int at, int count, DataFileRows notes)
    {
        var span = data.Span;

        // Every value takes at least a bit, so a count that does not fit is damage and not a reason to reserve memory.
        if (count < 0 || count > MostValues || count > (span.Length - at) * 8L) throw new InvalidDataException("The number of values is wrong.");
        var values = new string[count];
        for (var i = 0; i < count; i++)
        {
            if (column.Type == 0)
            {
                values[i] = (span[at + (i / 8)] >> (i % 8) & 1) == 1 ? "true" : "false";
                continue;
            }

            if (column.Type == 6)
            {
                var length = BinaryPrimitives.ReadInt32LittleEndian(span[at..]);
                values[i] = Bytes(column, span.Slice(at + 4, length), notes);
                at += 4 + length;
                continue;
            }

            var width = WidthOf(column);
            var value = span.Slice(at, width);
            at += width;
            values[i] = column.Type switch
            {
                1 => Whole(column, BinaryPrimitives.ReadInt32LittleEndian(value)),
                2 => Whole(column, BinaryPrimitives.ReadInt64LittleEndian(value)),

                // The time of day in nanoseconds, then the day counted from 4713 BC.
                3 => DataFileRows.Date(BinaryPrimitives.ReadInt32LittleEndian(value[8..]) - 2_440_588L),
                4 => BinaryPrimitives.ReadSingleLittleEndian(value).ToString("R", CultureInfo.InvariantCulture),
                5 => DataFileRows.Number(BinaryPrimitives.ReadDoubleLittleEndian(value)),
                _ => Bytes(column, value, notes),
            };
        }

        return values;
    }

    private static string Whole(Column column, long value) => column.Meaning switch
    {
        Meaning.Decimal => DataFileRows.Decimal(value, column.Places),
        Meaning.Date => DataFileRows.Date(value),
        Meaning.Milliseconds => DataFileRows.Time(value, 1_000),
        Meaning.Microseconds => DataFileRows.Time(value, 1_000_000),
        Meaning.Nanoseconds => DataFileRows.Time(value, 1_000_000_000),
        Meaning.Skipped => string.Empty,
        Meaning.Unsigned => (column.Type == 1 ? (uint)value : (ulong)value).ToString(CultureInfo.InvariantCulture),
        _ => value.ToString(CultureInfo.InvariantCulture),
    };

    private static string Bytes(Column column, ReadOnlySpan<byte> value, DataFileRows notes)
    {
        if (column.Meaning == Meaning.Decimal) return DataFileRows.Decimal(new BigInteger(value, isBigEndian: true), column.Places);
        if (column.Meaning == Meaning.Uuid && value.Length == 16) return new Guid(value, bigEndian: true).ToString();
        if (column.Meaning == Meaning.Skipped) return string.Empty;
        return notes.TextOrFile(column.Name, value) ?? string.Empty;
    }

    private static int BitsFor(int largest) => 32 - BitOperations.LeadingZeroCount((uint)largest);

    private static int[] Levels(ReadOnlySpan<byte> data, ref int at, int largest, int count, int encoding)
    {
        if (encoding != 3) throw new DataFileRows.UnreadableException("is encoded in an old way that Riffle does not read");
        var length = BinaryPrimitives.ReadInt32LittleEndian(data[at..]);
        var levels = Runs(data.Slice(at + 4, length), BitsFor(largest), count);
        at += 4 + length;
        return levels;
    }

    /// <summary>Whole numbers written as runs of one value, or packed into as few bits as they need.</summary>
    private static int[] Runs(ReadOnlySpan<byte> data, int bits, int count)
    {
        if (bits > 32 || count < 0 || count > MostValues) throw new InvalidDataException("The number of values is wrong.");
        var values = new int[count];
        if (bits == 0) return values;
        var filled = 0;
        var at = 0;
        while (filled < count)
        {
            var header = BlockCompression.ReadVarint(data, ref at);
            if ((header & 1) == 1)
            {
                var packed = data.Slice(at, checked((int)Math.Min((header >> 1) * bits, data.Length - at)));
                var here = (int)Math.Min(count - filled, (header >> 1) * 8);
                for (var i = 0; i < here; i++) values[filled++] = (int)Bits(packed, (long)i * bits, bits);
                at += packed.Length;
            }
            else
            {
                var width = (bits + 7) / 8;
                var value = 0;
                for (var i = 0; i < width; i++) value |= data[at++] << (8 * i);
                var run = (int)Math.Min(count - filled, header >> 1);
                if (run == 0 && header >> 1 == 0) throw new InvalidDataException("A run of values is empty.");
                values.AsSpan(filled, run).Fill(value);
                filled += run;
            }
        }

        return values;
    }

    private static ulong Bits(ReadOnlySpan<byte> data, long at, int bits)
    {
        var value = 0UL;
        for (var got = 0; got < bits;)
        {
            var offset = (int)((at + got) % 8);
            var take = Math.Min(8 - offset, bits - got);
            value |= (ulong)(data[(int)((at + got) / 8)] >> offset & ((1 << take) - 1)) << got;
            got += take;
        }

        return value;
    }

    /// <summary>Whole numbers written as the difference from the one before.</summary>
    private static long[] Deltas(ReadOnlySpan<byte> data, ref int at, int count)
    {
        var blockSize = BlockCompression.ReadVarint(data, ref at);
        var parts = BlockCompression.ReadVarint(data, ref at);
        var total = BlockCompression.ReadVarint(data, ref at);
        var value = BlockCompression.ReadZigZag(data, ref at);
        if (total != count || count > MostValues || parts is <= 0 or > 1024 || blockSize is <= 0 or > 1 << 20) throw new InvalidDataException("The number of values is wrong.");
        var values = new long[count];
        if (count == 0) return values;
        values[0] = value;
        var filled = 1;
        var perPart = (int)(blockSize / parts);
        while (filled < count)
        {
            var smallest = BlockCompression.ReadZigZag(data, ref at);
            var widths = data.Slice(at, (int)parts);
            at += widths.Length;
            foreach (var width in widths)
            {
                if (filled >= count) break;
                if (width > 64) throw new InvalidDataException("A run of values is damaged.");
                var length = perPart * width / 8;
                var packed = data.Slice(at, length);
                at += length;
                for (var i = 0; i < perPart && filled < count; i++) values[filled++] = value = unchecked(value + smallest + (long)Bits(packed, (long)i * width, width));
            }
        }

        return values;
    }

    private static List<byte[]> Pieces(ReadOnlySpan<byte> data, ref int at, long[] lengths)
    {
        var pieces = new List<byte[]>(lengths.Length);
        foreach (var length in lengths)
        {
            pieces.Add(data.Slice(at, checked((int)length)).ToArray());
            at += (int)length;
        }

        return pieces;
    }
}

/// <summary>A structure written by Thrift: its fields by number.</summary>
internal sealed class ThriftStruct
{
    private readonly Dictionary<int, object> _fields = [];

    public object this[int id] { set => _fields[id] = value; }

    public bool Has(int id) => _fields.ContainsKey(id);

    public long Long(int id) => _fields.GetValueOrDefault(id) is long value ? value : 0;

    public int Int(int id) => checked((int)Long(id));

    public bool Flag(int id) => _fields.GetValueOrDefault(id) is true;

    public string Text(int id) => _fields.GetValueOrDefault(id) is ReadOnlyMemory<byte> value ? Encoding.UTF8.GetString(value.Span) : string.Empty;

    public ThriftStruct? Struct(int id) => _fields.GetValueOrDefault(id) as ThriftStruct;

    public IReadOnlyList<object> List(int id) => _fields.GetValueOrDefault(id) as IReadOnlyList<object> ?? [];
}

/// <summary>Reads Thrift's compact form, which Parquet uses for everything but the values themselves.</summary>
internal sealed class ThriftReader(ReadOnlyMemory<byte> data)
{
    private const int MaxDepth = 32;
    private int _at;

    public int Position => _at;

    public ThriftStruct ReadStruct(int depth = 0)
    {
        if (depth > MaxDepth) throw new InvalidDataException("The file is nested too deeply.");
        var result = new ThriftStruct();
        var id = 0;
        while (true)
        {
            var header = data.Span[_at++];
            if (header == 0) return result;
            id = header >> 4 is > 0 and var step ? id + step : (int)BlockCompression.ReadZigZag(data.Span, ref _at);
            result[id] = (header & 15) switch { 1 => true, 2 => false, var type => ReadValue(type, depth) };
        }
    }

    private object ReadValue(int type, int depth)
    {
        switch (type)
        {
            case 1 or 2:
                return data.Span[_at++] == 1;
            case 3:
                return (long)(sbyte)data.Span[_at++];
            case 4 or 5 or 6:
                return BlockCompression.ReadZigZag(data.Span, ref _at);
            case 7:
                _at += 8;
                return BinaryPrimitives.ReadDoubleLittleEndian(data.Span[(_at - 8)..]);
            case 8:
                var length = checked((int)BlockCompression.ReadVarint(data.Span, ref _at));
                var value = data.Slice(_at, length);
                _at += length;
                return value;
            case 9 or 10:
                var header = data.Span[_at++];
                var count = header >> 4 == 15 ? BlockCompression.ReadVarint(data.Span, ref _at) : header >> 4;
                if (count > data.Length - _at) throw new InvalidDataException("A list in the file is damaged.");
                var items = new List<object>((int)count);
                for (var i = 0; i < count; i++) items.Add(ReadValue(header & 15, depth + 1));
                return items;
            case 11:
                var pairs = BlockCompression.ReadVarint(data.Span, ref _at);
                if (pairs == 0) return Array.Empty<object>();
                var kinds = data.Span[_at++];
                for (var i = 0L; i < pairs; i++)
                {
                    ReadValue(kinds >> 4, depth + 1);
                    ReadValue(kinds & 15, depth + 1);
                }

                return Array.Empty<object>();
            case 12:
                return ReadStruct(depth + 1);
            default:
                throw new InvalidDataException("The file holds a field of an unknown kind.");
        }
    }
}
