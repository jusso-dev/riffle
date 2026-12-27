using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the tables of an SQLite database found among other files, such as an app's data, a browser profile or
/// an export. It follows sqlite.org/fileformat2.html and only reads, so the database is never opened or locked.
/// </summary>
internal sealed class SqliteReader
{
    private readonly ReadOnlyMemory<byte> _file;
    private readonly DataFileRows _rows;
    private readonly int _pageSize;
    private readonly int _usable;
    private readonly Encoding _encoding;
    private readonly HashSet<uint> _visited = [];

    private SqliteReader(ReadOnlyMemory<byte> file, DataFileRows rows)
    {
        _file = file;
        _rows = rows;
        var span = file.Span;
        _pageSize = BinaryPrimitives.ReadUInt16BigEndian(span[16..]) is var size && size == 1 ? 65536 : size;
        _usable = _pageSize - span[20];
        _encoding = BinaryPrimitives.ReadUInt32BigEndian(span[56..]) switch { 2 => Encoding.Unicode, 3 => Encoding.BigEndianUnicode, _ => Encoding.UTF8 };
        if (_pageSize < 512 || _usable < 480) throw new InvalidDataException("The database is damaged.");
    }

    public static bool IsMatch(ReadOnlySpan<byte> start) => start.Length >= 100 && start.StartsWith("SQLite format 3\0"u8);

    public static ExtractionResult Read(ReadOnlyMemory<byte> file, int limit, List<(string Name, byte[] Content)>? files = null) =>
        DataFileRows.Read("SQLite", file.Length, limit, rows => new SqliteReader(file, rows).ReadTables(), files);

    private void ReadTables()
    {
        // The first page starts the list of tables: type, name, table, first page, and the SQL that made it.
        var tables = Rows(1).Where(static t => t is ["table", string, _, long, string] && !((string)t[1]!).StartsWith("sqlite_", StringComparison.Ordinal))
            .Select(static t => (Name: (string)t[1]!, Page: (uint)(long)t[3]!, Columns: SqlExportReader.ColumnsOf((string)t[4]!), HasRowIds: !((string)t[4]!).Contains("WITHOUT ROWID", StringComparison.OrdinalIgnoreCase)))
            .Where(static t => t.Page > 0)
            .ToList();
        _rows.ShareBetween(tables.Count);
        foreach (var (name, page, columns, hasRowIds) in tables)
        {
            foreach (var row in Rows(page))
            {
                if (_rows.IsFull)
                {
                    _rows.StopEarly();
                    break;
                }

                for (var i = 0; i < row.Length; i++)
                {
                    // Without row numbers the columns are kept in another order, so none of them is named.
                    var column = hasRowIds && i < columns.Length ? columns[i] : $"{DataFileRows.Readable(name)} col{i + 1}";
                    if (row[i] is byte[] bytes)
                    {
                        _rows.Add(column, $"{name}.{column}", bytes);
                    }
                    else
                    {
                        _rows.Add(column, row[i] is double number ? DataFileRows.Number(number) : Convert.ToString(row[i], CultureInfo.InvariantCulture));
                    }
                }

                _rows.EndRow();
            }

            _rows.EndTable($"sqlite:{name}", $"Table '{name}'");
        }
    }

    private IEnumerable<object?[]> Rows(uint page, int depth = 0)
    {
        // A page seen twice means a damaged file, which could otherwise be read for ever.
        if (depth > 40 || !_visited.Add(page) || Page(page) is not { } content)
        {
            _rows.WasCut = true;
            yield break;
        }

        var start = page == 1 ? 100 : 0;
        var kind = content.Span[start];
        var isInterior = kind is 2 or 5;
        if (kind is not (2 or 5 or 10 or 13))
        {
            _rows.WasCut = true;
            yield break;
        }

        var cells = BinaryPrimitives.ReadUInt16BigEndian(content.Span[(start + 3)..]);
        var pointers = start + (isInterior ? 12 : 8);
        for (var i = 0; i < cells; i++)
        {
            if (pointers + (2 * i) + 2 > content.Length) yield break;
            int at = BinaryPrimitives.ReadUInt16BigEndian(content.Span[(pointers + (2 * i))..]);
            if (isInterior)
            {
                if (at + 4 > content.Length) continue;
                foreach (var row in Rows(BinaryPrimitives.ReadUInt32BigEndian(content.Span[at..]), depth + 1)) yield return row;
                if (kind == 5) continue;
                at += 4;
            }

            object?[]? values = null;
            try
            {
                values = Record(content.Span, at, isTable: kind == 13);
            }
            catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or OverflowException or InvalidDataException)
            {
                _rows.WasCut = true;
            }

            if (values is not null) yield return values;
        }

        if (!isInterior) yield break;
        foreach (var row in Rows(BinaryPrimitives.ReadUInt32BigEndian(content.Span[(start + 8)..]), depth + 1)) yield return row;
    }

    private ReadOnlyMemory<byte>? Page(uint number)
    {
        var start = (number - 1L) * _pageSize;
        if (number == 0 || start + _pageSize > _file.Length) return null;
        return _file.Slice((int)start, _pageSize);
    }

    private object?[] Record(ReadOnlySpan<byte> page, int at, bool isTable)
    {
        var length = checked((int)Varint(page, ref at));
        if (isTable) Varint(page, ref at); // The row number.
        if (length < 0 || length > _file.Length) throw new InvalidDataException("A row is damaged.");
        var most = isTable ? _usable - 35 : ((_usable - 12) * 64 / 255) - 23;
        ReadOnlySpan<byte> data;
        if (length <= most)
        {
            data = page.Slice(at, length);
        }
        else
        {
            // A long row starts here and goes on in a chain of other pages.
            var least = ((_usable - 12) * 32 / 255) - 23;
            var here = least + ((length - least) % (_usable - 4));
            if (here > most) here = least;
            var whole = new byte[length];
            page.Slice(at, here).CopyTo(whole);
            var next = BinaryPrimitives.ReadUInt32BigEndian(page[(at + here)..]);
            for (var filled = here; filled < length;)
            {
                if (Page(next) is not { } more)
                {
                    _rows.WasCut = true;
                    break;
                }

                var take = Math.Min(length - filled, _usable - 4);
                more.Span.Slice(4, take).CopyTo(whole.AsSpan(filled));
                next = BinaryPrimitives.ReadUInt32BigEndian(more.Span);
                filled += take;
            }

            data = whole;
        }

        var kinds = 0;
        var headerLength = checked((int)Varint(data, ref kinds));
        var body = headerLength;
        var values = new List<object?>();
        while (kinds < headerLength)
        {
            var kind = Varint(data, ref kinds);
            var size = kind switch { 0 or 8 or 9 => 0, <= 4 => (int)kind, 5 => 6, 6 or 7 => 8, _ => checked((int)((kind - 12) / 2)) };
            var value = data.Slice(body, size);
            body += size;
            values.Add(kind switch
            {
                0 => null,
                8 => 0L,
                9 => 1L,
                7 => BinaryPrimitives.ReadDoubleBigEndian(value),
                < 7 => Whole(value),
                _ when kind % 2 == 1 => _encoding.GetString(value),
                _ => value.ToArray(),
            });
        }

        return [.. values];
    }

    private static long Whole(ReadOnlySpan<byte> value)
    {
        long result = (sbyte)value[0];
        foreach (var b in value[1..]) result = (result << 8) | b;
        return result;
    }

    private static long Varint(ReadOnlySpan<byte> data, ref int at)
    {
        var value = 0L;
        for (var i = 0; i < 8; i++)
        {
            var b = data[at++];
            value = (value << 7) | (long)(b & 0x7F);
            if (b < 0x80) return value;
        }

        return (value << 8) | data[at++];
    }
}
