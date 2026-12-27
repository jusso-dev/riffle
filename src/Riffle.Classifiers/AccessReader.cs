using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Numerics;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the tables of a Microsoft Access database, from Access 97 to the latest. A database is a run of pages. Page
/// 2 describes a table that lists all the others, and each table has a map of the pages that its rows are on.
/// </summary>
internal sealed class AccessReader
{
    private const int CataloguePage = 2;
    private const int MostTables = 2_000;
    private const int MostColumns = 255;
    private const int LongestText = 4 * 1024 * 1024;
    private const int LargestAttachment = 16 * 1024 * 1024;
    private const int MostAttachmentBytes = 64 * 1024 * 1024;

    /// <summary>A database can be made to refer to the same rows and values without end.</summary>
    private const int MostRows = 5_000_000;
    private const long MostLongBytes = 512L * 1024 * 1024;

    /// <summary>How much of a value shows whether it is text.</summary>
    private const int EnoughToTell = 4096;

    private readonly RangedFile _file;
    private readonly DataFileRows _rows;
    private readonly List<(string Name, byte[] Content)> _attachments;
    private readonly bool _isOld;
    private readonly int _pageSize;
    private readonly uint _key;
    private int _attachmentBytes;
    private int _rowsRead;
    private long _longBytes;

    private AccessReader(RangedFile file, DataFileRows rows, List<(string Name, byte[] Content)> attachments)
    {
        _file = file;
        _rows = rows;
        _attachments = attachments;
        var start = file.Read(0, 0x18 + 128).ToArray();
        _isOld = start[0x14] == 0;
        _pageSize = _isOld ? 2048 : 4096;

        // What follows is scrambled the same way in every file. In it is the key to the other pages, if they are too.
        Scramble([0xC7, 0xDA, 0x39, 0x6B], start.AsSpan(0x18, _isOld ? 126 : 128));
        _key = BinaryPrimitives.ReadUInt32LittleEndian(start.AsSpan(0x3E));
        IsLocked = _key != 0 && start[0x14] >= 2;
    }

    /// <summary>True when the database is encrypted with its password, as Access 2007 and later do.</summary>
    private bool IsLocked { get; }

    public static bool IsMatch(ReadOnlySpan<byte> start) =>
        start.Length >= 0x18 + 128 && start.StartsWith((ReadOnlySpan<byte>)[0, 1, 0, 0]) && (start[4..].StartsWith("Standard Jet DB"u8) || start[4..].StartsWith("Standard ACE DB"u8));

    /// <param name="attachments">Filled with the files that are kept in attachment fields and other columns.</param>
    public static ExtractionResult Read(RangedFile file, int limit, List<(string Name, byte[] Content)> attachments)
    {
        var isLocked = false;
        var result = DataFileRows.Read("Access", (int)Math.Min(int.MaxValue, file.Length), limit, rows =>
        {
            var reader = new AccessReader(file, rows, attachments);
            isLocked = reader.IsLocked;
            if (!isLocked) reader.ReadTables();
        }, attachments);
        return isLocked ? new ExtractionResult("access:password-protected", result.BytesInspected, false, [], [], ["The Access database needs a password, so its contents were not inspected"]) : result;
    }

    // ─── Tables ──────────────────────────────────────────────────────────────

    private readonly record struct Column(string Name, int Type, int Number, int Place, bool IsFixed, int Length, int Scale, bool IsCalculated);

    private sealed record Table(List<Column> Columns, uint PageMap);

    private void ReadTables()
    {
        var tables = new List<(string Name, int Page, bool IsHidden)>();
        var all = new Dictionary<int, string>();
        var links = new List<List<(string, string)>>();
        ReadRows(ReadTable(CataloguePage), row =>
        {
            string Text(string column) => row.FirstOrDefault(c => c.Column.Name == column).Value as string ?? string.Empty;
            int Number(string column) => int.TryParse(Text(column), CultureInfo.InvariantCulture, out var number) ? number : 0;
            var (name, kind, flags) = (Text("Name"), Number("Type"), Number("Flags"));
            if (kind == 1) all[Number("Id") & 0xFFFFFF] = name;
            if (kind == 1 && !IsOwn(name))
            {
                // The values of a field that holds several, attachments among them, are in a hidden table.
                var isValues = (flags & 0xA0000) == 0xA0000;
                if ((flags & unchecked((int)0x80000002)) == 0 || isValues) tables.Add((name, Number("Id") & 0xFFFFFF, isValues));
            }
            else if (kind is 4 or 6)
            {
                // A table that is in another database. What Access needs to reach it can include a password.
                links.Add([("linked table", name), ("database", Text("Database")), ("connection string", Text("Connect"))]);
            }

            return tables.Count < MostTables;
        });

        if (links.Count > 0)
        {
            foreach (var link in links)
            {
                foreach (var (column, value) in link) _rows.Add(column, value);
                _rows.EndRow();
            }

            _rows.EndTable("access:links", "Linked tables");
        }

        // Another table says which field the values in a hidden table belong to. Access keeps its own pictures and styles that way.
        var fields = new Dictionary<int, (string Table, string Field)>();
        if (tables.Any(static t => t.IsHidden) && all.FirstOrDefault(static t => t.Value == "MSysComplexColumns").Key is > 0 and var owners)
        {
            ReadRows(ReadTable(owners), row =>
            {
                string Text(string column) => row.FirstOrDefault(c => c.Column.Name == column).Value as string ?? string.Empty;
                if (int.TryParse(Text("FlatTableID"), CultureInfo.InvariantCulture, out var values) && int.TryParse(Text("ConceptualTableID"), CultureInfo.InvariantCulture, out var owner))
                {
                    fields[values & 0xFFFFFF] = (all.GetValueOrDefault(owner & 0xFFFFFF, string.Empty), Text("ColumnName"));
                }

                return true;
            });
            tables.RemoveAll(t => t.IsHidden && fields.TryGetValue(t.Page, out var field) && IsOwn(field.Table));
        }

        _rows.ShareBetween(tables.Count);
        foreach (var (name, page, _) in tables)
        {
            var place = !fields.TryGetValue(page, out var owner) ? $"Table '{name}'"
                : owner.Field.StartsWith("VersionHistory_", StringComparison.Ordinal) ? $"Table '{owner.Table}', earlier versions"
                : $"Table '{owner.Table}', field '{owner.Field}'";
            try
            {
                ReadRows(ReadTable(page), row => WriteRow(row, owner.Field ?? name));
            }
            catch (Exception ex) when (ex is not (OutOfMemoryException or RangedFile.SpentException or RangedFile.FetchException))
            {
                _rows.WasCut = true;
                _rows.Warnings.Add($"{place} is damaged, so not all of it was read");
            }
            finally
            {
                _rows.EndTable($"access:{name}", place);
            }
        }
    }

    /// <summary>True for the tables that Access keeps for itself.</summary>
    private static bool IsOwn(string table) => table.StartsWith("MSys", StringComparison.Ordinal);

    private bool WriteRow(List<(Column Column, object? Value)> row, string table)
    {
        if (_rows.IsFull)
        {
            _rows.StopEarly();
            return false;
        }

        if (row.FirstOrDefault(static c => c.Column is { Name: "FileData", Type: OleType }).Value is byte[] file)
        {
            var name = row.FirstOrDefault(static c => c.Column.Name == "FileName").Value as string ?? "attachment.bin";
            _rows.Add("file name", name);
            if (ReadAttachment(file) is { } content && _attachmentBytes < MostAttachmentBytes)
            {
                _attachmentBytes += content.Length;
                _attachments.Add((name, content));
            }
            else
            {
                _rows.Miss(table, "holds a file that was not opened");
            }
        }
        else
        {
            foreach (var (column, value) in row)
            {
                if (value is byte[] bytes)
                {
                    _rows.Add(DataFileRows.Readable(column.Name), $"{table}.{column.Name}", bytes);
                }
                else
                {
                    _rows.Add(DataFileRows.Readable(column.Name), value as string);
                }
            }
        }

        _rows.EndRow();
        return true;
    }

    /// <summary>An attachment is a file with its ending in front of it, compressed unless it was already.</summary>
    private static byte[]? ReadAttachment(byte[] field)
    {
        if (field.Length < 12) return null;
        ReadOnlyMemory<byte> held = field.AsMemory(8);
        if (BinaryPrimitives.ReadInt32LittleEndian(field) == 1)
        {
            using var stream = new CappedStream(new ZLibStream(ZipContainer.AsStream(held), CompressionMode.Decompress), LargestAttachment);
            using var plain = new MemoryStream();
            stream.CopyTo(plain);
            held = plain.ToArray();
        }

        if (held.Length < 4) return null;
        var start = BinaryPrimitives.ReadInt32LittleEndian(held.Span);
        return start >= 0 && start <= held.Length ? held[start..].ToArray() : null;
    }

    private Table ReadTable(int page)
    {
        // A table with many columns is described on several pages, one after another.
        using var joined = new MemoryStream();
        var seen = new HashSet<int>();
        for (var next = page; next != 0 && seen.Count < 64;)
        {
            if (!seen.Add(next)) throw new InvalidDataException("The description of a table is damaged.");
            var part = ReadPage(next).Span;
            if (part[0] != 2) throw new InvalidDataException("The description of a table is missing.");
            joined.Write(joined.Length == 0 ? part : part[8..]);
            next = BinaryPrimitives.ReadInt32LittleEndian(part[4..]);
        }

        var data = joined.ToArray().AsSpan();
        var (counts, start, perIndex, perColumn) = _isOld ? (25, 43, 8, 18) : (45, 63, 12, 25);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(data[counts..]);
        var indexes = BinaryPrimitives.ReadInt32LittleEndian(data[(counts + 6)..]);
        var map = BinaryPrimitives.ReadUInt32LittleEndian(data[(counts + 10)..]);
        if (count > MostColumns || indexes is < 0 or > 1_000) throw new InvalidDataException("The description of a table is damaged.");

        var at = start + (indexes * perIndex);
        var names = at + (count * perColumn);
        var columns = new List<Column>();
        for (var i = 0; i < count; i++, at += perColumn)
        {
            var c = data.Slice(at, perColumn);
            var length = _isOld ? data[names] : BinaryPrimitives.ReadUInt16LittleEndian(data[names..]);
            names += _isOld ? 1 : 2;
            var name = _isOld ? Windows1252.GetString(data.Slice(names, length)) : Encoding.Unicode.GetString(data.Slice(names, length));
            names += length;

            static int Two(ReadOnlySpan<byte> from) => BinaryPrimitives.ReadUInt16LittleEndian(from);
            var isFixed = (c[_isOld ? 13 : 15] & 1) == 1;
            columns.Add(_isOld
                ? new Column(name, c[0], Two(c[1..]), isFixed ? Two(c[14..]) : Two(c[3..]), isFixed, Two(c[16..]), c[12], false)
                : new Column(name, c[0], Two(c[5..]), isFixed ? Two(c[21..]) : Two(c[7..]), isFixed, Two(c[23..]), c[12], (c[16] & 0xC0) == 0xC0));
        }

        return new Table(columns, map);
    }

    // ─── Rows ────────────────────────────────────────────────────────────────

    /// <summary>Gives each row in turn, for as long as it is told that more are wanted.</summary>
    private void ReadRows(Table table, Func<List<(Column Column, object? Value)>, bool> found)
    {
        foreach (var page in PagesOf(table.PageMap))
        {
            var data = ReadPage(page);
            if (data.Span[0] != 1) continue;
            var count = RowCount(data.Span);
            for (var i = 0; i < count; i++)
            {
                if (++_rowsRead > MostRows) throw new RangedFile.SpentException();
                var (row, isDeleted, isElsewhere) = Row(data, i);
                if (isDeleted || row.IsEmpty) continue;

                // A row that outgrew its page leaves behind where it went.
                if (isElsewhere) row = row.Length >= 4 ? Row(BinaryPrimitives.ReadUInt32LittleEndian(row.Span)) : default;
                if (!row.IsEmpty && !found(ReadRow(table.Columns, row))) return;
            }
        }
    }

    private int RowCount(ReadOnlySpan<byte> page) => Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(page[(_isOld ? 8 : 12)..]), (_pageSize - 14) / 2);

    /// <summary>One row of a page. Rows are kept from the end of the page towards its start.</summary>
    private (ReadOnlyMemory<byte> Row, bool IsDeleted, bool IsElsewhere) Row(ReadOnlyMemory<byte> page, int number)
    {
        var places = page.Span[(_isOld ? 10 : 14)..];
        int place = BinaryPrimitives.ReadUInt16LittleEndian(places[(number * 2)..]);
        var start = place & 0x1FFF;
        var end = number == 0 ? _pageSize : BinaryPrimitives.ReadUInt16LittleEndian(places[((number - 1) * 2)..]) & 0x1FFF;
        return (start < end && end <= _pageSize ? page[start..end] : default, (place & 0x8000) != 0, (place & 0x4000) != 0);
    }

    /// <summary>A row somewhere else, from its page and its number there.</summary>
    private ReadOnlyMemory<byte> Row(uint place)
    {
        var page = ReadPage((int)(place >> 8));
        return page.Span[0] == 1 && (int)(place & 0xFF) < RowCount(page.Span) ? Row(page, (int)(place & 0xFF)).Row : default;
    }

    private List<(Column Column, object? Value)> ReadRow(List<Column> columns, ReadOnlyMemory<byte> data)
    {
        var row = data.Span;
        int held = _isOld ? row[0] : BinaryPrimitives.ReadUInt16LittleEndian(row);
        var mask = row.Length - ((held + 7) / 8);
        var places = VariablePlaces(row, mask);
        var values = new List<(Column, object?)>(columns.Count);
        foreach (var column in columns)
        {
            var isSet = column.Number < held && (row[mask + (column.Number / 8)] >> (column.Number % 8) & 1) == 1;
            if (column.Type == YesNoType)
            {
                values.Add((column, isSet ? "yes" : "no"));
                continue;
            }

            if (!isSet) continue;
            ReadOnlyMemory<byte> value;
            if (column.IsFixed) value = data.Slice((_isOld ? 1 : 2) + column.Place, column.Length);
            else if (column.Place + 1 < places.Count && places[column.Place + 1] >= places[column.Place]) value = data[places[column.Place]..places[column.Place + 1]];
            else continue;

            values.Add((column, column.IsCalculated ? ReadCalculated(column, value) : Read(column, value)));
        }

        return values;
    }

    /// <summary>Where each value of no fixed length starts, and where the last one ends.</summary>
    private List<int> VariablePlaces(ReadOnlySpan<byte> row, int mask)
    {
        var places = new List<int>();
        if (!_isOld)
        {
            if (mask < 4) return places;
            var count = BinaryPrimitives.ReadUInt16LittleEndian(row[(mask - 2)..]);
            for (var i = 0; i <= count && mask - 4 - (i * 2) >= 0; i++) places.Add(BinaryPrimitives.ReadUInt16LittleEndian(row[(mask - 4 - (i * 2))..]));
            return places;
        }

        // Access 97 keeps one byte for each, and says at which of them 256 has to be added once more.
        if (mask < 2) return places;
        int held = row[mask - 1];
        var steps = (row.Length - 1) / 256;
        var at = mask - 2 - steps;
        if ((at - held) / 256 < steps) steps--;
        var taken = 0;
        for (var i = 0; i <= held && at - i >= 0; i++)
        {
            while (taken < steps && row[mask - 2 - taken] == i) taken++;
            places.Add(row[at - i] + (taken * 256));
        }

        return places;
    }

    // ─── Values ──────────────────────────────────────────────────────────────

    private const int YesNoType = 0x01;
    private const int OleType = 0x0B;

    private object? Read(Column column, ReadOnlyMemory<byte> value)
    {
        var data = value.Span;
        switch (column.Type)
        {
            case 0x02 when data.Length >= 1: return Text(data[0]);
            case 0x03 when data.Length >= 2: return Text(BinaryPrimitives.ReadInt16LittleEndian(data));
            case 0x04 when data.Length >= 4: return Text(BinaryPrimitives.ReadInt32LittleEndian(data));
            case 0x05 when data.Length >= 8: return DataFileRows.Decimal(BinaryPrimitives.ReadInt64LittleEndian(data), 4);
            case 0x06 when data.Length >= 4: return Text(BinaryPrimitives.ReadSingleLittleEndian(data));
            case 0x07 when data.Length >= 8: return DataFileRows.Number(BinaryPrimitives.ReadDoubleLittleEndian(data));
            case 0x08 when data.Length >= 8: return Date(BinaryPrimitives.ReadDoubleLittleEndian(data));
            case 0x0A: return ReadText(data);
            case 0x0C:
                var text = ReadLong(value, LongestText);
                _rows.WasCut |= text.Length == LongestText;
                return ReadText(text.Span);
            case OleType:
                var start = ReadLong(value, column.Name == "FileData" ? LargestAttachment : EnoughToTell);
                return (start.Length == EnoughToTell && DataFileRows.Text(start.Span) is not null ? ReadLong(value, LongestText) : start).ToArray();
            case 0x0F when data.Length >= 16: return new Guid(data[..16]).ToString();
            case 0x10 when data.Length >= 17:
                var number = BigInteger.Zero;
                for (var i = 1; i < 17; i += 4) number = (number << 32) | BinaryPrimitives.ReadUInt32LittleEndian(data[i..]);
                return DataFileRows.Decimal((data[0] & 0x80) != 0 ? -number : number, column.Scale);
            case 0x13 when data.Length >= 8: return Text(BinaryPrimitives.ReadInt64LittleEndian(data));
            case 0x14 when data.Length >= 19: return long.TryParse(Encoding.ASCII.GetString(data[..19]), CultureInfo.InvariantCulture, out var days) && days is >= 0 and < 3_650_000 ? DateTime.MinValue.AddDays(days).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null;
            case 0x09 or 0x11: return data.ToArray();
            default: return null;
        }

        static string Text(IFormattable number) => number.ToString(null, CultureInfo.InvariantCulture);

        // Days since 30 December 1899, as in Excel.
        static string? Date(double days)
        {
            if (days is not (> -650_000 and < 2_900_000)) return null;
            var date = new DateTime(1899, 12, 30).AddDays(Math.Truncate(days)).AddSeconds(Math.Round(Math.Abs(days - Math.Truncate(days)) * 86_400));
            return date.ToString(date.TimeOfDay == TimeSpan.Zero ? "yyyy-MM-dd" : "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        }
    }

    /// <summary>The last result of a calculated field, which has its length in front and is not always of the type that the field says.</summary>
    private object? ReadCalculated(Column column, ReadOnlyMemory<byte> value)
    {
        // Text that may be long is kept as a long value, and what is in that has the length in front.
        if (column is { Type: 0x0C } or { Type: 0x0A, Length: 0 }) value = ReadLong(value, LongestText);
        if (value.Length < 20) return null;
        value = value.Slice(20, Math.Clamp(BinaryPrimitives.ReadInt32LittleEndian(value.Span[16..]), 0, value.Length - 20));
        var data = value.Span;
        if (column.Type is 0x0A or 0x0C) return ReadText(data);
        switch (data.Length)
        {
            case 1: return data[0] == 0 ? "no" : data[0] == 0xFF ? "yes" : data[0].ToString(CultureInfo.InvariantCulture);
            case 4 when column.Type is 0x06 or 0x07 or 0x10: return BinaryPrimitives.ReadSingleLittleEndian(data).ToString(CultureInfo.InvariantCulture);
            case 8 when column.Type is not 0x08:
                // An amount of money read as a fraction is not a number, or is one far too small to be real.
                var fraction = BinaryPrimitives.ReadDoubleLittleEndian(data);
                return fraction == 0 || (double.IsFinite(fraction) && Math.Abs(fraction) > 1e-200) ? DataFileRows.Number(fraction) : DataFileRows.Decimal(BinaryPrimitives.ReadInt64LittleEndian(data), 4);
            case 16:
                var number = new BigInteger(data[8..], isUnsigned: true) + (new BigInteger(data[4..8], isUnsigned: true) << 64);
                return DataFileRows.Decimal(data[3] == 0 ? number : -number, data[2]);
            default: return Read(column with { IsCalculated = false }, value);
        }
    }

    private string ReadText(ReadOnlySpan<byte> data)
    {
        if (_isOld) return Windows1252.GetString(data);
        if (data.Length < 2 || data[0] != 0xFF || data[1] != 0xFE) return Encoding.Unicode.GetString(data);

        // Text can be kept in one byte for each letter. A zero starts and ends a part that needs two.
        var text = new StringBuilder(data.Length);
        data = data[2..];
        for (var isShort = true; data.Length > 0; isShort = !isShort)
        {
            if (isShort)
            {
                var end = data.IndexOf((byte)0);
                foreach (var letter in end < 0 ? data : data[..end]) text.Append((char)letter);
                data = end < 0 ? default : data[(end + 1)..];
            }
            else
            {
                var end = 0;
                while (end + 1 < data.Length && (data[end] != 0 || data[end + 1] != 0) && data[end] != 0) end += 2;
                text.Append(Encoding.Unicode.GetString(data[..Math.Min(end, data.Length)]));
                data = end < data.Length ? data[(end + 1)..] : default;
            }
        }

        return text.ToString();
    }

    /// <summary>A long value is in the row itself, or on another page, or on a chain of them.</summary>
    private ReadOnlyMemory<byte> ReadLong(ReadOnlyMemory<byte> field, int most)
    {
        if (field.Length < 12) return default;
        var size = BinaryPrimitives.ReadUInt32LittleEndian(field.Span);
        var length = (int)Math.Min(size & 0x3FFFFFFF, (uint)most);
        _longBytes += length;
        if (_longBytes > MostLongBytes) throw new RangedFile.SpentException();
        if ((size & 0x80000000) != 0) return field.Slice(12, Math.Min(length, field.Length - 12));

        var place = BinaryPrimitives.ReadUInt32LittleEndian(field.Span[4..]);
        if ((size & 0x40000000) != 0) return Row(place) is var whole && whole.Length > length ? whole[..length] : whole;

        using var joined = new MemoryStream();
        for (var hops = 0; place != 0 && joined.Length < length; hops++)
        {
            var part = Row(place);
            if (part.Length <= 4 || hops > LargestAttachment / 1024) throw new InvalidDataException("A long value is damaged.");
            joined.Write(part.Span[4..Math.Min(part.Length, (int)Math.Min(part.Length, 4 + length - joined.Length))]);
            place = BinaryPrimitives.ReadUInt32LittleEndian(part.Span);
        }

        return joined.ToArray();
    }

    // ─── Pages ───────────────────────────────────────────────────────────────

    /// <summary>The pages that a table's rows are on, from a row of bits, or from a list of pages of bits.</summary>
    private IEnumerable<int> PagesOf(uint map)
    {
        var bits = Row(map);
        if (bits.Length < 5) yield break;
        var last = (int)Math.Min(int.MaxValue, _file.Length / _pageSize);
        if (bits.Span[0] == 0)
        {
            var first = BinaryPrimitives.ReadInt32LittleEndian(bits.Span[1..]);
            foreach (var page in Set(bits[5..], first)) yield return page;
            yield break;
        }

        for (var i = 0; 1 + (i * 4) + 4 <= bits.Length; i++)
        {
            var page = BinaryPrimitives.ReadInt32LittleEndian(bits.Span[(1 + (i * 4))..]);
            if (page <= 0 || page >= last) continue;
            var more = ReadPage(page);
            if (more.Span[0] != 5) continue;
            foreach (var set in Set(more[4..], i * (_pageSize - 4) * 8)) yield return set;
        }

        IEnumerable<int> Set(ReadOnlyMemory<byte> bits, int first)
        {
            for (var i = 0; i < bits.Length * 8; i++)
            {
                if ((bits.Span[i / 8] >> (i % 8) & 1) == 1 && first + i > 0 && first + i < last) yield return first + i;
            }
        }
    }

    private ReadOnlyMemory<byte> ReadPage(int number)
    {
        if (number <= 0) throw new InvalidDataException("The database refers to a page outside itself.");
        var page = _file.Read((long)number * _pageSize, _pageSize);
        if (_key == 0) return page;

        // Access can encode a database so that its text cannot be seen in another program. The key is in the file.
        var plain = page.ToArray();
        var key = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(key, _key ^ (uint)number);
        Scramble(key, plain);
        return plain;
    }

    /// <summary>RC4, which does the same thing in both directions.</summary>
    internal static void Scramble(ReadOnlySpan<byte> key, Span<byte> data)
    {
        Span<byte> state = stackalloc byte[256];
        for (var i = 0; i < 256; i++) state[i] = (byte)i;
        for (int i = 0, j = 0; i < 256; i++)
        {
            j = (j + state[i] + key[i % key.Length]) & 0xFF;
            (state[i], state[j]) = (state[j], state[i]);
        }

        for (int n = 0, i = 0, j = 0; n < data.Length; n++)
        {
            i = (i + 1) & 0xFF;
            j = (j + state[i]) & 0xFF;
            (state[i], state[j]) = (state[j], state[i]);
            data[n] ^= state[(state[i] + state[j]) & 0xFF];
        }
    }
}
