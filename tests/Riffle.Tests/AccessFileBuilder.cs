using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;

namespace Riffle.Tests;

/// <summary>
/// Writes a Microsoft Access database, with made-up people in it. Rows are put on more pages than Access would, and
/// some are moved or deleted, so that a small database has every kind of row in it.
/// </summary>
/// <param name="version">0 is Access 97, 1 is Access 2000 to 2003, and 3 is Access 2010.</param>
/// <param name="key">When it is not zero, every page is encoded with it, as the "Encode database" command does.</param>
internal sealed class AccessFileBuilder(byte version, uint key = 0)
{
    public const int YesNo = 1, Long = 4, Money = 5, Double = 7, Date = 8, Text = 10, Ole = 11, Memo = 12, Decimal = 16;

    private int RowsOnAPage => IsOld ? 3 : 7;
    private const int MostInRow = 200;

    private readonly List<byte[]> _pages = [new byte[PageSizeOf(version)], new byte[PageSizeOf(version)], new byte[PageSizeOf(version)]];
    private readonly List<object?[]> _catalogue = [];
    private readonly List<byte[]> _maps = [];

    private bool IsOld => version == 0;

    private int PageSize => PageSizeOf(version);

    private static int PageSizeOf(byte version) => version == 0 ? 2048 : 4096;

    public int AddTable(string name, (string Name, int Type)[] columns, IEnumerable<object?[]> rows, int flags = 0)
    {
        var page = NewPage();
        WriteTable(page, columns, rows);
        _catalogue.Add([page, name, 1, flags, null, null]);
        return page;
    }

    public void AddLink(string name, string database, string connect) => _catalogue.Add([0, name, 4, 0, database, connect]);

    public byte[] Build(int size = 0)
    {
        WriteTable(2, [("Id", Long), ("Name", Text), ("Type", Long), ("Flags", Long), ("Database", Memo), ("Connect", Memo)], _catalogue);
        _pages[1] = DataPage(_maps.Select(static m => (m, 0)).ToList());

        var file = new byte[Math.Max(size, _pages.Count * PageSize)];
        for (var i = 0; i < _pages.Count; i++)
        {
            var page = _pages[i].ToArray();
            if (i > 0 && key != 0) AccessReader.Scramble(BitConverter.GetBytes(key ^ (uint)i), page);
            page.CopyTo(file, i * PageSize);
        }

        file[1] = 1;
        Encoding.ASCII.GetBytes(version < 2 ? "Standard Jet DB" : "Standard ACE DB").CopyTo(file, 4);
        file[0x14] = version;
        BitConverter.GetBytes(key).CopyTo(file, 0x3E);
        AccessReader.Scramble([0xC7, 0xDA, 0x39, 0x6B], file.AsSpan(0x18, IsOld ? 126 : 128));
        return file;
    }

    private int NewPage()
    {
        _pages.Add(new byte[PageSize]);
        return _pages.Count - 1;
    }

    private void WriteTable(int page, (string Name, int Type)[] columns, IEnumerable<object?[]> rows)
    {
        var used = new List<int>();
        foreach (var some in rows.Chunk(RowsOnAPage))
        {
            var written = new List<(byte[] Row, int Flags)>();
            foreach (var row in some)
            {
                var data = WriteRow(columns, row);
                if (written.Count == 2)
                {
                    // This one has moved to a page of its own, and its old place says where to.
                    var elsewhere = NewPage();
                    _pages[elsewhere] = DataPage([(data, 0x8000)]);
                    written.Add((BitConverter.GetBytes((uint)elsewhere << 8), 0x4000));
                }
                else
                {
                    written.Add((data, 0));
                }
            }

            written.Add((WriteRow(columns, some[0]), 0x8000)); // A row that was deleted.
            used.Add(NewPage());
            _pages[used[^1]] = DataPage(written);
        }

        // The table says which row of page 1 has its map.
        BitConverter.GetBytes((1 << 8) | _maps.Count).CopyTo(_pages[page], IsOld ? 35 : 55);
        _maps.Add(WriteMap(used));
        var (counts, start, width) = IsOld ? (25, 43, 18) : (45, 63, 25);
        var definition = _pages[page];
        definition[0] = 2;
        BitConverter.GetBytes((ushort)columns.Length).CopyTo(definition, counts);
        var names = start + (columns.Length * width);
        var (isFixedAt, isVariableAt) = (0, 0);
        for (var i = 0; i < columns.Length; i++)
        {
            var (name, type) = columns[i];
            var c = definition.AsSpan(start + (i * width), width);
            var isFixed = Width(type) >= 0;
            c[0] = (byte)type;
            BinaryPrimitives.WriteUInt16LittleEndian(c[(IsOld ? 1 : 5)..], (ushort)i);
            BinaryPrimitives.WriteUInt16LittleEndian(c[(IsOld ? 3 : 7)..], (ushort)(isFixed ? 0 : isVariableAt++));
            c[12] = 2; // Decimal places.
            c[IsOld ? 13 : 15] = (byte)(isFixed ? 1 : 0);
            BinaryPrimitives.WriteUInt16LittleEndian(c[(IsOld ? 14 : 21)..], (ushort)isFixedAt);
            BinaryPrimitives.WriteUInt16LittleEndian(c[(IsOld ? 16 : 23)..], (ushort)Math.Max(0, Width(type)));
            isFixedAt += Math.Max(0, Width(type));
            byte[] text = IsOld ? [(byte)name.Length, .. Encoding.Latin1.GetBytes(name)] : [.. BitConverter.GetBytes((ushort)(name.Length * 2)), .. Encoding.Unicode.GetBytes(name)];
            text.CopyTo(definition, names);
            names += text.Length;
        }
    }

    /// <summary>One bit for each page, or a list of the pages that hold those bits.</summary>
    private byte[] WriteMap(List<int> used)
    {
        byte[] Bits(int first, int length)
        {
            var bits = new byte[length];
            foreach (var page in used) bits[(page - first) / 8] |= (byte)(1 << ((page - first) % 8));
            return bits;
        }

        if (_maps.Count % 2 == 0) return [0, .. BitConverter.GetBytes(used.Count == 0 ? 0 : used[0]), .. Bits(used.Count == 0 ? 0 : used[0], 64)];
        var map = NewPage();
        _pages[map] = [5, 1, 0, 0, .. Bits(0, PageSize - 4)];
        return [1, .. BitConverter.GetBytes(map), .. new byte[8]];
    }

    private byte[] DataPage(List<(byte[] Row, int Flags)> rows)
    {
        var page = new byte[PageSize];
        page[0] = page[1] = 1;
        var end = PageSize;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(IsOld ? 8 : 12), (ushort)rows.Count);
        for (var i = 0; i < rows.Count; i++)
        {
            end -= rows[i].Row.Length;
            rows[i].Row.CopyTo(page, end);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((IsOld ? 10 : 14) + (i * 2)), (ushort)(end | rows[i].Flags));
        }

        return page;
    }

    private static int Width(int type) => type switch { YesNo => 0, Long => 4, Money or Double or Date => 8, Decimal => 17, _ => -1 };

    private byte[] WriteRow((string Name, int Type)[] columns, object?[] values)
    {
        var mask = new byte[(columns.Length + 7) / 8];
        var fixedPart = new List<byte>();
        var variable = new List<byte[]>();
        for (var i = 0; i < columns.Length; i++)
        {
            var (type, value) = (columns[i].Type, values[i]);
            if (value is not null and not false) mask[i / 8] |= (byte)(1 << (i % 8));
            byte[] data = value switch
            {
                null or bool => [],
                int number => BitConverter.GetBytes(number),
                double number => BitConverter.GetBytes(number),
                decimal number when type == Money => BitConverter.GetBytes((long)(number * 10_000)),
                decimal number => [(byte)(number < 0 ? 0x80 : 0), .. new byte[8], .. BitConverter.GetBytes((uint)((ulong)(Math.Abs(number) * 100) >> 32)), .. BitConverter.GetBytes((uint)(ulong)(Math.Abs(number) * 100))],
                DateTime date => BitConverter.GetBytes((date - new DateTime(1899, 12, 30)).TotalDays),
                byte[] file => WriteLong(file),
                string text when type == Memo => WriteLong(WriteText(text)),
                string text => WriteText(text),
                _ => throw new NotSupportedException(),
            };
            if (Width(type) >= 0) fixedPart.AddRange(data.Concat(new byte[Width(type) - data.Length]));
            else variable.Add(data);
        }

        var places = new List<int> { (IsOld ? 1 : 2) + fixedPart.Count };
        foreach (var data in variable) places.Add(places[^1] + data.Length);
        var row = new List<byte>(IsOld ? [(byte)columns.Length] : BitConverter.GetBytes((ushort)columns.Length));
        row.AddRange(fixedPart);
        foreach (var data in variable) row.AddRange(data);
        if (IsOld)
        {
            // One byte for each place, and a list of where 256 has to be added once more.
            var steps = (row.Count + places.Count + 1 + mask.Length - 1) / 256;
            if ((row.Count + places.Count + steps + mask.Length) / 256 > steps) steps++;
            row.AddRange(Enumerable.Reverse(places).Select(static p => (byte)p));
            row.AddRange(Enumerable.Range(1, steps).Reverse().Select(step => places.FindIndex(p => p >= step * 256) is >= 0 and var at ? (byte)at : (byte)0xFF));
            row.Add((byte)variable.Count);
        }
        else
        {
            foreach (var place in Enumerable.Reverse(places)) row.AddRange(BitConverter.GetBytes((ushort)place));
            row.AddRange(BitConverter.GetBytes((ushort)variable.Count));
        }

        row.AddRange(mask);
        return [.. row];
    }

    /// <summary>Plain letters take one byte each from Access 2000 on, and others two.</summary>
    private byte[] WriteText(string text)
    {
        if (IsOld) return Encoding.Latin1.GetBytes(text);
        if (text.Length < 4) return Encoding.Unicode.GetBytes(text);
        var written = new List<byte> { 0xFF, 0xFE };
        var isShort = true;
        foreach (var letter in text)
        {
            if (letter is > '\0' and < '\u0100' != isShort)
            {
                written.Add(0);
                isShort = !isShort;
            }

            written.AddRange(isShort ? [(byte)letter] : BitConverter.GetBytes(letter));
        }

        return [.. written];
    }

    private byte[] WriteLong(byte[] value)
    {
        if (value.Length <= MostInRow) return [.. BitConverter.GetBytes((uint)value.Length | 0x80000000), .. new byte[8], .. value];
        if (value.Length <= PageSize - 100)
        {
            var page = NewPage();
            _pages[page] = DataPage([([1], 0), (value, 0)]);
            return [.. BitConverter.GetBytes((uint)value.Length | 0x40000000), .. BitConverter.GetBytes(((uint)page << 8) | 1), .. new byte[4]];
        }

        var next = 0u;
        foreach (var part in value.Chunk(PageSize - 100).Reverse())
        {
            var page = NewPage();
            _pages[page] = DataPage([([.. BitConverter.GetBytes(next), .. part], 0)]);
            next = (uint)page << 8;
        }

        return [.. BitConverter.GetBytes((uint)value.Length), .. BitConverter.GetBytes(next), .. new byte[4]];
    }

    /// <summary>An attachment as Access keeps it: the ending of its name, then the file, all of it compressed.</summary>
    public static byte[] Attachment(string ending, byte[] content)
    {
        var name = Encoding.Unicode.GetBytes(ending + "\0");
        using var packed = new MemoryStream();
        using (var stream = new ZLibStream(packed, CompressionLevel.Fastest, leaveOpen: true))
        {
            stream.Write([.. BitConverter.GetBytes(12 + name.Length), .. BitConverter.GetBytes(1), .. BitConverter.GetBytes(ending.Length + 1), .. name, .. content]);
        }

        return [.. BitConverter.GetBytes(1), .. BitConverter.GetBytes(content.Length), .. packed.ToArray()];
    }
}
