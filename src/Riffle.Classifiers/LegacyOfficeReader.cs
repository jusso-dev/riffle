using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>Text from Word, Excel, and PowerPoint files saved in the 97 to 2003 formats.</summary>
internal static class LegacyOfficeReader
{
    /// <summary>Returns null when the document needs a password.</summary>
    /// <param name="cut">True when there was more than could be read.</param>
    public static string? ReadWord(CompoundFile file, int maxCharacters, out bool cut)
    {
        cut = false;
        var main = file.Read("WordDocument");
        if (main.Length < 0x1AA) return string.Empty;
        var flags = U16(main, 0x0A);
        if ((flags & 0x0100) != 0) return null;

        var table = file.Read((flags & 0x0200) != 0 ? "1Table" : "0Table");
        int at = I32(main, 0x1A2), end = at + I32(main, 0x1A6);
        var raw = new StringBuilder();
        if (at >= 0 && end <= table.Length)
        {
            // Skip formatting blocks to reach the piece table, which says where each run of text is.
            while (at + 3 <= end && table[at] == 1) at += 3 + U16(table, at + 1);
            if (at + 5 <= end && table[at] == 2)
            {
                var size = I32(table, at + 1);
                var start = at + 5;
                var pieces = Math.Max(0, (size - 4) / 12);
                for (var i = 0; i < pieces && raw.Length < maxCharacters && size <= table.Length - start; i++)
                {
                    var length = I32(table, start + (i + 1) * 4) - I32(table, start + i * 4);
                    var position = I32(table, start + (pieces + 1) * 4 + i * 8 + 2);
                    var narrow = (position & 0x40000000) != 0;
                    position &= 0x3FFFFFFF;
                    if (narrow) position /= 2;
                    var bytes = (long)length * (narrow ? 1 : 2);
                    if (length <= 0 || position + bytes > main.Length) continue;
                    var span = main.AsSpan(position, (int)bytes);
                    raw.Append(narrow ? Windows1252.GetString(span) : Encoding.Unicode.GetString(span));
                }
            }
        }

        cut = raw.Length >= maxCharacters;
        return raw.Length > 0 ? CleanWordText(raw.ToString()) : ReadableRuns(main, maxCharacters);
    }

    private const char CellEnd = '\u0007';

    /// <summary>
    /// Puts a line end after each row of a table. A cell ends with a mark, and a row with one more, so an empty cell
    /// looks like the end of a row. The rows of a table are as long as each other, which tells them apart.
    /// </summary>
    internal static string WithRowEnds(string raw)
    {
        const int WidestRow = 64;
        const int RowsToCompare = 50;
        if (!raw.Contains(CellEnd, StringComparison.Ordinal)) return raw;
        var cells = raw.Split(CellEnd);
        var output = new StringBuilder(raw.Length);
        var marks = cells.Length - 1; // The text after the last mark is not in a cell.
        for (var at = 0; at < marks;)
        {
            var from = at;
            var length = Enumerable.Range(2, WidestRow).FirstOrDefault(n => IsRowLength(from, n));

            // Rows with merged cells have fewer, and one row has none to be compared with. Those are taken one at a
            // time, up to the first empty cell.
            var isTable = length > 0;
            if (!isTable) length = Enumerable.Range(2, WidestRow).FirstOrDefault(n => EndsRow(from + n - 1));
            if (length == 0)
            {
                output.Append(cells[at++]).Append(CellEnd);
                continue;
            }

            do
            {
                output.AppendJoin(CellEnd, cells.AsSpan(at, length - 1)).Append('\n');
                at += length;
            }
            while (isTable && EndsRow(at + length - 1));
        }

        return output.Append(cells[^1]).ToString();

        bool EndsRow(int index) => index < marks && cells[index].Length == 0;

        bool IsRowLength(int start, int length)
        {
            for (var row = 0; row < RowsToCompare; row++)
            {
                var next = start + (row * length);
                if (row > 0 && (next >= marks || cells[next].Contains('\r', StringComparison.Ordinal))) return row > 1 && next <= marks;
                if (!EndsRow(next + length - 1)) return false;
            }

            return true;
        }
    }

    private static string CleanWordText(string raw)
    {
        raw = WithRowEnds(raw);
        var text = new StringBuilder(raw.Length);
        var instructions = 0;
        foreach (var ch in raw)
        {
            switch (ch)
            {
                case '\u0013': instructions++; break;
                case '\u0014' or '\u0015': instructions = Math.Max(0, instructions - 1); break;
                case var _ when instructions > 0: break;
                case CellEnd: text.Append('\t'); break;
                case '\r' or '\u000B' or '\u000C': text.Append('\n'); break;
                case '\u001E': text.Append('-'); break;
                case '\t' or '\n' or >= ' ': text.Append(ch); break;
            }
        }

        return text.ToString();
    }

    /// <summary>Slide text, notes, and page headers in the order they are stored.</summary>
    /// <param name="cut">True when there was more than could be read.</param>
    public static string? ReadPowerPoint(CompoundFile file, int maxCharacters, out bool cut)
    {
        cut = false;
        if (file.Has("EncryptedSummary")) return null;
        var data = file.Read("PowerPoint Document");
        var text = new StringBuilder();
        for (var at = 0; at + 8 <= data.Length && text.Length < maxCharacters;)
        {
            var isContainer = (U16(data, at) & 0x0F) == 0x0F;
            var type = U16(data, at + 2);
            var length = I32(data, at + 4);
            at += 8;
            if (isContainer) continue;
            if (length < 0 || length > data.Length - at)
            {
                cut = true;
                break;
            }

            var content = data.AsSpan(at, length);
            if (type is 0x0FA0 or 0x0FBA) text.Append(Encoding.Unicode.GetString(content)).Append('\n');
            else if (type == 0x0FA8) text.Append(Windows1252.GetString(content)).Append('\n');
            at += length;
        }

        cut |= text.Length >= maxCharacters;
        return text.Replace('\r', '\n').Replace('\u000B', '\n').ToString();
    }

    /// <summary>Documents and macros that a presentation holds. Each is a file of its own, usually compressed.</summary>
    public static IEnumerable<byte[]> EmbeddedInPowerPoint(CompoundFile file, int maxBytes)
    {
        const int EmbeddedObject = 0x1011;
        var data = file.Read("PowerPoint Document");
        for (long at = 0; at + 8 <= data.Length;)
        {
            var isPacked = (U16(data, (int)at) >> 4) == 1;
            var (kind, length) = (U16(data, (int)at + 2), (long)(uint)I32(data, (int)at + 4));
            at += 8;
            var content = data.AsMemory((int)at, (int)Math.Min(length, data.Length - at));
            at += length;
            if (kind != EmbeddedObject || content.Length < 6) continue;
            yield return isPacked ? Unpacked(content[4..], maxBytes) : content.ToArray();
        }

        static byte[] Unpacked(ReadOnlyMemory<byte> packed, int maxBytes)
        {
            using var output = new MemoryStream();
            try
            {
                using var stream = new CappedStream(new System.IO.Compression.ZLibStream(ZipContainer.AsStream(packed), System.IO.Compression.CompressionMode.Decompress), maxBytes);
                stream.CopyTo(output);
            }
            catch (InvalidDataException)
            {
                // Whatever could be unpacked is kept.
            }

            return output.ToArray();
        }
    }

    /// <summary>Worksheet rows as "header: value" pairs, plus page headers and footers.</summary>
    public static (List<(string? Name, string Rows)> Sheets, string PageText, bool Cut)? ReadExcel(CompoundFile file, int maxCharacters)
    {
        var cut = false;
        var data = file.Read(file.Has("Workbook") ? "Workbook" : "Book");
        var strings = new List<string>();
        var rows = new SortedDictionary<int, SortedDictionary<int, string>>();
        var sheets = new List<(string? Name, string Rows)>();
        var names = new Dictionary<int, string>();
        string? sheet = null;
        var written = 0;
        var pageText = new StringBuilder();
        var formulaCell = (Row: -1, Column: -1);

        void Set(int row, int column, string value)
        {
            if (value.Length == 0 || column > LastColumn) return;
            if (!rows.TryGetValue(row, out var cells)) rows[row] = cells = [];
            cells[column] = value;
        }

        void EndSheet()
        {
            var output = new StringBuilder();
            var table = new TableWriter(output, Math.Max(0, maxCharacters - written));
            var spread = new RowSpread(output, Math.Max(0, maxCharacters - written));
            var (last, seen) = (-1, 0);
            foreach (var (row, cells) in rows)
            {
                if (row > last + 1) table.End();
                last = row;
                if (spread.Wants((double)++seen / rows.Count) || !table.IsInTable) table.Add(new SheetRow(cells));
            }

            table.End();
            var text = output.ToString();
            cut |= spread.IsCut;
            written += text.Length;
            if (!string.IsNullOrWhiteSpace(text)) sheets.Add((sheet, text));
            rows.Clear();
        }

        for (var at = 0; at + 4 <= data.Length;)
        {
            int type = U16(data, at), length = U16(data, at + 2);
            at += 4;
            if (at + length > data.Length)
            {
                cut = true;
                break;
            }

            var record = data.AsSpan(at, length);
            switch (type)
            {
                case 0x002F: return null;
                case 0x0809:
                    EndSheet();
                    sheet = names.GetValueOrDefault(at - 4);
                    break;
                case 0x0085 when length >= 8:
                    // The list of sheets says where each one starts, and whether Excel shows it.
                    var isUnicode = file.Has("Workbook");
                    var letters = isUnicode ? record[8..] : record[7..];
                    var name = isUnicode && (record[7] & 1) == 1 ? Encoding.Unicode.GetString(letters[..Math.Min(letters.Length, record[6] * 2)]) : Encoding.Latin1.GetString(letters[..Math.Min(letters.Length, record[6])]);
                    if (name.Length > 0) names[I32(data, at)] = OfficeXmlReader.SheetName(name, isHidden: (record[4] & 3) != 0);
                    break;
                case 0x00FC:
                    var parts = new List<ReadOnlyMemory<byte>> { data.AsMemory(at, length) };
                    var next = at + length;
                    while (next + 4 <= data.Length && U16(data, next) == 0x003C && next + 4 + U16(data, next + 2) <= data.Length)
                    {
                        parts.Add(data.AsMemory(next + 4, U16(data, next + 2)));
                        next += 4 + U16(data, next + 2);
                    }

                    strings = new BiffStrings(parts).ReadTable();
                    break;
                case 0x00FD when length >= 10:
                    var index = I32(data, at + 6);
                    if (index >= 0 && index < strings.Count) Set(U16(data, at), U16(data, at + 2), strings[index]);
                    break;
                case 0x0204 or 0x00D6 when length >= 9:
                    Set(U16(data, at), U16(data, at + 2), BiffStrings.ReadSingle(data.AsMemory(at + 6, length - 6)));
                    break;
                case 0x0203 when length >= 14:
                    Set(U16(data, at), U16(data, at + 2), Number(BinaryPrimitives.ReadDoubleLittleEndian(record[6..])));
                    break;
                case 0x027E when length >= 10:
                    Set(U16(data, at), U16(data, at + 2), Number(Rk(I32(data, at + 6))));
                    break;
                case 0x00BD when length >= 6:
                    for (int i = 4, column = U16(data, at + 2); i + 6 <= length - 2; i += 6, column++) Set(U16(data, at), column, Number(Rk(I32(data, at + i + 2))));
                    break;
                case 0x0006 when length >= 14:
                    formulaCell = (U16(data, at), U16(data, at + 2));
                    if (U16(data, at + 12) != 0xFFFF) Set(formulaCell.Row, formulaCell.Column, Number(BinaryPrimitives.ReadDoubleLittleEndian(record[6..])));
                    break;
                case 0x0207 when length >= 3 && formulaCell.Row >= 0:
                    Set(formulaCell.Row, formulaCell.Column, BiffStrings.ReadSingle(data.AsMemory(at, length)));
                    break;
                case 0x0014 or 0x0015 when length >= 3:
                    pageText.Append(OfficeXmlReader.PlainPageText(BiffStrings.ReadSingle(data.AsMemory(at, length)))).Append('\n');
                    break;
            }

            at += length;
        }

        EndSheet();
        return (sheets, pageText.ToString(), cut);
    }

    /// <summary>The last column that Excel 97 to 2003 has, IV.</summary>
    private const int LastColumn = 255;

    /// <summary>A row that takes room only for the cells it has. A sheet can have one far to the right on every row.</summary>
    private sealed class SheetRow(SortedDictionary<int, string> cells) : IReadOnlyList<string>
    {
        public int Count { get; } = cells.Keys.Last() + 1;

        public string this[int column] => cells.GetValueOrDefault(column) ?? string.Empty;

        public IEnumerator<string> GetEnumerator()
        {
            for (var column = 0; column < Count; column++) yield return this[column];
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    internal static double Rk(int value)
    {
        var number = (value & 2) != 0 ? value >> 2 : BitConverter.Int64BitsToDouble((long)(value & unchecked((int)0xFFFFFFFC)) << 32);
        return (value & 1) != 0 ? number / 100 : number;
    }

    internal static string Number(double value) =>
        double.IsFinite(value) ? value.ToString(value == Math.Floor(value) && Math.Abs(value) < 1e18 ? "F0" : "R", CultureInfo.InvariantCulture) : string.Empty;

    private static int U16(byte[] data, int at) => at >= 0 && at + 2 <= data.Length ? BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(at)) : 0;

    private static int I32(byte[] data, int at) => at >= 0 && at + 4 <= data.Length ? BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(at)) : 0;

    /// <summary>Longer runs of printable text, for files older than Word 97 or too damaged to follow.</summary>
    private static string ReadableRuns(byte[] data, int maxCharacters)
    {
        var text = new StringBuilder();
        var run = new StringBuilder();
        foreach (var b in data)
        {
            if (b is >= 32 and < 127 or 9)
            {
                run.Append((char)b);
                continue;
            }

            if (run.Length >= 6) text.Append(run).Append('\n');
            run.Clear();
            if (text.Length > maxCharacters) break;
        }

        return text.Append(run).ToString();
    }

    /// <summary>Excel strings, which can be split across records and change character width partway.</summary>
    private sealed class BiffStrings(List<ReadOnlyMemory<byte>> parts)
    {
        private int _part;
        private int _at;

        private bool AtEnd => _part >= parts.Count;

        public static string ReadSingle(ReadOnlyMemory<byte> data) => new BiffStrings([data]).ReadString();

        public List<string> ReadTable()
        {
            Skip(4);
            var count = Read16() | (Read16() << 16);
            var strings = new List<string>();
            for (var i = 0; i < count && !AtEnd; i++) strings.Add(ReadString());
            return strings;
        }

        private string ReadString()
        {
            var length = Read16();
            var flags = ReadByte();
            var runs = (flags & 8) != 0 ? Read16() : 0;
            var extra = (flags & 4) != 0 ? Read16() | (Read16() << 16) : 0;
            var text = new StringBuilder(length);
            var wide = (flags & 1) != 0;
            while (text.Length < length && !AtEnd)
            {
                if (_at >= parts[_part].Length)
                {
                    // Text that carries on in the next record starts with a new width flag.
                    _part++;
                    _at = 0;
                    if (AtEnd) break;
                    wide = (ReadByte() & 1) != 0;
                }

                var span = parts[_part].Span[_at..];
                var take = Math.Min(length - text.Length, wide ? span.Length / 2 : span.Length);
                if (take == 0) break;
                text.Append(wide ? Encoding.Unicode.GetString(span[..(take * 2)]) : Encoding.Latin1.GetString(span[..take]));
                _at += wide ? take * 2 : take;
            }

            Skip(runs * 4L + extra);
            return text.ToString();
        }

        private byte ReadByte()
        {
            while (!AtEnd && _at >= parts[_part].Length)
            {
                _part++;
                _at = 0;
            }

            return AtEnd ? (byte)0 : parts[_part].Span[_at++];
        }

        private int Read16() => ReadByte() | (ReadByte() << 8);

        private void Skip(long count)
        {
            while (count > 0 && !AtEnd)
            {
                var step = (int)Math.Min(count, parts[_part].Length - _at);
                _at += step;
                count -= step;
                if (count <= 0) break;
                _part++;
                _at = 0;
            }
        }
    }
}
