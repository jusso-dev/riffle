using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the parts of a binary workbook (.xlsb), which holds the same as an .xlsx file in records and not in XML. Each
/// record is a number for its kind, its length and its contents.
/// </summary>
internal static class BinaryWorkbookReader
{
    private const int MaxColumns = 1024;

    private const int Row = 0;
    private const int LastCell = 11;
    private const int SharedString = 19;
    private const int Sheet = 156;
    private const int PageHeaders = 479;
    private const int CommentText = 637;

    public static List<string> ReadSharedStrings(byte[] part) =>
        [.. Records(part).Where(static r => r.Kind == SharedString).Select(static r => Text(r.Content.Span, 1, out _))];

    public static string ReadComments(byte[] part) =>
        string.Concat(Records(part).Where(static r => r.Kind == CommentText).Select(static r => Text(r.Content.Span, 1, out _) + "\n"));

    /// <summary>What each sheet is called, by the name of its part.</summary>
    /// <param name="parts">The name of the part that each link goes to.</param>
    public static Dictionary<string, string> ReadSheetNames(byte[] workbook, IReadOnlyDictionary<string, string> parts)
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, content) in Records(workbook).Where(static r => r.Kind == Sheet && r.Content.Length >= 16))
        {
            var link = Text(content.Span, 8, out var next);
            var name = Text(content.Span, next, out _);
            if (name.Length > 0 && parts.TryGetValue(link, out var part)) names[part] = OfficeXmlReader.SheetName(name, isHidden: BinaryPrimitives.ReadInt32LittleEndian(content.Span) != 0);
        }

        return names;
    }

    /// <inheritdoc cref="OfficeXmlReader.ReadWorksheet"/>
    public static (string Rows, string PageText, bool IsCut) ReadWorksheet(byte[] part, IReadOnlyList<string> sharedStrings, int maxCharacters)
    {
        var output = new StringBuilder();
        var pageText = new StringBuilder();
        var table = new TableWriter(output, maxCharacters);
        var spread = new RowSpread(output, maxCharacters);
        var gone = 0L;
        var row = new List<string>();
        var (number, last) = (0, -1);
        void EndRow()
        {
            if (row.Exists(static c => c.Length > 0))
            {
                if (number > last + 1) table.End();
                last = number;
                if (spread.Wants((double)gone / part.Length) || !table.IsInTable) table.Add(row);
            }

            row.Clear();
        }

        foreach (var (kind, content) in Records(part))
        {
            var record = content.Span;
            gone += content.Length + 2;
            if (kind == Row && record.Length >= 4)
            {
                EndRow();
                number = BinaryPrimitives.ReadInt32LittleEndian(record);
            }
            else if (kind is > Row and <= LastCell && record.Length > 8 && BinaryPrimitives.ReadInt32LittleEndian(record) is >= 0 and < MaxColumns and var column)
            {
                while (row.Count <= column) row.Add(string.Empty);
                row[column] = Cell(kind, record, sharedStrings);
            }
            else if (kind == PageHeaders)
            {
                for (var at = 2; at + 4 <= record.Length;) pageText.Append(OfficeXmlReader.PlainPageText(Text(record, at, out at))).Append('\n');
            }
        }

        EndRow();
        table.End();
        return (output.ToString(), pageText.ToString().Trim(), spread.IsCut);
    }

    private static string Cell(int kind, ReadOnlySpan<byte> record, IReadOnlyList<string> sharedStrings)
    {
        var value = record[8..];
        return kind switch
        {
            2 when value.Length >= 4 => LegacyOfficeReader.Number(LegacyOfficeReader.Rk(BinaryPrimitives.ReadInt32LittleEndian(value))),
            4 or 10 => value[0] == 0 ? "FALSE" : "TRUE",
            5 or 9 when value.Length >= 8 => LegacyOfficeReader.Number(BinaryPrimitives.ReadDoubleLittleEndian(value)),
            6 or 8 => Text(record, 8, out _).Trim(),
            7 when value.Length >= 4 && BinaryPrimitives.ReadInt32LittleEndian(value) is var index && index >= 0 && index < sharedStrings.Count => sharedStrings[index].Trim(),
            _ => string.Empty,
        };
    }

    /// <summary>Text with its length before it. A length of -1 says that there is none.</summary>
    private static string Text(ReadOnlySpan<byte> record, int at, out int next)
    {
        next = at + 4;
        if (at < 0 || next > record.Length) return string.Empty;
        var length = BinaryPrimitives.ReadInt32LittleEndian(record[at..]);
        if (length <= 0) return string.Empty;
        var bytes = (int)Math.Min(length * 2L, (record.Length - next) & ~1);
        var text = Encoding.Unicode.GetString(record.Slice(next, bytes));
        next += bytes;
        return text;
    }

    private static IEnumerable<(int Kind, ReadOnlyMemory<byte> Content)> Records(ReadOnlyMemory<byte> part)
    {
        for (var at = 0; at < part.Length;)
        {
            // Both numbers have seven bits to a byte, and the eighth says that there is another byte.
            int kind = part.Span[at++], length = 0;
            if ((kind & 0x80) != 0 && at < part.Length) kind = (kind & 0x7F) | ((part.Span[at++] & 0x7F) << 7);
            for (var shift = 0; shift < 28 && at < part.Length; shift += 7)
            {
                var next = part.Span[at++];
                length |= (next & 0x7F) << shift;
                if ((next & 0x80) == 0) break;
            }

            var end = Math.Min(part.Length, at + length);
            yield return (kind, part[at..end]);
            at = end;
        }
    }
}
