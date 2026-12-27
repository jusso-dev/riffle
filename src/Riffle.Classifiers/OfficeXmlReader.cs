using System.Globalization;
using System.Text;
using System.Xml;

namespace Riffle.Classifiers;

/// <summary>
/// Reads text from Office document XML as a stream. Text gathered before a limit or a fault is kept,
/// so a large or shortened file still yields what it holds.
/// </summary>
internal static class OfficeXmlReader
{
    private const int MaxColumns = 1024;

    private static XmlReader Open(Stream xml) => XmlReader.Create(
        xml,
        new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true, IgnoreProcessingInstructions = true });

    /// <summary>
    /// Paragraph text from Word and PowerPoint. Deleted text that change tracking still holds is
    /// included, because anyone who opens the file can recover it.
    /// </summary>
    public static (string Text, string Tables) ReadParagraphs(byte[] xml)
    {
        var text = new StringBuilder();
        var tables = new StringBuilder();
        var open = new Stack<List<List<StringBuilder>>>();
        void Append(string value)
        {
            text.Append(value);
            if (open.TryPeek(out var rows) && rows.Count > 0 && rows[^1].Count > 0) rows[^1][^1].Append(value);
        }

        Read(xml, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                switch (reader.LocalName)
                {
                    case "t" or "delText" or "text":
                        Append(ReadText(reader));
                        break;
                    case "tbl" when open.Count < 16:
                        open.Push([]);
                        break;
                    case "tr" when open.TryPeek(out var rows):
                        rows.Add([]);
                        break;
                    case "tab":
                        text.Append('\t');
                        break;
                    case "br" or "cr":
                        text.Append('\n');
                        break;
                    case "tc":
                        // Keep table cells apart, or adjoining numbers would run together.
                        text.Append('\t');
                        if (open.TryPeek(out var current) && current.Count > 0) current[^1].Add(new StringBuilder());
                        break;
                }
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
                if (reader.LocalName is "p" or "threadedComment" && text.Length > 0 && text[^1] != '\n')
                {
                    text.Append('\n');
                    if (open.TryPeek(out var rows) && rows.Count > 0 && rows[^1].Count > 0) rows[^1][^1].Append(' ');
                }
                else if (reader.LocalName == "tbl" && open.TryPop(out var finished))
                {
                    tables.Append(TableText.Format(finished.Select(static row => (IReadOnlyList<string>)row.Select(static cell => cell.ToString()).ToList()).ToList()));
                }
            }

            return true;
        });
        return (text.ToString(), tables.ToString());
    }

    /// <summary>Text and tables from OpenDocument, which keeps text directly inside its paragraphs.</summary>
    public static (string Text, string Tables) ReadOpenDocument(byte[] xml)
    {
        var text = new StringBuilder();
        var tables = new StringBuilder();
        var open = new Stack<List<List<StringBuilder>>>();
        var paragraphs = 0;
        void Append(string value)
        {
            text.Append(value);
            if (open.TryPeek(out var rows) && rows.Count > 0 && rows[^1].Count > 0) rows[^1][^1].Append(value);
        }

        Read(xml, reader =>
        {
            switch (reader.NodeType, reader.LocalName)
            {
                case (XmlNodeType.Element, "p" or "h") when !reader.IsEmptyElement: paragraphs++; break;
                case (XmlNodeType.Element, "s" or "tab"): Append(reader.LocalName == "s" ? " " : "\t"); break;
                case (XmlNodeType.Element, "line-break"): Append("\n"); break;
                case (XmlNodeType.Element, "table") when !reader.IsEmptyElement && open.Count < 16: open.Push([]); break;
                case (XmlNodeType.Element, "table-row") when open.TryPeek(out var rows): rows.Add([]); break;
                case (XmlNodeType.Element, "table-cell") when open.TryPeek(out var current) && current.Count > 0: current[^1].Add(new StringBuilder()); break;
                case (XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace, _) when paragraphs > 0: Append(reader.Value); break;
                case (XmlNodeType.EndElement, "p" or "h"):
                    paragraphs = Math.Max(0, paragraphs - 1);
                    if (text.Length > 0 && text[^1] != '\n') text.Append('\n');
                    break;
                case (XmlNodeType.EndElement, "table") when open.TryPop(out var finished):
                    tables.Append(TableText.Format(finished.Select(static row => (IReadOnlyList<string>)row.Select(static cell => cell.ToString()).ToList()).ToList()));
                    break;
            }

            return true;
        });
        return (text.ToString(), tables.ToString());
    }

    /// <summary>
    /// Removes Excel's layout codes from a page header or footer, such as &C for centre, leaving the
    /// text that prints.
    /// </summary>
    public static string PlainPageText(string value)
    {
        var text = new StringBuilder();
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] != '&' || i + 1 >= value.Length)
            {
                text.Append(value[i]);
                continue;
            }

            var code = value[++i];
            if (code == '&') text.Append('&');
            else if (code is 'L' or 'C' or 'R') text.Append('\n');
            else if (code == '"') i = value.IndexOf('"', i + 1) is var close and >= 0 ? close : value.Length;
            else if (code == 'K') i = Math.Min(value.Length - 1, i + 6);
            else if (char.IsAsciiDigit(code)) while (i + 1 < value.Length && char.IsAsciiDigit(value[i + 1])) i++;
        }

        return text.ToString();
    }

    /// <summary>The name of the part that each link of a workbook goes to.</summary>
    public static Dictionary<string, string> ReadLinks(byte[] links)
    {
        var parts = new Dictionary<string, string>(StringComparer.Ordinal);
        Read(links, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Relationship" && reader.GetAttribute("Id") is { } id && reader.GetAttribute("Target") is { } target)
            {
                parts[id] = target.StartsWith('/') ? target[1..] : $"xl/{target}";
            }

            return true;
        });

        return parts;
    }

    /// <summary>What each sheet of a workbook is called, by the name of its part. A sheet that Excel does not show is worth knowing about.</summary>
    public static Dictionary<string, string> ReadSheetNames(byte[] workbook, IReadOnlyDictionary<string, string> parts)
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Read(workbook, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "sheet" && reader.GetAttribute("name") is { Length: > 0 } name)
            {
                var link = string.Empty;
                for (var more = reader.MoveToFirstAttribute(); more; more = reader.MoveToNextAttribute())
                {
                    if (reader is { LocalName: "id", Prefix.Length: > 0 }) link = reader.Value;
                }

                reader.MoveToElement();
                if (parts.TryGetValue(link, out var part)) names[part] = SheetName(name, reader.GetAttribute("state") is "hidden" or "veryHidden");
            }

            return true;
        });
        return names;
    }

    public static string SheetName(string name, bool isHidden) => $"{(isHidden ? "Hidden sheet" : "Sheet")} '{name}'";

    public static List<string> ReadSharedStrings(byte[] xml)
    {
        var strings = new List<string>();
        StringBuilder? current = null;
        Read(xml, reader =>
        {
            switch (reader.NodeType, reader.LocalName)
            {
                case (XmlNodeType.Element, "si"):
                    current = new StringBuilder();
                    if (reader.IsEmptyElement) strings.Add(string.Empty);
                    break;
                case (XmlNodeType.Element, "t"):
                    current?.Append(ReadText(reader));
                    break;
                case (XmlNodeType.EndElement, "si"):
                    strings.Add(current?.ToString() ?? string.Empty);
                    break;
            }

            return true;
        });
        return strings;
    }

    /// <summary>The most of one sheet to unpack. It is read as it is unpacked, and never held whole.</summary>
    private const int LargestSheet = 512 * 1024 * 1024;

    /// <summary>Rows of a worksheet, written as "header: value" pairs so each cell keeps its context.</summary>
    /// <param name="length">How long the sheet is, or 0 when that is not known.</param>
    public static (string Rows, string PageText, bool IsCut) ReadWorksheet(Stream sheet, long length, IReadOnlyList<string> sharedStrings, int maxCharacters)
    {
        using var xml = new CappedStream(sheet, LargestSheet);
        var output = new StringBuilder();
        var spread = new RowSpread(output, maxCharacters);
        var pageText = new StringBuilder();
        var table = new TableWriter(output, maxCharacters);
        var (number, last) = (0, 0);
        var row = new List<string>();
        var column = -1;
        string? type = null;

        void SetCell(string value)
        {
            if (column is < 0 or >= MaxColumns) return;
            while (row.Count <= column) row.Add(string.Empty);
            row[column] = value.Trim();
        }

        var isWhole = Read(xml, reader =>
        {
            switch (reader.NodeType, reader.LocalName)
            {
                case (XmlNodeType.Element, "row"):
                    row.Clear();
                    column = -1;
                    number = int.TryParse(reader.GetAttribute("r"), NumberStyles.None, CultureInfo.InvariantCulture, out var given) ? given : number + 1;
                    break;
                case (XmlNodeType.Element, "sheetData"):
                    table.End();
                    (number, last) = (0, 0);
                    break;
                case (XmlNodeType.Element, "c" or "cell"):
                    column = ColumnOf(reader.GetAttribute("r")) ?? column + 1;
                    type = reader.GetAttribute("t");
                    break;
                case (XmlNodeType.Element, "v"):
                    var raw = ReadText(reader);
                    SetCell(type == "s"
                        ? int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var index) && index < sharedStrings.Count ? sharedStrings[index] : string.Empty
                        : type is null or "n" ? PlainNumber(raw) : raw);
                    break;
                case (XmlNodeType.Element, "t") when type == "inlineStr":
                    var existing = column >= 0 && column < row.Count ? row[column] : string.Empty;
                    SetCell(existing + ReadText(reader));
                    break;
                case (XmlNodeType.Element, "oddHeader" or "evenHeader" or "firstHeader" or "oddFooter" or "evenFooter" or "firstFooter"):
                    pageText.Append(PlainPageText(ReadText(reader))).Append('\n');
                    break;
                case (XmlNodeType.EndElement, "row") when row.Any(static c => c.Length > 0):
                    // Excel leaves empty rows out.
                    if (number > last + 1) table.End();
                    last = number;
                    if (spread.Wants(length > 0 ? (double)xml.Taken / length : 0) || !table.IsInTable) table.Add(row);
                    break;
            }

            return true;
        });

        table.End();
        return (output.ToString(), pageText.ToString(), spread.IsCut || !isWhole || xml.WasCut);
    }

    /// <summary>Excel writes long whole numbers in scientific form, which would hide card and account numbers.</summary>
    public static string PlainNumber(string raw) =>
        raw.Contains('E', StringComparison.OrdinalIgnoreCase) &&
        double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) &&
        Math.Abs(value) < 1e18 && value == Math.Floor(value)
            ? value.ToString("F0", CultureInfo.InvariantCulture)
            : raw;

    private static int? ColumnOf(string? reference)
    {
        var index = 0;
        foreach (var ch in reference ?? string.Empty)
        {
            if (!char.IsAsciiLetter(ch)) break;
            index = index * 26 + (char.ToUpperInvariant(ch) - 'A' + 1);
        }

        return index > 0 ? index - 1 : null;
    }

    /// <summary>Text directly inside the current element, leaving the reader on its end tag.</summary>
    public static string ReadText(XmlReader reader)
    {
        if (reader.IsEmptyElement) return string.Empty;
        var text = new StringBuilder();
        var depth = reader.Depth;
        while (reader.Read() && reader.Depth > depth)
        {
            if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace or XmlNodeType.Whitespace) text.Append(reader.Value);
        }

        return text.ToString();
    }

    public static void Read(byte[] xml, Func<XmlReader, bool> visit) => Read(new MemoryStream(xml, writable: false), visit);

    /// <returns>False when it could not be read to its end.</returns>
    private static bool Read(Stream xml, Func<XmlReader, bool> visit)
    {
        try
        {
            using var reader = Open(xml);
            while (reader.Read() && visit(reader))
            {
            }

            return true;
        }
        catch (Exception ex) when (ex is XmlException or InvalidDataException or IOException)
        {
            // The part was cut short or is malformed. Everything visited so far has been kept.
            return false;
        }
    }
}
