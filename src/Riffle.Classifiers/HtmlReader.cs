using System.Net;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the text and tables of a web page in one pass, as forgivingly as a browser does. Rows and cells may
/// be left open, and tables can sit inside other tables, which is how most email is laid out.
/// </summary>
internal static class HtmlReader
{
    private const int DeepestTable = 40;

    /// <summary>A cell can be said to stand over thousands of columns or rows, but no real one does.</summary>
    private const int WidestCell = 64;

    private sealed class Row
    {
        public List<string> Cells { get; } = [];

        /// <summary>True until a cell says that it holds a value and not a heading.</summary>
        public bool IsHeading { get; set; } = true;
    }

    private sealed class Table
    {
        /// <summary>For each column that a cell reaches down, the last row it covers.</summary>
        private readonly Dictionary<int, int> _covered = [];
        private (int Columns, int Rows) _span = (1, 1);

        public List<Row> Rows { get; } = [];

        public StringBuilder? Cell { get; private set; }

        public void StartRow()
        {
            EndCell();
            Rows.Add(new Row());
        }

        public void StartCell(bool isHeading, int columns, int rows)
        {
            EndCell();
            if (Rows.Count == 0) Rows.Add(new Row());

            // The rest of a row stays in its columns when a cell of an earlier row reaches down into it.
            var cells = Rows[^1].Cells;
            while (_covered.GetValueOrDefault(cells.Count, -1) >= Rows.Count - 1) cells.Add(string.Empty);
            if (!isHeading) Rows[^1].IsHeading = false;
            (Cell, _span) = (new StringBuilder(), (columns, rows));
        }

        public void EndCell()
        {
            if (Cell is not { } cell) return;
            Cell = null;
            var cells = Rows[^1].Cells;
            for (var i = 0; i < _span.Columns; i++)
            {
                if (_span.Rows > 1) _covered[cells.Count] = Rows.Count - 2 + _span.Rows;
                cells.Add(i > 0 ? string.Empty : string.Join(' ', cell.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)));
            }
        }
    }

    /// <summary>The text of a page, and its tables as "heading: value ; heading: value" lines.</summary>
    public static (string Text, string Rows) Read(string html)
    {
        var page = new StringBuilder();
        var rows = new StringBuilder();
        var tables = new Stack<Table>();
        var skipped = new Dictionary<string, bool>(StringComparer.Ordinal);

        for (var at = 0; at < html.Length;)
        {
            var tag = NextTag(html, at, out var name, out var isClosing, out var end);
            AddText(html.AsSpan(at, tag - at));
            if (tag >= html.Length) break;
            at = end;
            switch (name)
            {
                case "script" or "style" when !isClosing:
                    // Once there is no end to be found, it is not looked for again.
                    var close = skipped.ContainsKey(name) ? -1 : html.Find($"</{name}", at);
                    if (close >= 0) at = close;
                    else skipped[name] = true;
                    break;
                case "table" when !isClosing:
                    if (tables.Count < DeepestTable) tables.Push(new Table());
                    break;
                case "table" when tables.Count > 0:
                    EndTable();
                    break;
                case "tr" when tables.TryPeek(out var table):
                    if (isClosing) table.EndCell();
                    else table.StartRow();
                    break;
                case "td" or "th" when tables.TryPeek(out var table):
                    if (isClosing) table.EndCell();
                    else table.StartCell(name == "th", Span(html.AsSpan(tag, end - tag), "colspan"), Span(html.AsSpan(tag, end - tag), "rowspan"));
                    break;
            }

            AddText(" ");
        }

        while (tables.Count > 0) EndTable();
        return (DocumentExtractor.NormaliseUnicode(page.ToString()), DocumentExtractor.NormaliseUnicode(rows.ToString()));

        void AddText(ReadOnlySpan<char> text)
        {
            if (text.Length == 0) return;
            var to = tables.TryPeek(out var table) && table.Cell is { } cell ? cell : page;
            if (text is " ")
            {
                // A tag parts two words, but does not split a number that is partly in bold.
                if (to.Length > 0 && !char.IsWhiteSpace(to[^1])) to.Append(' ');
                return;
            }

            if (to.Length > 0 && to[^1] == ' ') text = text.TrimStart(' ');
            if (text.Contains('&')) to.Append(WebUtility.HtmlDecode(text.ToString()));
            else to.Append(text);
        }

        static int Span(ReadOnlySpan<char> tag, string name)
        {
            var at = tag.IndexOf(name, StringComparison.OrdinalIgnoreCase);
            if (at < 0) return 1;
            var value = tag[(at + name.Length)..].TrimStart(" =\"'");
            var length = value.IndexOfAnyExceptInRange('0', '9');
            return int.TryParse(length < 0 ? value : value[..length], out var span) ? Math.Clamp(span, 1, WidestCell) : 1;
        }

        void EndTable()
        {
            var table = tables.Pop();
            table.EndCell();
            var filled = table.Rows.Where(static r => r.Cells.Exists(static c => c.Length > 0)).ToList();
            var isList = filled.All(static r => r.Cells.Count < 2) && !filled.Exists(static r => r.IsHeading);
            if (filled.Count < 2 || isList)
            {
                // One row or one column with nothing over it is only a way to lay out text.
                foreach (var row in filled)
                {
                    foreach (var cell in row.Cells) AddText($"\n{cell}\n");
                }

                return;
            }

            var writer = new TableWriter(rows);
            foreach (var row in table.Rows)
            {
                if (row.IsHeading && row.Cells.Count(static c => c.Length > 0) > 1) writer.AddHeadings(row.Cells);
                else writer.Add(row.Cells);
            }

            writer.End();
        }
    }

    /// <summary>The text between the tags of a page, or of XML that is too damaged to follow.</summary>
    public static string WithoutTags(string text)
    {
        var output = new StringBuilder(text.Length);
        for (var at = 0; at < text.Length;)
        {
            var tag = NextTag(text, at, out _, out _, out var end);
            output.Append(text, at, tag - at);
            if (tag >= text.Length) break;
            output.Append(' ');
            at = end;
        }

        return WebUtility.HtmlDecode(output.ToString());
    }

    /// <summary>
    /// Where the next tag starts, or the end of the text. A "&lt;" that opens no tag, such as in "a &lt; b", is
    /// text, and a tag never runs past the start of the next one, so nothing is looked at twice.
    /// </summary>
    private static int NextTag(string text, int from, out string name, out bool isClosing, out int end)
    {
        name = string.Empty;
        isClosing = false;
        end = text.Length;
        for (var at = text.IndexOf('<', from); at >= 0 && at + 1 < text.Length;)
        {
            var close = text.AsSpan(at + 1).IndexOfAny('<', '>');
            if (close < 0) return text.Length;
            close += at + 1;
            if (text[close] == '<')
            {
                at = close;
                continue;
            }

            var first = at + 1;
            isClosing = text[first] == '/';
            if (isClosing) first++;
            var last = first;
            while (last < close && char.IsAsciiLetterOrDigit(text[last])) last++;
            if (last == first && text[first] is not ('!' or '?' or '>'))
            {
                at = text.IndexOf('<', close);
                continue;
            }

            name = last - first <= 10 ? text[first..last].ToLowerInvariant() : string.Empty;
            end = close + 1;
            return at;
        }

        return text.Length;
    }
}
