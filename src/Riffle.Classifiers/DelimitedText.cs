using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Tables kept as text, one row to a line. Programs write them with a comma, semicolon, tab or bar between the
/// columns, or with spaces that line them up, and give the file any ending they like.
/// </summary>
internal static class DelimitedText
{
    private const string Separators = ",;\t|^";

    /// <summary>How much of a file is looked at to see how it is laid out.</summary>
    private const int Beginning = 64 * 1024;

    /// <summary>How many lines of title and notes can come before the headings.</summary>
    private const int MostLinesBeforeHeadings = 50;

    private const int FewestRows = 3;

    /// <param name="Width">How many columns most rows have.</param>
    /// <param name="Heading">Which row has the headings, or -1 when none does.</param>
    /// <param name="Share">How many of the rows from there on have that many columns, from 0 to 1.</param>
    private sealed record Layout(char Separator, int Width, int Heading, double Share, int Rows)
    {
        public double Fit => Share * Share * (Width - 1);
    }

    /// <summary>The rows of a file that is known to be a table.</summary>
    /// <param name="usual">What separates the columns when the text does not say otherwise.</param>
    public static string Read(string text, char usual)
    {
        text = text.ReplaceLineEndings("\n");

        // Excel can be told in the first line what separates the columns.
        var isTold = text.StartsWith("sep=", StringComparison.OrdinalIgnoreCase) && text.Length > 5 && text[5] == '\n';
        if (isTold) (usual, text) = (text[4], text[6..]);
        else usual = LayoutsOf(text).OrderByDescending(static l => l.Heading >= 0).ThenByDescending(static l => l.Fit).ThenByDescending(l => l.Separator == usual).FirstOrDefault()?.Separator ?? usual;
        return Rows(DocumentExtractor.ParseCsvRecords(text, usual));
    }

    /// <summary>
    /// The rows of a table in a file that does not say it is one, or nothing when the text could be anything else.
    /// Nearly every line has to have the same columns, under a line that reads as headings.
    /// </summary>
    public static string Find(string text)
    {
        text = text.ReplaceLineEndings("\n");
        var layout = LayoutsOf(text).Where(static l => l is { Heading: >= 0, Share: >= 0.9, Rows: > FewestRows }).MaxBy(static l => l.Fit);
        if (layout is null) return LinedUp(text) is { Length: > 0 } linedUp ? linedUp : UnderOneHeading(text);
        return Rows(DocumentExtractor.ParseCsvRecords(text, layout.Separator).Skip(layout.Heading));
    }

    private static string Rows(IEnumerable<IReadOnlyList<string>> records)
    {
        var output = new StringBuilder();
        var table = new TableWriter(output);
        foreach (var record in records.Where(static r => !IsRuler(r))) table.Add(record);
        table.End();
        return output.ToString();
    }

    // ─── How a file is laid out ──────────────────────────────────────────────

    private static IEnumerable<Layout> LayoutsOf(string text)
    {
        // A line that is cut short would seem to have fewer columns.
        var start = text.Length <= Beginning ? text : text[..(text.LastIndexOf('\n', Beginning) is > 0 and var end ? end : Beginning)];
        foreach (var separator in Separators)
        {
            if (!start.Contains(separator, StringComparison.Ordinal)) continue;
            var records = DocumentExtractor.ParseCsvRecords(start, separator);
            var width = WidthOf(records);
            if (width < 2) continue;
            var heading = HeadingIn(records, width, static r => r.Where(static c => !string.IsNullOrWhiteSpace(c)).ToList() is { Count: >= 2 } cells && cells.All(TableWriter.IsHeading));
            var rows = records.Skip(Math.Max(heading, 0)).Where(static r => !IsBlank(r) && !IsRuler(r)).ToList();
            yield return new Layout(separator, width, heading, rows.Count(r => r.Count == width) / (double)Math.Max(rows.Count, 1), rows.Count);
        }
    }

    /// <summary>How many columns most rows have.</summary>
    private static int WidthOf(IEnumerable<IReadOnlyList<string>> records) =>
        records.Where(static r => !IsBlank(r) && !IsRuler(r)).CountBy(static r => r.Count).OrderByDescending(static g => g.Value).ThenByDescending(static g => g.Key).FirstOrDefault().Key;

    /// <summary>The first row that has about as many columns as the rest and passes a test, or failing that any that passes.</summary>
    private static int HeadingIn(List<List<string>> records, int width, Func<List<string>, bool> isIt)
    {
        var above = records.Take(MostLinesBeforeHeadings).ToList();
        var index = above.FindIndex(r => Math.Abs(r.Count - width) <= 1 && isIt(r));
        return index >= 0 ? index : above.FindIndex(r => isIt(r));
    }

    private static bool IsBlank(IReadOnlyList<string> record) => record.All(string.IsNullOrWhiteSpace);

    /// <summary>True for the line that some programs draw under the headings.</summary>
    private static bool IsRuler(IReadOnlyList<string> record) => !IsBlank(record) && record.All(static c => c.AsSpan().TrimStart("-+=: ").IsEmpty);

    // ─── Other layouts ───────────────────────────────────────────────────────

    /// <summary>A table whose columns are lined up with spaces, under headings with a row of dashes, as database tools print them.</summary>
    private static string LinedUp(string text)
    {
        var lines = text.Split('\n');
        var ruler = Array.FindIndex(lines, 0, Math.Min(lines.Length, MostLinesBeforeHeadings), static l => l.TrimEnd() is { Length: > 4 } line && line.Contains("- -", StringComparison.Ordinal) && line.AsSpan().Trim("- ").IsEmpty);
        if (ruler < 1) return string.Empty;

        var starts = Enumerable.Range(0, lines[ruler].Length).Where(i => lines[ruler][i] == '-' && (i == 0 || lines[ruler][i - 1] == ' ')).ToList();
        List<string> Cells(string line) => [.. starts.Select((from, i) => from >= line.Length ? string.Empty : line[from..(i + 1 < starts.Count ? Math.Min(starts[i + 1], line.Length) : line.Length)])];
        return Rows(lines.Skip(ruler - 1).Select(Cells));
    }

    /// <summary>A list of numbers under one heading.</summary>
    private static string UnderOneHeading(string text)
    {
        var lines = text.Split('\n').Select(static l => l.Trim().Trim('"')).Where(static l => l.Length > 0).ToList();
        if (lines.Count <= FewestRows || !TableWriter.IsHeading(lines[0]) || lines.Skip(1).Count(static l => l.Count(char.IsAsciiDigit) * 2 > l.Length) < (lines.Count - 1) * 0.8) return string.Empty;
        return Rows(lines.Select(static l => new[] { l }));
    }
}
