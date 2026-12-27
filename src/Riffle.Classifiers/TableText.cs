using System.Text;
using System.Text.RegularExpressions;

namespace Riffle.Classifiers;

/// <summary>
/// Writes tables as "header: value" rows. A value several rows below its column heading has no label
/// nearby, and without one an account number is only a number.
/// </summary>
internal static partial class TableText
{
    private const string CellSeparator = " ; ";

    public static string Format(IReadOnlyList<IReadOnlyList<string>> rows)
    {
        if (rows.Count < 2) return string.Empty;
        var output = new StringBuilder();
        var table = new TableWriter(output);
        foreach (var row in rows) table.Add(row);
        table.End();
        return output.ToString();
    }

    /// <summary>A heading is repeated beside every value, so a long one is cut short.</summary>
    private const int LongestHeading = 120;

    public static List<string> HeadersOf(IReadOnlyList<string> row) =>
        [.. row.Select(static h => h.Replace('_', ' ').Replace('\n', ' ').Trim().TrimEnd(':')).Select(static h => h.Length > LongestHeading ? h[..LongestHeading] : h)];

    /// <summary>True for a cell such as "TFN" or "Medicare no", which says what is beside or under it.</summary>
    public static bool NamesAnIdentifier(string cell) => LabelRegex().IsMatch(cell);

    public static void AppendRow(StringBuilder output, IReadOnlyList<string> headers, IReadOnlyList<string> row)
    {
        var start = output.Length;
        for (var c = 0; c < row.Count; c++)
        {
            var value = row[c].Replace('\n', ' ').Trim();
            if (value.Length == 0) continue;
            if (output.Length > start) output.Append(CellSeparator);
            output.Append(c < headers.Count && headers[c].Length > 0 ? headers[c] : $"col{c + 1}").Append(": ").Append(value.Replace(CellSeparator, ", ", StringComparison.Ordinal));
        }

        if (output.Length > start) output.Append('\n');
    }

    /// <summary>
    /// Pairs from a table that reads across, with a label in one cell and its value in the next, as forms and
    /// staff records do. The first row was taken for headings, so its labels and values are there instead.
    /// </summary>
    /// <param name="rows">Rows as <see cref="Format"/> writes them, from any kind of file.</param>
    public static string LabelledValues(string rows)
    {
        if (!LabelRegex().IsMatch(rows)) return string.Empty;
        var output = new StringBuilder();
        var isFirst = true;
        foreach (var line in rows.Split('\n'))
        {
            var cells = line.TrimEnd('\r').Split(CellSeparator).Select(static cell => cell.Split(": ", 2)).Where(static cell => cell.Length == 2).ToList();
            if (isFirst) Pair(cells.ConvertAll(static cell => cell[0].Trim()));
            Pair(cells.ConvertAll(static cell => cell[1].Trim()));
            isFirst = false;
        }

        return output.ToString();

        void Pair(List<string> values)
        {
            for (var i = 0; i + 1 < values.Count; i++)
            {
                if (!IsLabel(values[i]) || IsLabel(values[i + 1]) || values[i + 1].Length == 0) continue;
                output.Append(values[i].TrimEnd(':', ' ', '?')).Append(": ").Append(values[i + 1]).Append('\n');
                i++;
            }
        }

        static bool IsLabel(string cell) => cell.Length is > 1 and <= 80 && cell.Count(char.IsAsciiDigit) < 5 && LabelRegex().IsMatch(cell);
    }

    /// <summary>Names of what the rules look for. Anything else beside a number says nothing about it.</summary>
    [GeneratedRegex(
        @"(?<![A-Za-z])(?:tfn|t\.f\.n|tax\s*(?:file|no|num|id)|m(?:edi\s*|'?)care|irn|bsb|a/c|acct|account\s*(?:no|num|#)|licen[cs]e|passport|abn|acn|crn|centrelink|customer\s*reference|dva|veteran|ndis|ihi|hpi|healthcare\s*identifier|provider\s*n|prescriber|visa\s*grant|super(?:annuation)?|usi|director\s*id|password|passphrase|pwd|api\s*(?:key|token)|secret|access\s*token|(?:credit|debit|payment)\s*card|card\s*n)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LabelRegex();

    /// <summary>
    /// Finds tables in text whose columns are separated by tabs. Those without headings are left out, because their
    /// values say no more there than in the text.
    /// </summary>
    public static string FromTabbedText(string text)
    {
        if (!text.Contains('\t', StringComparison.Ordinal)) return string.Empty;
        var output = new StringBuilder();
        var rows = new StringBuilder();
        var (table, columns) = ((TableWriter?)null, 0);
        void EndTable()
        {
            table?.End();
            if (table?.Headings is not null) output.Append(rows);
            rows.Clear();
            table = null;
        }

        foreach (var line in text.Split('\n'))
        {
            var cells = line.Trim('\r', ' ').Split('\t').Select(static c => c.Trim()).ToList();

            // One word after a tab is only set in from the edge, unless a table is under way.
            var isRow = cells.Count > 1 && (table is not null || cells.Count(static c => c.Length > 0) > 1 || (cells.Count > 2 && cells[0].Length > 0));
            if (!isRow || (table is not null && Math.Abs(columns - cells.Count) > 1)) EndTable();
            if (!isRow) continue;
            if (table is null) (table, columns) = (new TableWriter(rows), cells.Count);
            table.Add(cells);
        }

        EndTable();
        return output.ToString();
    }
}
