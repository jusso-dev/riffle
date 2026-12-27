using System.Text;
using System.Text.RegularExpressions;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the rows of a database saved as SQL, with the name of its column beside each value. MySQL leaves the
/// column names out of each INSERT, and SQL Server leaves out the semicolons, so neither is relied on.
/// </summary>
internal static partial class SqlExportReader
{
    /// <summary>Rows as "column: value ; column: value" lines.</summary>
    public static string ReadRows(string text, int limit, out bool cut)
    {
        var tables = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        var rows = new StringBuilder();
        var cells = new List<string>();

        // In MySQL a backslash changes the character after it. Elsewhere it is only a backslash.
        var hasEscapes = text.Contains('`') || text.Contains("MySQL", StringComparison.Ordinal) || text.Contains("MariaDB", StringComparison.Ordinal);
        cut = false;

        var at = 0;
        while (Statement().Match(text, at) is { Success: true } statement)
        {
            at = statement.Index + statement.Length;
            var table = statement.Groups["table"].Value.Split('.')[^1].Trim('`', '"', '[', ']');
            if (statement.Groups["create"].Success)
            {
                if (ReadList(text, ref at, hasEscapes, cells, isColumns: true)) tables[table] = [.. cells.Select(ColumnName).Where(static c => c.Length > 0)];
                continue;
            }

            var columns = statement.Groups["columns"] is { Success: true } given
                ? given.Value.Split(',').Select(static c => Readable(c.Trim().Trim('`', '"', '[', ']'))).ToArray()
                : tables.GetValueOrDefault(table) ?? [];

            if (statement.Groups["copy"].Success)
            {
                while (at < text.Length && !cut)
                {
                    var end = text.IndexOf('\n', at);
                    if (end < 0) end = text.Length;
                    var row = text[at..end].TrimEnd('\r');
                    at = Math.Min(text.Length, end + 1);
                    if (row == "\\.") break;
                    AddRow(columns, row.Split('\t').Select(static c => c == "\\N" ? string.Empty : Escape().Replace(c, " ")));
                }
            }
            else
            {
                while (!cut && ReadList(text, ref at, hasEscapes, cells, isColumns: false))
                {
                    AddRow(columns, cells);
                    while (at < text.Length && char.IsWhiteSpace(text[at])) at++;
                    if (at >= text.Length || text[at] != ',') break;
                    at++;
                }
            }

            if (cut) break;
        }

        cut = rows.Length >= limit;
        return rows.ToString();

        void AddRow(string[] columns, IEnumerable<string> values)
        {
            var place = 0;
            var isFirst = true;
            foreach (var value in values)
            {
                var column = place < columns.Length && columns[place].Length > 0 ? columns[place] : $"col{place + 1}";
                place++;
                if (string.IsNullOrWhiteSpace(value) || value.Equals("NULL", StringComparison.OrdinalIgnoreCase)) continue;
                rows.Append(isFirst ? string.Empty : " ; ").Append(column).Append(": ").Append(value);
                isFirst = false;
            }

            if (!isFirst) rows.Append('\n');
        }
    }

    /// <summary>The names of the columns in a CREATE TABLE statement.</summary>
    public static string[] ColumnsOf(string create)
    {
        var cells = new List<string>();
        var at = Math.Max(0, create.IndexOf('('));
        ReadList(create, ref at, hasEscapes: false, cells, isColumns: true);
        return [.. cells.Select(ColumnName).Where(static c => c.Length > 0)];
    }

    /// <summary>Reads "(a, 'b', f(c))" into its values. False when there is no list here, or it was cut off.</summary>
    private static bool ReadList(string text, ref int at, bool hasEscapes, List<string> values, bool isColumns)
    {
        values.Clear();
        var i = at;
        while (i < text.Length && char.IsWhiteSpace(text[i])) i++;
        if (i >= text.Length || text[i] != '(') return false;

        var value = new StringBuilder();
        var depth = 1;
        for (i++; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\'' || (c == '"' && !isColumns))
            {
                // N'...' and _utf8'...' say how the text is stored.
                if (value.ToString().Trim() is ['_', ..] or ['N' or 'n' or 'E' or 'e' or 'B' or 'b' or 'X' or 'x']) value.Clear();
                for (i++; i < text.Length; i++)
                {
                    if (text[i] == c && i + 1 < text.Length && text[i + 1] == c) value.Append(text[i++]);
                    else if (text[i] == c) break;
                    else if (text[i] == '\\' && hasEscapes && i + 1 < text.Length) value.Append(text[++i] is 'n' or 'r' or 't' or '0' ? ' ' : text[i]);
                    else value.Append(text[i] is '\n' or '\r' or '\t' ? ' ' : text[i]);
                }

                continue;
            }

            if (c == '(') depth++;
            if (c == ')' && --depth == 0)
            {
                values.Add(value.ToString().Trim());
                at = i + 1;
                return true;
            }

            if (c == ',' && depth == 1)
            {
                values.Add(value.ToString().Trim());
                value.Clear();
            }
            else
            {
                value.Append(c is '\n' or '\r' or '\t' ? ' ' : c);
            }
        }

        // Cut off part way. What was read is still worth looking at.
        at = text.Length;
        if (value.Length > 0) values.Add(value.ToString().Trim());
        return !isColumns && values.Count > 0;
    }

    /// <summary>The name from "`tax_number` varchar(9) NOT NULL", or nothing from "PRIMARY KEY (id)".</summary>
    private static string ColumnName(string definition)
    {
        var match = Column().Match(definition);
        if (match.Groups["quoted"].Success) return Readable(match.Groups["quoted"].Value);
        var name = match.Groups["plain"].Value;
        return name.ToUpperInvariant() is "PRIMARY" or "KEY" or "UNIQUE" or "CONSTRAINT" or "INDEX" or "FOREIGN" or "CHECK" or "FULLTEXT" or "SPATIAL" or "EXCLUDE" or "LIKE"
            ? string.Empty
            : Readable(name);
    }

    private static string Readable(string column) => column.Replace('_', ' ');

    private const string Name = """(?<table>(?:(?:`[^`\r\n]{1,128}`|"[^"\r\n]{1,128}"|\[[^\]\r\n]{1,128}\]|[\w$]{1,128})\.){0,3}(?:`[^`\r\n]{1,128}`|"[^"\r\n]{1,128}"|\[[^\]\r\n]{1,128}\]|[\w$]{1,128}))""";

    [GeneratedRegex(
        $"""
        \b(?:
            (?<create>CREATE)\s+(?:(?:GLOBAL|LOCAL|TEMP|TEMPORARY|UNLOGGED|EXTERNAL|FOREIGN)\s+)*TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{Name}\s*(?=\()
          | (?<copy>COPY)\s+{Name}\s*(?:\((?<columns>[^()]+)\)\s*)?FROM\s+stdin\b[^\r\n]*\r?\n
          | (?:INSERT|REPLACE)\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE|OR\s+\w+)\s+)*(?:INTO\s+)?{Name}\s*(?:\((?<columns>[^()]+)\)\s*)?(?:OVERRIDING\s+\w+\s+VALUE\s+)?VALUES?\s*(?=\()
        )
        """,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex Statement();

    [GeneratedRegex("""\A\s*(?:`(?<quoted>[^`]+)`|"(?<quoted>[^"]+)"|\[(?<quoted>[^\]]+)\]|(?<plain>[\w$]+))""", RegexOptions.CultureInvariant)]
    private static partial Regex Column();

    [GeneratedRegex(@"\\[nrtbfv]", RegexOptions.CultureInvariant)]
    private static partial Regex Escape();
}
