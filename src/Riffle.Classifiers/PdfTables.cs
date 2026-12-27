using System.Text;

namespace Riffle.Classifiers;

/// <summary>A piece of text on a page, and where it stands there.</summary>
/// <param name="From">Where it starts along its line.</param>
/// <param name="To">Where it ends.</param>
/// <param name="Down">How far down the page its line is.</param>
/// <param name="Size">The height of the letters, in the same units.</param>
internal readonly record struct PlacedText(string Text, double From, double To, double Down, double Size);

/// <summary>
/// Finds the tables of a PDF. The file says where each piece of text goes and nothing about tables, so the columns are
/// found by the clear space that runs down between them. A table can go on over many pages with its headings only on
/// the first.
/// </summary>
internal sealed class PdfTables
{
    /// <summary>Columns of longer text than this are how the page is set out, and not a table.</summary>
    private const int LongestUsualCell = 40;

    /// <summary>More than any real page or table has. One made to have more is read as text only.</summary>
    private const int MostPieces = 50_000;
    private const int MostGaps = 200;

    /// <summary>Longer than any line on a page, so that one without an end is not put together again and again.</summary>
    private const int LongestLine = 1_000;

    private sealed record Line(double Down, double Size, List<PlacedText> Pieces);

    /// <summary>The clear space between two columns.</summary>
    private readonly record struct Gap(double From, double To);

    private List<Gap> _gaps = [];
    private IReadOnlyList<string>? _headings;

    /// <summary>The tables of the next page, with a heading beside each value.</summary>
    public string Read(IEnumerable<PlacedText> page)
    {
        var output = new StringBuilder();
        var pieces = page.SelectMany(Split).Take(MostPieces + 1).ToList();
        if (pieces.Count > MostPieces) return string.Empty;
        foreach (var block in BlocksOf(LinesOf(pieces)))
        {
            var most = block.Max(static l => l.Pieces.Count);

            // A title or a note that runs across the columns does not show where they are.
            var telling = block.Where(l => l.Pieces.Count > 1 && l.Pieces.Count * 2 >= most).ToList();
            if (telling.Count < 2) continue;
            var clear = ClearSpace(telling);
            if (clear.Count > MostGaps) continue;
            var own = WithoutHalves(clear, telling);
            if (own.Count == 0 || telling.SelectMany(l => Cells(l, own)).Where(static c => c.Length > 0).Average(static c => c.Length) > LongestUsualCell) continue;

            // The same columns as before are more of the same table.
            var kept = _gaps.Count >= own.Count ? _gaps.ConvertAll(g => clear.Select(c => new Gap(Math.Max(c.From, g.From), Math.Min(c.To, g.To))).FirstOrDefault(static g => g.To > g.From)) : [];
            var goesOn = kept.Count > 0 && kept.TrueForAll(static g => g.To > g.From);
            _gaps = goesOn ? kept : own;
            var writer = new TableWriter(output, goesOn ? _headings : null);
            foreach (var line in block) writer.Add(Cells(line, _gaps));
            writer.End();
            _headings = writer.Headings;
        }

        return output.ToString();
    }

    // ─── Lines ───────────────────────────────────────────────────────────────

    /// <summary>Reports from older systems draw a whole line at once, with spaces between the columns.</summary>
    private static IEnumerable<PlacedText> Split(PlacedText piece)
    {
        var text = piece.Text;
        var width = (piece.To - piece.From) / Math.Max(1, text.Length);
        for (var at = 0; at < text.Length;)
        {
            while (at < text.Length && char.IsWhiteSpace(text[at])) at++;
            if (at == text.Length) yield break;
            var end = text.IndexOf("  ", at, StringComparison.Ordinal);
            if (end < 0) end = text.Length;
            var part = text[at..end].TrimEnd();
            yield return piece with { Text = part, From = piece.From + (at * width), To = piece.From + ((at + part.Length) * width) };
            at = end;
        }
    }

    private static List<Line> LinesOf(IEnumerable<PlacedText> pieces)
    {
        var lines = new List<Line>();
        foreach (var piece in pieces.OrderBy(static p => p.Down))
        {
            if (lines.Count > 0 && piece.Down - lines[^1].Down <= Math.Min(piece.Size, lines[^1].Size) * 0.5) lines[^1].Pieces.Add(piece);
            else lines.Add(new Line(piece.Down, piece.Size, [piece]));
        }

        // Where a cell is full, the next one starts right after it. Many lines then have something that starts there.
        var starts = lines.SelectMany(static l => l.Pieces).Where(static p => p.Text.Length > 1).CountBy(static p => Math.Round(p.From)).ToDictionary();
        bool StartsColumn(PlacedText piece) => piece.Text.Length > 1 && starts.GetValueOrDefault(Math.Round(piece.From)) is var count && count >= 3 && count * 4 >= lines.Count;

        foreach (var line in lines)
        {
            line.Pieces.Sort(static (a, b) => a.From.CompareTo(b.From));
            var whole = new List<PlacedText>();
            foreach (var piece in line.Pieces)
            {
                // A word can be drawn letter by letter, or change to bold half way.
                if (whole.Count > 0 && whole[^1] is var last && Math.Abs(piece.From - last.To) < piece.Size * 0.1 && last.Text.Length < LongestLine && (last.Text.Length < 2 || !StartsColumn(piece)))
                {
                    whole[^1] = last with { Text = last.Text + piece.Text, To = piece.To };
                }
                else
                {
                    whole.Add(piece);
                }
            }

            line.Pieces.Clear();
            line.Pieces.AddRange(whole);
        }

        return lines;
    }

    /// <summary>Lines that follow each other closely. An empty row in a sheet parts two of them.</summary>
    private static List<List<Line>> BlocksOf(List<Line> lines)
    {
        var blocks = new List<List<Line>>();
        if (lines.Count < 2) return blocks;
        var steps = lines.Zip(lines.Skip(1), static (a, b) => b.Down - a.Down).Order().ToList();
        var usual = steps[steps.Count / 2];
        for (var i = 0; i < lines.Count; i++)
        {
            if (i > 0 && lines[i].Down - lines[i - 1].Down <= usual * 1.7)
            {
                blocks[^1].Add(lines[i]);
                continue;
            }

            // Headings can stand a little apart from their table.
            var isLoneRow = blocks.Count > 0 && blocks[^1] is [{ Pieces.Count: > 1 } lone] && lone.Pieces.Count * 2 > lines[i].Pieces.Count && lines[i].Down - lone.Down <= usual * 4;
            if (isLoneRow) blocks[^1].Add(lines[i]);
            else blocks.Add([lines[i]]);
        }

        return blocks;
    }

    // ─── Columns ─────────────────────────────────────────────────────────────

    /// <summary>
    /// The spaces that no line crosses. Where each has a line that does, such as a name too long for its column, the
    /// ones that the fewest cross.
    /// </summary>
    private static List<Gap> ClearSpace(List<Line> lines)
    {
        var allowed = lines.Count / 5;
        var narrowest = lines.Average(static l => l.Size) * 0.08;
        var edges = lines.SelectMany(static l => l.Pieces).SelectMany(static p => new[] { (At: p.From, Step: 1), (At: Math.Max(p.From, p.To), Step: -1) }).OrderBy(static e => e.At).ThenByDescending(static e => e.Step).ToList();
        var gaps = new List<Gap>();
        var spaces = new List<(Gap Space, int Crossed)>();
        var open = 0;
        for (var i = 0; i + 1 < edges.Count; i++)
        {
            open += edges[i].Step;
            var space = new Gap(edges[i].At, edges[i + 1].At);
            if (open <= allowed)
            {
                if (space.To - space.From >= narrowest) spaces.Add((space, open));
            }
            else
            {
                AddClearest();
            }
        }

        return gaps;

        void AddClearest()
        {
            if (spaces.Count > 0)
            {
                var fewest = spaces.Min(static s => s.Crossed);
                gaps.AddRange(fewest == 0 ? spaces.Where(static s => s.Crossed == 0).Select(static s => s.Space) : [spaces.MinBy(static s => s.Crossed).Space]);
            }

            spaces.Clear();
        }
    }

    /// <summary>
    /// A heading at the left of its column and numbers at the right of it have clear space between them too. No line
    /// has text on both sides of that.
    /// </summary>
    private static List<Gap> WithoutHalves(List<Gap> gaps, List<Line> lines)
    {
        var kept = gaps.ToList();
        var filled = lines.ConvertAll(l => Cells(l, gaps).Select(static c => c.Length > 0).ToList());
        for (var i = 0; i < kept.Count;)
        {
            if (filled.Exists(f => f[i] && f[i + 1]))
            {
                i++;
                continue;
            }

            kept.RemoveAt(i);
            foreach (var row in filled)
            {
                row[i] |= row[i + 1];
                row.RemoveAt(i + 1);
            }
        }

        return kept;
    }

    private static string[] Cells(Line line, List<Gap> gaps)
    {
        var cells = new string[gaps.Count + 1];
        Array.Fill(cells, string.Empty);
        var (last, end) = (-1, 0d);
        foreach (var piece in line.Pieces)
        {
            // Text that is too long for its column runs into the next, so it goes where most of it is.
            var middle = (piece.From + piece.To) / 2;
            var column = gaps.FindIndex(g => middle < (g.From + g.To) / 2);
            if (column < 0) column = gaps.Count;
            var isSameWord = column == last && Math.Abs(piece.From - end) < piece.Size * 0.1;
            cells[column] = cells[column].Length == 0 ? piece.Text : $"{cells[column]}{(isSameWord ? string.Empty : " ")}{piece.Text}";
            (last, end) = (column, piece.To);
        }

        return cells;
    }
}
