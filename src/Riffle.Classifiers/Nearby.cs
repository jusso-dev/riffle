namespace Riffle.Classifiers;

/// <summary>
/// Finds the line or cell around a match, looking only so far. A file can be one long line, and reading all
/// of it again for each match takes longer than anyone would wait.
/// </summary>
internal static class Nearby
{
    private const int Farthest = 2_000;

    /// <summary>A longer cell gives its heading and the words close to the match.</summary>
    private const int LongestCell = 700;

    private const int HeadingLength = 160;

    /// <summary>Where the line around a match starts and ends, or as near to that as Riffle looks.</summary>
    public static (int Start, int End) Line(string text, int start, int end) => Between(text, start, end, "\n");

    /// <summary>The cell around a match, with its heading: "TFN: 123 456 782".</summary>
    public static string Cell(string text, int start, int end)
    {
        var (lineStart, lineEnd) = Line(text, start, end);
        var (cellStart, cellEnd) = Between(text, start, end, " ; ");
        cellStart = Math.Max(cellStart, lineStart);
        cellEnd = Math.Min(cellEnd, lineEnd);
        if (cellEnd - cellStart <= LongestCell) return text[cellStart..cellEnd];

        var from = Math.Max(cellStart, start - 300);
        var close = text[from..Math.Min(cellEnd, end + 200)];
        return from <= cellStart + HeadingLength ? text[cellStart..Math.Min(cellEnd, end + 200)] : $"{text.AsSpan(cellStart, HeadingLength)} {close}";
    }

    private static (int Start, int End) Between(string text, int start, int end, string mark)
    {
        var from = Math.Max(0, start - Farthest);
        var before = text.AsSpan(from, start - from).LastIndexOf(mark, StringComparison.Ordinal);
        var to = Math.Min(text.Length, end + Farthest);
        var after = text.AsSpan(end, to - end).IndexOf(mark, StringComparison.Ordinal);
        return (before < 0 ? from : from + before + mark.Length, after < 0 ? to : end + after);
    }
}
