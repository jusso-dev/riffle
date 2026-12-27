using System.Text.RegularExpressions;

namespace Riffle.Classifiers;

/// <summary>
/// Tells a lone number from one of many. One in eleven sets of nine digits passes the check for a tax file
/// number, so a page of colours, sizes or coordinates holds several by chance.
/// </summary>
internal static partial class NumberTables
{
    private const int LongestLine = 400;

    /// <summary>True when a number that nothing describes is a decimal, part of a longer code, or a row in a table of other numbers.</summary>
    /// <param name="isValid">Whether some digits would pass as the same kind of number.</param>
    public static bool Holds(string text, int start, int end, Func<string, bool> isValid)
    {
        if (HasAnotherName(text, start, end)) return true;
        if (start >= 2 && text[start - 1] == '.' && char.IsAsciiDigit(text[start - 2])) return true;
        if (end + 1 < text.Length && text[end] == '.' && char.IsAsciiDigit(text[end + 1])) return true;
        if (IsJoined(start - 1, -1) || IsJoined(end, 1)) return true;
        var number = text[start..end];
        if (!number.Contains(' ')) return false;

        var shape = Shape(number);
        var (lineStart, lineEnd) = Nearby.Line(text, start, end);
        return (lineStart > 0 && text[lineStart - 1] == '\n' && IsOther(lineStart - 1)) || (lineEnd < text.Length && text[lineEnd] == '\n' && IsOther(lineEnd + 1));

        // Part of a longer code, such as "d100000-001" or the middle of a UUID.
        bool IsJoined(int at, int step)
        {
            if (at < 0 || at >= text.Length) return false;
            if (char.IsAsciiLetterOrDigit(text[at])) return true;
            return text[at] is '-' or '_' && at + step >= 0 && at + step < text.Length && char.IsAsciiLetterOrDigit(text[at + step]);
        }

        bool IsOther(int at)
        {
            var (from, to) = Nearby.Line(text, at, at);
            if (to - from is <= 0 or > LongestLine) return false;
            foreach (Match row in Row().Matches(text[from..to]))
            {
                if (Shape(row.Value) != shape || !isValid(AustralianChecksums.DigitsOnly(row.Value))) return true;
            }

            return false;
        }
    }

    /// <summary>True when the words around a number say that it is something else, as in "Policy number 123 456 782" or "123 456 782 kWh".</summary>
    public static bool HasAnotherName(string text, int start, int end) => OtherName().IsMatch(Before(text, start)) || OtherUnit().IsMatch(After(text, end));

    /// <summary>True when a number is an amount, as in "budget 430 000 000" or "430 000 000 dollars".</summary>
    public static bool IsAmount(string text, int start, int end) => AmountName().IsMatch(Before(text, start)) || OtherUnit().IsMatch(After(text, end));

    private static ReadOnlySpan<char> Before(string text, int start)
    {
        var from = Math.Max(0, start - 60);
        var line = text.AsSpan(from, start - from);
        return line[(line.LastIndexOf('\n') + 1)..];
    }

    private static ReadOnlySpan<char> After(string text, int end) => text.AsSpan(end, Math.Min(24, text.Length - end));

    [GeneratedRegex(@"(?:\$\s*|\b(?:total|sum|budget|funding|amount|balance|revenue|price|cost|fee|paid|owing)s?(?:\s+(?:is|was|of|for|to))?\s*[.:#=(\-]*\s*)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AmountName();

    [GeneratedRegex(
        """
        (?:\$\s*
          | \b(?:total|sum|budget|amount|balance|revenue|turnover|levy|population|reading|extension|quantity|qty|worth|value|price|cost|fee|paid|owing|run|batch|quote|quotation|order|invoice|receipt|ticket|tracking|parcel|consignment|docket|booking|reservation|claim|policy|contract|tender|grant|project|job|case|matter|file|permit|asset|part|model|serial|sku|barcode|item|product|lot|title|property|parish|site|room|meter|membership|member|customer|client|vendor|supplier|staff|employee|student|loyalty|library|licence|license|registration|reference|ref|po|fax|phone|tel|mobile|ext)s?
            (?:\s+(?:id|no|nos|num|number|numbers|code|ref|reference|card))?(?:\s+(?:is|was|of|for|to))?\s*[.:\#=(\-]*\s*
          | \b[a-z]{2,}[\s_\-](?:id|no|nos|num|number|code|ref|reference)(?:\s+(?:is|was))?\s*[.:\#=(\-]*\s*
        )\z
        """,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex OtherName();

    [GeneratedRegex(@"\A\s*(?:%|per\s?cent|dollars?|aud|cents|k?wh|mwh|kva|mb|gb|tb|bytes|km|kms|metres|meters|kg|tonnes|litres|units|shares|people|persons|items|hits|views|votes|hectares|ha|sqm|m2)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherUnit();

    /// <summary>"123 456 782" is 3-3-3.</summary>
    private static string Shape(string number) => string.Join('-', number.Split([' ', ',', '\t'], StringSplitOptions.RemoveEmptyEntries).Select(static p => p.Length));

    [GeneratedRegex(@"(?<![\d.])\d{1,6}(?:[ ,\t]{1,2}\d{1,6}){2,}(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex Row();
}

/// <summary>
/// Tells a column of identifiers from a column of other numbers. Nearly every number in the first passes its
/// check digit. In the second about one in ten does by chance, however much the heading sounds right, as with
/// "payroll_id" or "medicare_levy".
/// </summary>
internal sealed class ColumnCheck(string text, Regex number, Func<string, bool> isValid)
{
    /// <summary>With fewer numbers than this, chance could have it either way.</summary>
    private const int Fewest = 8;

    /// <summary>This many different numbers cannot all pass the check by chance.</summary>
    private const int EnoughToProve = 12;

    /// <summary>
    /// Digits that make one number different from another. A Medicare number has its check digit ninth, so ten that
    /// follow each other all pass when the first does.
    /// </summary>
    private const int DigitsThatDiffer = 9;

    private const int LongestHeading = 200;

    private sealed class Column
    {
        public int All { get; set; }

        public int Valid { get; set; }

        /// <summary>No more than are needed to prove what the column holds.</summary>
        public HashSet<string> Different { get; } = new(StringComparer.Ordinal);
    }

    private Dictionary<string, Column>? _columns;

    /// <summary>False when most numbers in the column of this match do not pass the check.</summary>
    public bool FitsItsColumn(int matchAt)
    {
        var column = ColumnOf(matchAt);
        return column.All < Fewest || column.Valid * 2 >= column.All;
    }

    /// <summary>
    /// True when so many different numbers in the column of this match pass the check, and few do not, that they are
    /// what they seem to be. The column can then have any heading, or none.
    /// </summary>
    public bool IsProven(int matchAt)
    {
        var column = ColumnOf(matchAt);
        return column.Different.Count >= EnoughToProve && column.Valid * 5 >= column.All * 4;
    }

    private Column ColumnOf(int matchAt) => (_columns ??= Count()).GetValueOrDefault(Heading(matchAt)) ?? new Column();

    private Dictionary<string, Column> Count()
    {
        var columns = new Dictionary<string, Column>(StringComparer.Ordinal);
        foreach (Match m in number.Matches(text))
        {
            var digits = AustralianChecksums.DigitsOnly(m.Value);

            // People put 000 000 000 or 111 111 111 where there is no number to give, which says nothing about the rest.
            if (AustralianChecksums.IsAllSameDigit(digits)) continue;
            var heading = Heading(m.Index);
            if (!columns.TryGetValue(heading, out var column)) columns[heading] = column = new Column();
            column.All++;
            if (!isValid(digits)) continue;
            column.Valid++;
            if (column.Different.Count < EnoughToProve) column.Different.Add(digits[..Math.Min(DigitsThatDiffer, digits.Length)]);
        }

        return columns;
    }

    private string Heading(int at)
    {
        var from = Math.Max(0, at - LongestHeading);
        var before = text.AsSpan(from, at - from);
        var start = Math.Max(before.LastIndexOf('\n') + 1, before.LastIndexOf(" ; ", StringComparison.Ordinal) is >= 0 and var cell ? cell + 3 : 0);
        var colon = before[start..].IndexOf(':');
        return colon < 0 ? string.Empty : before.Slice(start, colon).ToString();
    }
}
