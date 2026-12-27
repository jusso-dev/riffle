using System.Text;
using System.Text.RegularExpressions;

namespace Riffle.Classifiers;

/// <summary>
/// Writes the rows of a sheet as "heading: value" lines. People put a title and notes above a table, leave gaps in it,
/// give it headings of two lines, and put another table under it. So the headings are looked for, and are not taken
/// to be the first row.
/// </summary>
internal sealed partial class TableWriter(StringBuilder output, int maxCharacters = int.MaxValue)
{
    /// <summary>How many rows are looked at together to tell headings from titles and values.</summary>
    private const int RowsToJudge = 25;

    private static readonly string[] None = [];

    private readonly List<IReadOnlyList<string>> _waiting = [];
    private IReadOnlyList<string>? _headings;
    private bool _isInTable;
    private bool _hasValues;

    /// <param name="headings">The headings of a table that goes on from an earlier page.</param>
    public TableWriter(StringBuilder output, IReadOnlyList<string>? headings)
        : this(output)
    {
        (_headings, _hasValues) = (headings, headings is not null);
    }

    /// <summary>True while rows are written as they come. Before that, each is needed to tell where the headings are.</summary>
    public bool IsInTable => _isInTable;

    /// <summary>The headings of the last table so far, or null when it has none.</summary>
    public IReadOnlyList<string>? Headings => _headings;

    /// <summary>Takes the next row. An empty one is a gap, after which there can be another table.</summary>
    public void Add(IReadOnlyList<string> row)
    {
        if (row.All(string.IsNullOrWhiteSpace))
        {
            End();
        }
        else if (_isInTable)
        {
            _hasValues = true;
            Write(_headings ?? None, row);
        }
        else
        {
            _waiting.Add([.. row]);
            if (_waiting.Count == RowsToJudge) Judge();
        }
    }

    /// <summary>Takes a row that is known to be headings, because the page says so.</summary>
    public void AddHeadings(IReadOnlyList<string> row)
    {
        var isSecondLine = _isInTable && !_hasValues && _headings is not null;
        if (!isSecondLine) End();
        var headings = TableText.HeadersOf(row);
        _headings = isSecondLine ? Together(_headings!, headings) : headings;
        (_isInTable, _hasValues) = (true, false);
        Write(None, row);
    }

    /// <summary>Writes what is still waiting. To be called after the last row, and wherever a table ends.</summary>
    public void End()
    {
        if (_waiting.Count > 0) Judge();
        _isInTable = false;
    }

    private void Judge()
    {
        var widest = _waiting.Max(Filled);
        var values = _waiting.FindIndex(r => Filled(r) * 2 > widest && !AreHeadings(r));
        var at = HeadingsAt(widest, values);
        if (at >= 0) _headings = HeadingsIn(at, values);
        for (var i = 0; i < _waiting.Count; i++)
        {
            // The row of headings is written as well, because on a form it is the first label and its value.
            var isAbove = i <= at || _headings is null;
            if (isAbove && Filled(_waiting[i]) == 1) Write(_waiting[i].First(static c => !string.IsNullOrWhiteSpace(c)).Trim());
            else Write(isAbove ? None : _headings!, _waiting[i]);
        }

        _hasValues |= values >= 0;
        _isInTable = _hasValues || _headings is not null;
        _waiting.Clear();
    }

    /// <summary>Which of the waiting rows has the headings, or -1 when they belong to the table above or have none.</summary>
    /// <param name="widest">How many cells the fullest row has.</param>
    /// <param name="values">The first row that holds values, or -1.</param>
    private int HeadingsAt(int widest, int values)
    {
        // A list under one heading, with or without a title.
        if (widest == 1) return values > 0 ? values - 1 : -1;

        // Words alone after a gap are more of the same table, unless there are more of them than it has headings.
        if (values < 0 && _headings is not null && widest <= _headings.Count(static h => h.Length > 0)) return -1;

        var (at, most) = (-1, 1);
        for (var i = 0; i < (values < 0 ? _waiting.Count : values); i++)
        {
            if (Filled(_waiting[i]) > most && AreHeadings(_waiting[i])) (at, most) = (i, Filled(_waiting[i]));
        }

        // Some have a year or a number for a heading. Only the first table is given the benefit of the doubt.
        if (at < 0 && !_hasValues) at = _waiting.FindIndex(r => Filled(r) * 2 > widest && r.All(CouldBeHeading) && r.Count(IsHeading) * 2 > Filled(r));
        return at;
    }

    /// <summary>The headings in a row, with those from the line above or below where one heading stands over several.</summary>
    private List<string> HeadingsIn(int at, int values)
    {
        var headings = TableText.HeadersOf(_waiting[at]);
        if (at > 0 && Filled(_waiting[at - 1]) > 1 && AreHeadings(_waiting[at - 1]))
        {
            var above = TableText.HeadersOf(_waiting[at - 1]);
            headings = [.. headings.Select((h, c) => h.Length == 0 && c < above.Count ? above[c] : h), .. above.Skip(headings.Count)];
        }

        // A long heading can be on two lines, as in "Tax file" over "number". A title is over the first column only.
        if (at > 0 && AreHeadings(_waiting[at - 1]) && _waiting[at - 1][0].Length == 0) headings = Joined(TableText.HeadersOf(_waiting[at - 1]), headings, headings);
        if (at + 1 < _waiting.Count && at + 1 != values && AreHeadings(_waiting[at + 1])) headings = Joined(headings, TableText.HeadersOf(_waiting[at + 1]), headings);

        if (at + 1 < values && AreHeadings(_waiting[at + 1]))
        {
            var below = TableText.HeadersOf(_waiting[at + 1]);
            if (below.Where((b, c) => b.Length > 0 && (c >= headings.Count || headings[c].Length == 0)).Any()) return Together(headings, below);
        }

        return headings;
    }

    /// <summary>The headings, with two lines put together wherever only both of them name an identifier.</summary>
    private static List<string> Joined(IReadOnlyList<string> above, IReadOnlyList<string> below, List<string> headings) =>
        [.. headings.Select((h, c) => !TableText.NamesAnIdentifier(h) && Together(above, below)[c] is var both && TableText.NamesAnIdentifier(both) ? both : h)];

    private static List<string> Together(IReadOnlyList<string> above, IReadOnlyList<string> below) =>
        [.. Enumerable.Range(0, Math.Max(above.Count, below.Count)).Select(c => $"{above.ElementAtOrDefault(c)} {below.ElementAtOrDefault(c)}".Trim())];

    private void Write(IReadOnlyList<string> headings, IReadOnlyList<string> row)
    {
        if (output.Length < maxCharacters) TableText.AppendRow(output, headings, row);
    }

    private void Write(string title)
    {
        if (output.Length < maxCharacters) output.Append(title.Replace('\n', ' ')).Append('\n');
    }

    private static int Filled(IReadOnlyList<string> row) => row.Count(static c => !string.IsNullOrWhiteSpace(c));

    private static bool AreHeadings(IReadOnlyList<string> row) =>
        row.All(static c => string.IsNullOrWhiteSpace(c) || IsHeading(c)) || (row.All(CouldBeHeading) && row.Any(TableText.NamesAnIdentifier));

    /// <summary>True when a cell reads as a name for a column and not as a value in one.</summary>
    public static bool IsHeading(string cell)
    {
        cell = cell.Trim();
        return cell.Length is > 0 and <= 120 && cell.Any(char.IsLetter) && CouldBeHeading(cell) && cell.Count(char.IsAsciiDigit) * 2 <= cell.Length;
    }

    /// <summary>False for an address or a number that is too long to be a year.</summary>
    private static bool CouldBeHeading(string cell) =>
        (cell.Count(char.IsAsciiDigit) < 5 || DateRegex().Replace(cell, string.Empty).Count(char.IsAsciiDigit) < 5) &&
        !cell.Contains('@', StringComparison.Ordinal) && !cell.Contains("://", StringComparison.Ordinal);

    [GeneratedRegex(@"\b(?:\d{1,2}[-/. ](?:\d{1,2}|[A-Za-z]{3,9})[-/. ]\d{2,4}|\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?)\b", RegexOptions.CultureInvariant)]
    private static partial Regex DateRegex();
}

/// <summary>
/// Chooses which rows of a long sheet to read. The first rows are often the oldest, or tests, so once half of the room
/// is gone, the rows are taken from all through the rest.
/// </summary>
/// <param name="maxCharacters">How much room there is in the output.</param>
internal sealed class RowSpread(StringBuilder output, int maxCharacters)
{
    private int _seen;
    private int _step;

    /// <summary>True when any rows were left out.</summary>
    public bool IsCut { get; private set; }

    /// <param name="share">How much of the sheet has gone by, from 0 to 1. This is how the number of rows still to come is told.</param>
    public bool Wants(double share)
    {
        _seen++;
        if (_step == 0)
        {
            if (output.Length < maxCharacters / 2) return true;
            var toCome = share is > 0 and < 1 ? _seen * (1 - share) / share : 0;
            var room = _seen * ((double)maxCharacters / Math.Max(1, output.Length) - 1);
            _step = (int)Math.Clamp(Math.Ceiling(toCome / Math.Max(1, room)), 1, int.MaxValue);
        }

        var isWanted = _seen % _step == 0 && output.Length < maxCharacters;
        IsCut |= !isWanted;
        return isWanted;
    }
}
