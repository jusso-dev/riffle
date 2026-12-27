using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Unicode;

namespace Riffle.Classifiers;

/// <summary>
/// Rows read from a data file, as "column: value ; column: value" lines. This is how Riffle reads any table,
/// so that a number is judged by the name of its own column.
/// </summary>
internal sealed class DataFileRows
{
    private readonly int _limit;
    private readonly List<ExtractedSegment> _tables = [];
    private readonly HashSet<string> _notText = new(StringComparer.Ordinal);
    private readonly StringBuilder _rows = new();
    private int _written;
    private int _tableLimit;
    private bool _isRowOpen;
    private bool _stoppedEarly;

    /// <param name="files">Takes the documents that are kept in a column, to be opened after the rows.</param>
    public DataFileRows(int limit, List<(string Name, byte[] Content)>? files = null)
    {
        _limit = _tableLimit = limit;
        _files = files;
    }

    private const int MostFiles = 40;
    private const int MostFileBytes = 24 * 1024 * 1024;

    /// <summary>How the files that Riffle opens start: PDF, Office of every age, archives and RTF.</summary>
    private static readonly byte[][] Starts =
    [
        [.. "%PDF-"u8], [.. "PK\u0003\u0004"u8], [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], [.. "{\\rtf"u8], [0x1F, 0x8B, 0x08], [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
    ];

    private readonly List<(string Name, byte[] Content)>? _files;
    private int _fileBytes;

    /// <summary>True when there was more to read.</summary>
    public bool WasCut { get; set; }

    public List<string> Warnings { get; } = [];

    /// <summary>True when there is no room for more of this table.</summary>
    public bool IsFull => _rows.Length >= Math.Min(_tableLimit, _limit - _written);

    /// <summary>Notes that rows were left because there is no more room.</summary>
    public void StopEarly()
    {
        WasCut = true;
        if (!_stoppedEarly) Warnings.Add("The file holds more rows than Riffle reads from one file, and the rest were not read");
        _stoppedEarly = true;
    }

    /// <summary>Stops one large table from leaving no room for the others.</summary>
    public void ShareBetween(int tables) => _tableLimit = _limit / Math.Clamp(tables, 1, 8);

    public void Add(string column, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        if (_isRowOpen) _rows.Append(" ; ");
        _isRowOpen = true;
        _rows.Append(column).Append(": ").Append(value.Contains("-----BEGIN ", StringComparison.Ordinal) ? value : value.ReplaceLineEndings(" "));
    }

    /// <summary>Adds a value that is only known to be bytes. It can be text, or a document such as a scanned form.</summary>
    /// <param name="path">What to call the column when it is the only one spoken of, such as "forms.scan".</param>
    public void Add(string column, string path, ReadOnlySpan<byte> value) => Add(column, TextOrFile(path, value));

    /// <summary>The text of a value. A document is kept to be opened later, and gives none.</summary>
    public string? TextOrFile(string path, ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty) return null;
        var start = _files is null ? -1 : StartOfDocument(value);
        if (start < 0)
        {
            if (Text(value) is { } text) return text;
            Miss(path, "holds something other than text, such as pictures, so it was not inspected");
        }
        else if (_files!.Count >= MostFiles || _fileBytes + value.Length > MostFileBytes)
        {
            Miss(path, "holds more documents than Riffle opens in one file, and the rest were not opened");
        }
        else
        {
            _fileBytes += value.Length;
            _files.Add(($"{path}, document {_files.Count + 1}", value[start..].ToArray()));
        }

        return null;
    }

    /// <summary>Where a document starts, or -1. Access puts a little of its own before one.</summary>
    private static int StartOfDocument(ReadOnlySpan<byte> value)
    {
        const int LongestWrapping = 512;
        if (value.Length < 64) return -1;
        foreach (var start in Starts)
        {
            if (value.StartsWith(start)) return 0;
        }

        // Text can speak of any of these, so only what is not text is looked into.
        var opening = value[..Math.Min(LongestWrapping, value.Length)];
        return opening.IndexOf((byte)0) < 0 ? -1 : Math.Max(opening.IndexOf(Starts[0]), Math.Max(opening.IndexOf(Starts[1]), opening.IndexOf(Starts[2])));
    }

    public void EndRow()
    {
        if (_isRowOpen) _rows.Append('\n');
        _isRowOpen = false;
    }

    /// <param name="place">What a person would call the table, when there may be others in the file.</param>
    public void EndTable(string name, string? place = null)
    {
        EndRow();
        if (_rows.Length > 0) _tables.Add(new ExtractedSegment($"{name}:csv:rows", DocumentExtractor.NormaliseUnicode(_rows.ToString()), place));
        _written += _rows.Length;
        _rows.Clear();
    }

    /// <summary>Notes, once for each column, that it could not be read.</summary>
    public void Miss(string column, string why)
    {
        if (_notText.Add(column)) Warnings.Add($"The column '{column}' {why}");
        WasCut = true;
    }

    /// <summary>Reads a file and gives what was found. Whatever came before any damage is kept, and the damage is reported.</summary>
    public static ExtractionResult Read(string kind, int length, int limit, Action<DataFileRows> read, List<(string Name, byte[] Content)>? files = null)
    {
        var rows = new DataFileRows(limit, files);
        try
        {
            read(rows);
        }
        catch (RangedFile.SpentException)
        {
            rows.StopEarly();
        }
        catch (Exception ex) when (ex is not (OutOfMemoryException or RangedFile.FetchException))
        {
            rows.WasCut = true;
            rows.Warnings.Add(ex is UnreadableException ? ex.Message : $"The {kind} file is damaged, so not all of it was read");
        }

        var format = kind.ToLowerInvariant();
        rows.EndTable(format);
        return new ExtractionResult(rows.WasCut && rows._tables.Count == 0 ? "unreadable" : format, length, rows.WasCut, rows._tables, [], rows.Warnings);
    }

    /// <summary>Says in plain words why a file or a column could not be read.</summary>
    public sealed class UnreadableException(string message) : IOException(message);

    /// <summary>The name of a column in words, such as "tax file number" from "tax_file_number".</summary>
    public static string Readable(string column) => column.Replace('_', ' ').ReplaceLineEndings(" ");

    /// <summary>Bytes as text, or null when they are not text.</summary>
    public static string? Text(ReadOnlySpan<byte> bytes) =>
        Utf8.IsValid(bytes) && !bytes.ContainsAnyInRange((byte)0, (byte)8) ? Encoding.UTF8.GetString(bytes) : null;

    /// <summary>A number with a fraction. A long whole one, such as a card number, is written out and never as 4.1E+15.</summary>
    public static string Number(double value) =>
        value.ToString(double.IsFinite(value) && value == Math.Truncate(value) && Math.Abs(value) < 1e18 ? "F0" : "R", CultureInfo.InvariantCulture);

    /// <summary>A decimal number kept as a whole number and a count of places.</summary>
    public static string Decimal(BigInteger value, int places)
    {
        var digits = BigInteger.Abs(value).ToString(CultureInfo.InvariantCulture);
        if (places is > 0 and < 100)
        {
            digits = digits.PadLeft(places + 1, '0');
            digits = $"{digits[..^places]}.{digits[^places..]}";
        }

        return value.Sign < 0 ? $"-{digits}" : digits;
    }

    public static string Date(long days) => days is > -719_000 and < 2_900_000 ? DateTime.UnixEpoch.AddDays(days).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : string.Empty;

    /// <summary>A time counted from 1970. Left as digits, it could pass for a card number.</summary>
    public static string Time(long count, long perSecond) =>
        count / perSecond is > -62_000_000_000 and < 250_000_000_000 and var seconds ? DateTime.UnixEpoch.AddSeconds(seconds).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : string.Empty;
}
