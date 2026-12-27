using System.Text;
using System.Text.RegularExpressions;

namespace Riffle.Classifiers;

/// <summary>
/// Reads a text file that is too large to read whole, such as a log, an export or a saved database. Half of what is
/// read is the start of the file. The rest is pieces from all through it, because the start can be nothing but
/// settings, or rows of tests.
/// </summary>
public static partial class LargeTextFile
{
    private const int Pieces = 8;

    /// <summary>How much of the start goes before each piece, to say what its columns are.</summary>
    private const int LongestOpening = 4096;
    private const int LinesOfOpening = 10;
    private const int LongestTableList = 64 * 1024;

    /// <summary>Whether a file has to be read this way. Its name has to say that it is made of parts that each stand alone.</summary>
    public static bool Needs(string filename, long length, int limit)
    {
        if (length <= limit) return false;
        var ext = Path.GetExtension(filename).ToLowerInvariant();
        return ext is "" or ".csv" or ".tsv" or ".psv" or ".txt" or ".log" or ".out" or ".sql" or ".jsonl" or ".ndjson" or ".ldif" or ".dat" or ".unl" or ".lst" or ".rpt" or ".prn" or ".asc" or ".trc" or ".old" or ".bak" or ".json" or ".geojson" or ".har" or ".xml"
            || ext[1..].All(char.IsAsciiDigit);
    }

    /// <param name="read">Reads so many bytes from a place in the file.</param>
    /// <param name="limit">The most to read in all.</param>
    /// <returns>Null when the file is not text, whatever its name is.</returns>
    public static async Task<FileParts?> ReadAsync(Func<long, int, Task<byte[]>> read, long length, int limit)
    {
        var start = await read(0, limit / 2);
        if (start.Length < limit / 2 || !DocumentExtractor.IsPlainText(start)) return null;
        var parts = new List<(long From, ReadOnlyMemory<byte> Data)> { (0, start) };
        var size = limit / 2 / Pieces;
        for (var i = 1; i <= Pieces; i++)
        {
            // The last piece is the end of the file.
            var from = start.Length + (long)((length - start.Length - size) * ((double)i / Pieces));
            if (from < start.Length) break;
            parts.Add((from, await read(from, size)));
        }

        return new FileParts(length, parts);
    }

    /// <summary>The text of each part, and the name of a file that would hold it. Those after the first begin with what says what their columns are.</summary>
    internal static IEnumerable<(string Name, byte[] Text)> Texts(FileParts parts, string filename)
    {
        var start = parts.Parts[0].Data;
        var ext = Path.GetExtension(filename).ToLowerInvariant();
        if (ext is ".json" or ".geojson" or ".har" or ".xml")
        {
            // A file like this is one long value, so what can be told apart in a piece of it is put together again.
            yield return (filename, start.ToArray());
            foreach (var (_, data) in parts.Parts.Skip(1)) yield return ext == ".xml" ? ("piece.xml", Elements(data.Span)) : ("piece.jsonl", Objects(data.Span));
            yield break;
        }

        start = start[..(start.Span.LastIndexOf((byte)'\n') is > 0 and var end ? end + 1 : start.Length)];
        yield return (filename, start.ToArray());

        var opening = ext == ".sql" ? Tables(start.Span) : Opening(start.Span);
        foreach (var (_, data) in parts.Parts.Skip(1))
        {
            var (first, last) = (data.Span.IndexOf((byte)'\n'), data.Span.LastIndexOf((byte)'\n'));
            var whole = last > first ? data[(first + 1)..(last + 1)] : data; // One line can be longer than a piece.
            yield return (filename, [.. opening, .. whole.Span]);
        }
    }

    /// <summary>The whole objects in a piece of JSON, one to a line. It can start and end anywhere, such as in the middle of a name.</summary>
    private static byte[] Objects(ReadOnlySpan<byte> piece)
    {
        var lines = new List<byte>(piece.Length);

        // A comma between two objects shows for certain where one starts.
        var at = ObjectAfterAnother(piece);
        while (at >= 0 && at < piece.Length)
        {
            var (depth, isText, end) = (0, false, -1);
            for (var i = at; i < piece.Length && end < 0; i++)
            {
                var letter = piece[i];
                if (isText)
                {
                    if (letter == '\\') i++;
                    else if (letter == '"') isText = false;
                }
                else if (letter == '"') isText = true;
                else if (letter == '{') depth++;
                else if (letter == '}' && --depth == 0) end = i + 1;
            }

            if (end < 0) break;
            foreach (var letter in piece[at..end]) lines.Add(letter is (byte)'\n' or (byte)'\r' ? (byte)' ' : letter);
            lines.Add((byte)'\n');
            at = piece[end..].IndexOf((byte)'{') is >= 0 and var next ? end + next : -1;
        }

        return [.. lines];
    }

    private static int ObjectAfterAnother(ReadOnlySpan<byte> piece)
    {
        var (last, isAfter) = ((byte)0, false);
        for (var i = 0; i < piece.Length; i++)
        {
            var letter = piece[i];
            if (letter is (byte)' ' or (byte)'\n' or (byte)'\r' or (byte)'\t') continue;
            if (letter == '{' && isAfter) return i;
            isAfter = letter == ',' && last == '}';
            last = letter;
        }

        return -1;
    }

    /// <summary>The elements in a piece of XML that hold a value, in the order they came.</summary>
    private static byte[] Elements(ReadOnlySpan<byte> piece)
    {
        var elements = new StringBuilder("<piece>\n");
        foreach (Match element in ElementRegex().Matches(Encoding.Latin1.GetString(piece))) elements.Append('<').Append(element.Groups[1].Value).Append('>').Append(element.Groups[2].Value).Append("</").Append(element.Groups[1].Value).Append(">\n");
        return Encoding.Latin1.GetBytes(elements.Append("</piece>").ToString());
    }

    [GeneratedRegex(@"<(?:[\w.\-]{1,60}:)?([A-Za-z_][\w.\-]{0,100})(?:\s[^<>]{0,2000})?>([^<]{1,20000})</(?:[\w.\-]{1,60}:)?\1>", RegexOptions.CultureInvariant)]
    private static partial Regex ElementRegex();

    private static byte[] Opening(ReadOnlySpan<byte> start)
    {
        var length = 0;
        for (var i = 0; i < LinesOfOpening; i++)
        {
            var next = start[length..].IndexOf((byte)'\n');
            if (next < 0 || length + next >= LongestOpening) break;
            length += next + 1;
        }

        return start[..length].ToArray();
    }

    /// <summary>What a saved database says about its tables. The rows further on do not name their columns.</summary>
    private static byte[] Tables(ReadOnlySpan<byte> start)
    {
        var tables = new StringBuilder();
        foreach (Match table in TableRegex().Matches(Encoding.Latin1.GetString(start)))
        {
            if (tables.Length + table.Length > LongestTableList) break;
            tables.Append(table.Value).Append('\n');
        }

        return Encoding.Latin1.GetBytes(tables.ToString());
    }

    [GeneratedRegex(@"^CREATE TABLE [^;]{1,20000};", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex TableRegex();
}
