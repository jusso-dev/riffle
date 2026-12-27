using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

internal sealed record PdfName(string Value);

internal sealed record PdfReference(int Number);

/// <summary>A bare word: an operator in a content stream, or a keyword elsewhere.</summary>
internal sealed record PdfOperator(string Value);

internal sealed record PdfStream(Dictionary<string, object?> Dictionary, ReadOnlyMemory<byte> Raw, int Number = 0, int Generation = 0);

/// <summary>
/// Reads PDF syntax. Values are plain objects: null, bool, double, byte[] for strings, PdfName,
/// PdfReference, List for arrays, and Dictionary. Malformed input ends the read and never throws.
/// </summary>
internal sealed class PdfLexer(byte[] data, int position = 0)
{
    private const int MaxDepth = 64;

    public int Position { get; set; } = position;

    public bool AtEnd => Position >= data.Length;

    private static bool IsWhite(byte b) => b is 0 or 9 or 10 or 12 or 13 or 32;

    private static bool IsDelimiter(byte b) => b is (byte)'(' or (byte)')' or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']' or (byte)'{' or (byte)'}' or (byte)'/' or (byte)'%';

    public void SkipWhite()
    {
        while (Position < data.Length)
        {
            if (IsWhite(data[Position]))
            {
                Position++;
            }
            else if (data[Position] == '%')
            {
                while (Position < data.Length && data[Position] is not (10 or 13)) Position++;
            }
            else
            {
                break;
            }
        }
    }

    /// <summary>Reads one value, or returns false at the end of the data.</summary>
    public bool TryRead(out object? value, bool allowReferences = true, int depth = 0)
    {
        value = null;
        SkipWhite();
        if (AtEnd || depth > MaxDepth) return false;

        switch (data[Position])
        {
            case (byte)'/':
                Position++;
                value = new PdfName(ReadName());
                return true;
            case (byte)'(':
                Position++;
                value = ReadLiteralString();
                return true;
            case (byte)'<' when Position + 1 < data.Length && data[Position + 1] == '<':
                Position += 2;
                value = ReadDictionary(allowReferences, depth);
                return true;
            case (byte)'<':
                Position++;
                value = ReadHexString();
                return true;
            case (byte)'[':
                Position++;
                value = ReadArray(allowReferences, depth);
                return true;
            case (byte)']' or (byte)'>' or (byte)')' or (byte)'{' or (byte)'}':
                value = new PdfOperator(((char)data[Position++]).ToString());
                return true;
        }

        var start = Position;
        while (Position < data.Length && !IsWhite(data[Position]) && !IsDelimiter(data[Position])) Position++;
        var word = Encoding.Latin1.GetString(data, start, Position - start);
        if (word.Length > 0 && (char.IsAsciiDigit(word[0]) || word[0] is '+' or '-' or '.'))
        {
            if (allowReferences && TryReadReference(word, out var reference))
            {
                value = reference;
                return true;
            }

            value = double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : 0d;
            return true;
        }

        value = word switch
        {
            "true" => true,
            "false" => false,
            "null" => null,
            _ => new PdfOperator(word),
        };
        return true;
    }

    private bool TryReadReference(string word, out PdfReference? reference)
    {
        reference = null;
        if (!int.TryParse(word, NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return false;
        var saved = Position;
        SkipWhite();
        var digits = Position;
        while (Position < data.Length && char.IsAsciiDigit((char)data[Position])) Position++;
        if (Position > digits)
        {
            SkipWhite();
            if (Position < data.Length && data[Position] == 'R' && (Position + 1 == data.Length || IsWhite(data[Position + 1]) || IsDelimiter(data[Position + 1])))
            {
                Position++;
                reference = new PdfReference(number);
                return true;
            }
        }

        Position = saved;
        return false;
    }

    private string ReadName()
    {
        var name = new StringBuilder();
        while (Position < data.Length && !IsWhite(data[Position]) && !IsDelimiter(data[Position]))
        {
            if (data[Position] == '#' && Position + 2 < data.Length &&
                byte.TryParse(Encoding.Latin1.GetString(data, Position + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var escaped))
            {
                name.Append((char)escaped);
                Position += 3;
            }
            else
            {
                name.Append((char)data[Position++]);
            }
        }

        return name.ToString();
    }

    private byte[] ReadLiteralString()
    {
        var bytes = new List<byte>();
        var nesting = 1;
        while (Position < data.Length)
        {
            var b = data[Position++];
            if (b == '(') nesting++;
            if (b == ')' && --nesting == 0) break;
            if (b != '\\')
            {
                bytes.Add(b);
                continue;
            }

            if (AtEnd) break;
            var escaped = data[Position++];
            switch (escaped)
            {
                case (byte)'n': bytes.Add(10); break;
                case (byte)'r': bytes.Add(13); break;
                case (byte)'t': bytes.Add(9); break;
                case (byte)'b': bytes.Add(8); break;
                case (byte)'f': bytes.Add(12); break;
                case 13:
                    if (Position < data.Length && data[Position] == 10) Position++;
                    break;
                case 10:
                    break;
                case >= (byte)'0' and <= (byte)'7':
                    var octal = escaped - '0';
                    for (var i = 0; i < 2 && Position < data.Length && data[Position] is >= (byte)'0' and <= (byte)'7'; i++) octal = octal * 8 + (data[Position++] - '0');
                    bytes.Add((byte)octal);
                    break;
                default:
                    bytes.Add(escaped);
                    break;
            }
        }

        return [.. bytes];
    }

    private byte[] ReadHexString()
    {
        var bytes = new List<byte>();
        var high = -1;
        while (Position < data.Length)
        {
            var c = (char)data[Position++];
            if (c == '>') break;
            if (!char.IsAsciiHexDigit(c)) continue;
            var digit = Convert.ToInt32(c.ToString(), 16);
            if (high < 0)
            {
                high = digit;
            }
            else
            {
                bytes.Add((byte)((high << 4) | digit));
                high = -1;
            }
        }

        if (high >= 0) bytes.Add((byte)(high << 4));
        return [.. bytes];
    }

    private List<object?> ReadArray(bool allowReferences, int depth)
    {
        var items = new List<object?>();
        while (TryRead(out var item, allowReferences, depth + 1))
        {
            if (item is PdfOperator { Value: "]" }) break;
            items.Add(item);
        }

        return items;
    }

    private Dictionary<string, object?> ReadDictionary(bool allowReferences, int depth)
    {
        var entries = new Dictionary<string, object?>(StringComparer.Ordinal);
        while (TryRead(out var key, allowReferences, depth + 1))
        {
            if (key is PdfOperator { Value: ">" })
            {
                // The second bracket of the closing pair.
                if (Position < data.Length && data[Position] == '>') Position++;
                break;
            }

            if (key is not PdfName name) continue;
            if (!TryRead(out var value, allowReferences, depth + 1)) break;
            if (value is PdfOperator { Value: ">" })
            {
                if (Position < data.Length && data[Position] == '>') Position++;
                break;
            }

            entries[name.Value] = value;
        }

        return entries;
    }
}
