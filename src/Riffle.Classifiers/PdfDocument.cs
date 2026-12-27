using System.IO.Compression;

namespace Riffle.Classifiers;

/// <summary>
/// Finds and decodes the objects in a PDF. Objects are located by scanning the file instead of
/// trusting its index, so damaged and shortened files can still be read.
/// </summary>
internal sealed class PdfDocument
{
    private const int MaxStreamBytes = 8 * 1024 * 1024;

    /// <summary>A scanned page in colour, which takes three bytes for each dot.</summary>
    private const int LargestPicture = 64 * 1024 * 1024;
    private const long MaxTotalBytes = 96L * 1024 * 1024;

    private readonly byte[] _data;
    private readonly Dictionary<int, (byte[] Source, int Offset, int Generation, bool Packed)> _offsets = [];
    private readonly Dictionary<int, object?> _objects = [];
    private readonly HashSet<int> _resolving = [];
    private PdfDecryptor? _decryptor;
    private long _decodedBytes;

    public PdfDocument(byte[] data)
    {
        _data = data;
        IndexObjects();
        ReadTrailers();
        OpenEncryption();
        if (!NeedsPassword) UnpackObjectStreams();
    }

    public Dictionary<string, object?> Trailer { get; } = new(StringComparer.Ordinal);

    public bool NeedsPassword { get; private set; }

    public IEnumerable<int> ObjectNumbers => _offsets.Keys.Order();

    private void IndexObjects()
    {
        var span = _data.AsSpan();
        for (var at = 0; ;)
        {
            var next = span[at..].IndexOf("obj"u8);
            if (next < 0) return;
            at += next + 3;
            var end = at - 3;

            // Walk back over "<number> <generation> obj".
            var p = end;
            if (!SkipBack(span, ref p, white: true) || !SkipBack(span, ref p, white: false)) continue;
            var generationStart = p;
            if (!SkipBack(span, ref p, white: true) || !SkipBack(span, ref p, white: false)) continue;
            if (!int.TryParse(span[p..(p + Digits(span, p))], out var number) || !int.TryParse(span[generationStart..(generationStart + Digits(span, generationStart))], out var generation)) continue;

            // A later definition replaces an earlier one, which is how PDFs are edited.
            _offsets[number] = (_data, at, generation, false);
        }
    }

    private static bool SkipBack(ReadOnlySpan<byte> span, ref int position, bool white)
    {
        var start = position;
        while (position > 0 && (white ? span[position - 1] is 9 or 10 or 13 or 32 : char.IsAsciiDigit((char)span[position - 1]))) position--;
        return position < start;
    }

    private static int Digits(ReadOnlySpan<byte> span, int at)
    {
        var length = 0;
        while (at + length < span.Length && length < 9 && char.IsAsciiDigit((char)span[at + length])) length++;
        return length;
    }

    private void ReadTrailers()
    {
        void Merge(Dictionary<string, object?> source)
        {
            foreach (var key in new[] { "Root", "Encrypt", "ID", "Info" })
            {
                if (source.TryGetValue(key, out var value)) Trailer[key] = value;
            }
        }

        var span = _data.AsSpan();
        for (var at = 0; ;)
        {
            var next = span[at..].IndexOf("trailer"u8);
            if (next < 0) break;
            at += next + 7;
            if (new PdfLexer(_data, at).TryRead(out var value) && value is Dictionary<string, object?> trailer) Merge(trailer);
        }

        foreach (var number in ObjectNumbers)
        {
            if (Load(number, decrypt: false) is PdfStream { Dictionary: var dictionary } && dictionary.GetValueOrDefault("Type") is PdfName { Value: "XRef" }) Merge(dictionary);
        }

        _objects.Clear();
    }

    private void OpenEncryption()
    {
        if (Trailer.GetValueOrDefault("Encrypt") is not { } entry) return;
        var encrypt = entry is PdfReference reference ? Load(reference.Number, decrypt: false) : entry;
        if (entry is PdfReference self) _objects[self.Number] = encrypt;
        var id = Resolve(Trailer.GetValueOrDefault("ID")) is List<object?> { Count: > 0 } ids && ids[0] is byte[] first ? first : [];
        _decryptor = encrypt is Dictionary<string, object?> settings ? PdfDecryptor.TryOpen(settings, id, Resolve) : null;
        NeedsPassword = _decryptor is null;
    }

    private void UnpackObjectStreams()
    {
        foreach (var number in ObjectNumbers.ToList())
        {
            if (Resolve(new PdfReference(number)) is not PdfStream stream || Name(stream.Dictionary, "Type") != "ObjStm") continue;
            var content = Decode(stream);
            var header = new PdfLexer(content);
            var first = (int)Number(stream.Dictionary, "First", 0);
            for (var i = 0; i < (int)Number(stream.Dictionary, "N", 0); i++)
            {
                if (!header.TryRead(out var id, allowReferences: false) || !header.TryRead(out var offset, allowReferences: false) || id is not double packed || offset is not double relative) break;

                // An object written directly in the file is newer than a packed one with the same number.
                if (first >= 0 && relative >= 0 && first + relative < content.Length) _offsets.TryAdd((int)packed, (content, first + (int)relative, 0, true));
            }
        }
    }

    public object? Resolve(object? value)
    {
        for (var hops = 0; value is PdfReference reference && hops < 16; hops++)
        {
            if (!_objects.TryGetValue(reference.Number, out value))
            {
                if (!_resolving.Add(reference.Number)) return null;
                value = Load(reference.Number, decrypt: true);
                _resolving.Remove(reference.Number);
                _objects[reference.Number] = value;
            }
        }

        return value is PdfReference ? null : value;
    }

    private object? Load(int number, bool decrypt)
    {
        if (!_offsets.TryGetValue(number, out var place) || place.Offset < 0 || place.Offset >= place.Source.Length) return null;
        var lexer = new PdfLexer(place.Source, place.Offset);
        if (!lexer.TryRead(out var value)) return null;

        // Strings inside an object stream were already decrypted along with the stream.
        var decryptor = decrypt && !place.Packed ? _decryptor : null;
        if (decryptor is not null) value = DecryptStrings(value, decryptor, number, place.Generation);
        if (value is not Dictionary<string, object?> dictionary || place.Packed) return value;

        lexer.SkipWhite();
        var span = place.Source.AsSpan();
        if (!span[lexer.Position..].StartsWith("stream"u8)) return value;
        var start = lexer.Position + 6;
        if (start < span.Length && span[start] == 13) start++;
        if (start < span.Length && span[start] == 10) start++;
        if (start > span.Length) return value;

        // The stated length is often wrong, so it is used only when the end marker follows it.
        var length = dictionary.GetValueOrDefault("Length") switch
        {
            double direct => (int)direct,
            PdfReference indirect when indirect.Number != number && Load(indirect.Number, decrypt: false) is double stored => (int)stored,
            _ => -1,
        };
        if (length < 0 || length > span.Length - start || span.Slice(start + length, Math.Min(20, span.Length - start - length)).IndexOf("endstream"u8) < 0)
        {
            length = span[start..].IndexOf("endstream"u8);
            if (length < 0) length = span.Length - start;
        }

        return new PdfStream(dictionary, place.Source.AsMemory(start, length), number, place.Generation);
    }

    private static object? DecryptStrings(object? value, PdfDecryptor decryptor, int number, int generation) => value switch
    {
        byte[] text => decryptor.Decrypt(text, number, generation),
        List<object?> list => list.Select(item => DecryptStrings(item, decryptor, number, generation)).ToList(),
        Dictionary<string, object?> map => map.ToDictionary(static e => e.Key, e => DecryptStrings(e.Value, decryptor, number, generation), StringComparer.Ordinal),
        _ => value,
    };

    /// <summary>Decodes a stream. Image formats are returned empty, because they hold no text.</summary>
    public byte[] Decode(PdfStream stream) => DecodePicture(stream, out var kind, out _) is var data && kind is null ? data : [];

    /// <summary>Unpacks a stream as far as a kind of picture, such as a JPEG, which is a file of its own.</summary>
    /// <param name="kind">The name of that kind, or null when the stream was unpacked in full.</param>
    public byte[] DecodePicture(PdfStream stream, out string? kind, out Dictionary<string, object?>? settings)
    {
        (kind, settings) = (null, null);
        if (_decodedBytes > MaxTotalBytes) return [];
        var most = Name(stream.Dictionary, "Subtype") == "Image" ? LargestPicture : MaxStreamBytes;
        var data = stream.Raw.ToArray();
        if (_decryptor is not null && stream.Number > 0 && Name(stream.Dictionary, "Type") != "XRef") data = _decryptor.Decrypt(data, stream.Number, stream.Generation);

        var filters = AsList(Resolve(stream.Dictionary.GetValueOrDefault("Filter")));
        var parameters = AsList(Resolve(stream.Dictionary.GetValueOrDefault("DecodeParms")));
        for (var i = 0; i < filters.Count; i++)
        {
            settings = i < parameters.Count ? Resolve(parameters[i]) as Dictionary<string, object?> : null;
            var filter = (Resolve(filters[i]) as PdfName)?.Value;
            switch (filter)
            {
                case "FlateDecode" or "Fl":
                    data = UndoPredictor(Inflate(data, most), settings);
                    break;
                case "LZWDecode" or "LZW":
                    data = UndoPredictor(PdfFilters.Lzw(data, settings is null ? 1 : (int)Number(settings, "EarlyChange", 1), most), settings);
                    break;
                case "ASCII85Decode" or "A85":
                    data = PdfFilters.Ascii85(data);
                    break;
                case "ASCIIHexDecode" or "AHx":
                    data = PdfFilters.AsciiHex(data);
                    break;
                case "RunLengthDecode" or "RL":
                    data = PdfFilters.RunLength(data, most);
                    break;
                case "Crypt":
                    break;
                default:
                    kind = filter ?? "unknown";
                    return data;
            }
        }

        _decodedBytes += data.Length;
        return data;
    }

    private byte[] UndoPredictor(byte[] data, Dictionary<string, object?>? settings) =>
        settings is null ? data : PdfFilters.UndoPredictor(data, (int)Number(settings, "Predictor", 1), (int)Number(settings, "Colors", 1), (int)Number(settings, "BitsPerComponent", 8), (int)Number(settings, "Columns", 1));

    private static byte[] Inflate(byte[] data, int most)
    {
        using var output = new MemoryStream();
        var buffer = new byte[16 * 1024];
        try
        {
            using var zlib = new ZLibStream(new MemoryStream(data), CompressionMode.Decompress);
            int read;
            while (output.Length < most && (read = zlib.Read(buffer)) > 0) output.Write(buffer, 0, read);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            // Damaged at some point. Whatever was decoded before then is still useful.
        }

        return output.ToArray();
    }

    private static List<object?> AsList(object? value) => value switch
    {
        null => [],
        List<object?> list => list,
        _ => [value],
    };

    public double Number(Dictionary<string, object?> dictionary, string key, double fallback) => Resolve(dictionary.GetValueOrDefault(key)) as double? ?? fallback;

    public string? Name(Dictionary<string, object?> dictionary, string key) => (Resolve(dictionary.GetValueOrDefault(key)) as PdfName)?.Value;

    public Dictionary<string, object?>? Dictionary(Dictionary<string, object?>? dictionary, string key) =>
        Resolve(dictionary?.GetValueOrDefault(key)) switch
        {
            Dictionary<string, object?> map => map,
            PdfStream stream => stream.Dictionary,
            _ => null,
        };
}

internal static class PdfFilters
{
    public static byte[] AsciiHex(byte[] data)
    {
        var digits = new string(data.TakeWhile(static b => b != '>').Select(static b => (char)b).Where(char.IsAsciiHexDigit).ToArray());
        return Convert.FromHexString(digits.Length % 2 == 0 ? digits : digits + "0");
    }

    public static byte[] Ascii85(byte[] data)
    {
        var output = new List<byte>(data.Length);
        var group = new List<uint>(5);
        void Flush()
        {
            if (group.Count < 2) return;
            var count = group.Count;
            while (group.Count < 5) group.Add(84);
            var value = group.Aggregate(0UL, static (acc, digit) => acc * 85 + digit);
            for (var i = 0; i < count - 1; i++) output.Add((byte)(value >> (24 - 8 * i)));
            group.Clear();
        }

        foreach (var b in data)
        {
            if (b == '~') break;
            if (b == 'z' && group.Count == 0) output.AddRange([0, 0, 0, 0]);
            if (b is < (byte)'!' or > (byte)'u') continue;
            group.Add((uint)(b - '!'));
            if (group.Count == 5) Flush();
        }

        Flush();
        return [.. output];
    }

    public static byte[] RunLength(byte[] data, int limit)
    {
        using var output = new MemoryStream();
        for (var i = 0; i < data.Length && data[i] != 128 && output.Length < limit;)
        {
            var length = data[i++];
            if (length < 128)
            {
                var count = Math.Min(length + 1, data.Length - i);
                output.Write(data, i, count);
                i += count;
            }
            else if (i < data.Length)
            {
                for (var n = 0; n < 257 - length; n++) output.WriteByte(data[i]);
                i++;
            }
        }

        return output.ToArray();
    }

    public static byte[] Lzw(byte[] data, int earlyChange, int limit)
    {
        using var output = new MemoryStream();
        var table = new List<byte[]>(4096);
        void Reset()
        {
            table.Clear();
            for (var i = 0; i < 256; i++) table.Add([(byte)i]);
            table.Add([]);
            table.Add([]);
        }

        Reset();
        int bits = 0, held = 0, width = 9;
        byte[]? previous = null;
        foreach (var b in data)
        {
            bits = (bits << 8) | b;
            held += 8;
            if (held < width) continue;
            var code = (bits >> (held - width)) & ((1 << width) - 1);
            held -= width;
            bits &= (1 << held) - 1;

            if (code == 257 || output.Length >= limit) break;
            if (code == 256)
            {
                Reset();
                width = 9;
                previous = null;
                continue;
            }

            byte[] entry;
            if (code < table.Count) entry = table[code];
            else if (previous is not null) entry = [.. previous, previous[0]];
            else break;
            output.Write(entry);
            if (previous is not null && table.Count < 4096) table.Add([.. previous, entry[0]]);
            previous = entry;
            var size = table.Count + earlyChange;
            width = size >= 2048 ? 12 : size >= 1024 ? 11 : size >= 512 ? 10 : 9;
        }

        return output.ToArray();
    }

    public static byte[] UndoPredictor(byte[] data, int predictor, int colours, int bitsPerComponent, int columns)
    {
        if (predictor < 10) return data;
        var pixel = Math.Max(1, colours * bitsPerComponent / 8);
        var width = (int)Math.Min(1 << 20, ((long)columns * colours * bitsPerComponent + 7) / 8);
        if (width <= 0) return data;
        var output = new byte[data.Length / (width + 1) * width];
        for (int row = 0, source = 0; source + width < data.Length; row++, source += width + 1)
        {
            var line = output.AsSpan(row * width, width);
            var above = row == 0 ? new byte[width] : output.AsSpan((row - 1) * width, width);
            for (var i = 0; i < width; i++)
            {
                int left = i >= pixel ? line[i - pixel] : 0, up = above[i], corner = i >= pixel ? above[i - pixel] : 0;
                var add = data[source] switch
                {
                    1 => left,
                    2 => up,
                    3 => (left + up) / 2,
                    4 => Paeth(left, up, corner),
                    _ => 0,
                };
                line[i] = (byte)(data[source + 1 + i] + add);
            }
        }

        return output;
    }

    private static int Paeth(int a, int b, int c)
    {
        int p = a + b - c, pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c);
        return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
    }
}
