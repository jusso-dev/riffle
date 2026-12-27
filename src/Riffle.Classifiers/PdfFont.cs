using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>Turns the character codes used with one font into Unicode text and advance widths.</summary>
internal sealed class PdfFont
{
    // Characters 0x80 to 0x9F of Windows-1252, and 0x80 to 0xFF of Mac Roman.
    private const string WindowsHigh = "€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008DŽ\u008F\u0090‘’“”•–\u2014˜™š›œ\u009DžŸ";
    private const string MacHigh = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u00A0ÀÃÕŒœ–\u2014“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\uF8FFÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";

    private static readonly Dictionary<string, string> GlyphNames = BuildGlyphNames();

    private readonly Dictionary<int, string> _unicode = [];
    private readonly Dictionary<int, double> _widths = [];
    private readonly string?[] _simple = new string?[256];
    private readonly bool _composite;
    private readonly bool _codesAreUnicode;
    private readonly bool _hasEncoding;
    private readonly double _defaultWidth;
    private int _codeLength;

    public PdfFont(PdfDocument document, Dictionary<string, object?> font)
    {
        _composite = document.Name(font, "Subtype") == "Type0";
        _codeLength = _composite ? 2 : 1;
        if (document.Resolve(font.GetValueOrDefault("ToUnicode")) is PdfStream map) ReadUnicodeMap(document.Decode(map));

        if (_composite)
        {
            var encoding = document.Name(font, "Encoding") ?? string.Empty;
            _codesAreUnicode = encoding.Contains("UCS2", StringComparison.Ordinal) || encoding.Contains("UTF16", StringComparison.Ordinal);
            var descendant = document.Resolve(font.GetValueOrDefault("DescendantFonts")) is List<object?> { Count: > 0 } fonts
                ? document.Resolve(fonts[0]) as Dictionary<string, object?>
                : null;
            _defaultWidth = descendant is null ? 1000 : document.Number(descendant, "DW", 1000);
            if (document.Resolve(descendant?.GetValueOrDefault("W")) is List<object?> widths) ReadCompositeWidths(document, widths);
        }
        else
        {
            _hasEncoding = font.ContainsKey("Encoding");
            ReadSimpleEncoding(document, font);
            var descriptor = document.Dictionary(font, "FontDescriptor");
            _defaultWidth = descriptor is null ? 500 : document.Number(descriptor, "MissingWidth", 500);

            // Type 3 fonts define their own units.
            var scale = document.Name(font, "Subtype") == "Type3" && document.Resolve(font.GetValueOrDefault("FontMatrix")) is List<object?> { Count: > 0 } matrix && document.Resolve(matrix[0]) is double unit ? unit * 1000 : 1;
            if (document.Resolve(font.GetValueOrDefault("Widths")) is List<object?> listed)
            {
                var first = (int)document.Number(font, "FirstChar", 0);
                for (var i = 0; i < listed.Count; i++)
                {
                    if (document.Resolve(listed[i]) is double width) _widths[first + i] = width * scale;
                }
            }
        }
    }

    /// <summary>Codes this font could not turn into text. A high count means the page is unreadable.</summary>
    public int UnmappedCodes { get; private set; }

    public (string Text, double Width, int Spaces, int Count) Decode(byte[] codes)
    {
        var text = new StringBuilder(codes.Length);
        double width = 0;
        int spaces = 0, count = 0;
        for (var i = 0; i + _codeLength <= codes.Length; i += _codeLength)
        {
            var code = 0;
            for (var n = 0; n < _codeLength; n++) code = (code << 8) | codes[i + n];
            count++;
            width += _widths.GetValueOrDefault(code, _defaultWidth);
            if (_codeLength == 1 && code == 32) spaces++;
            var mapped = _unicode.GetValueOrDefault(code) ?? Fallback(code);
            if (mapped is null) UnmappedCodes++;
            else text.Append(mapped);
        }

        return (text.ToString(), width / 1000, spaces, count);
    }

    private string? Fallback(int code)
    {
        if (_composite) return _codesAreUnicode ? ((char)code).ToString() : null;

        // A subset font numbers its glyphs arbitrarily. If its own map omits a code and it declares
        // no encoding, the code number says nothing about the character.
        return _unicode.Count > 0 && !_hasEncoding ? null : _simple[code];
    }

    private void ReadCompositeWidths(PdfDocument document, List<object?> widths)
    {
        for (var i = 0; i + 1 < widths.Count;)
        {
            if (document.Resolve(widths[i]) is not double first) return;
            var second = document.Resolve(widths[i + 1]);
            if (second is List<object?> each)
            {
                for (var n = 0; n < each.Count; n++)
                {
                    if (document.Resolve(each[n]) is double width) _widths[(int)first + n] = width;
                }

                i += 2;
            }
            else if (second is double last && i + 2 < widths.Count && document.Resolve(widths[i + 2]) is double shared)
            {
                for (var code = (int)first; code <= (int)last && code - (int)first < 65536; code++) _widths[code] = shared;
                i += 3;
            }
            else
            {
                return;
            }
        }
    }

    private void ReadSimpleEncoding(PdfDocument document, Dictionary<string, object?> font)
    {
        var encoding = document.Resolve(font.GetValueOrDefault("Encoding"));
        var baseName = encoding switch
        {
            PdfName name => name.Value,
            Dictionary<string, object?> map => document.Name(map, "BaseEncoding"),
            _ => null,
        };
        for (var code = 32; code < 256; code++)
        {
            _simple[code] = baseName == "MacRomanEncoding" && code >= 128 ? MacHigh[code - 128].ToString()
                : code is >= 128 and < 160 ? WindowsHigh[code - 128].ToString()
                : ((char)code).ToString();
        }

        if (encoding is not Dictionary<string, object?> custom || document.Resolve(custom.GetValueOrDefault("Differences")) is not List<object?> differences) return;
        var at = 0;
        foreach (var item in differences)
        {
            switch (document.Resolve(item))
            {
                case double code:
                    at = (int)code;
                    break;
                case PdfName glyph when at is >= 0 and < 256:
                    _simple[at] = GlyphText(glyph.Value) ?? _simple[at];
                    at++;
                    break;
            }
        }
    }

    private void ReadUnicodeMap(byte[] cmap)
    {
        var lexer = new PdfLexer(cmap);
        var operands = new List<object?>();
        while (lexer.TryRead(out var token, allowReferences: false))
        {
            if (token is not PdfOperator { Value: var keyword })
            {
                operands.Add(token);
                continue;
            }

            switch (keyword)
            {
                case "endcodespacerange":
                    if (operands.OfType<byte[]>().FirstOrDefault() is { Length: >= 1 and <= 4 } sample) _codeLength = sample.Length;
                    break;
                case "endbfchar":
                    for (var i = 0; i + 1 < operands.Count; i += 2)
                    {
                        if (operands[i] is byte[] code && operands[i + 1] is byte[] target) _unicode[Code(code)] = Utf16(target);
                    }

                    break;
                case "endbfrange":
                    for (var i = 0; i + 2 < operands.Count; i += 3)
                    {
                        if (operands[i] is byte[] low && operands[i + 1] is byte[] high) AddRange(Code(low), Code(high), operands[i + 2]);
                    }

                    break;
            }

            operands.Clear();
        }
    }

    private void AddRange(int low, int high, object? target)
    {
        for (var code = low; code <= high && code - low < 65536; code++)
        {
            if (target is List<object?> each)
            {
                if (code - low < each.Count && each[code - low] is byte[] one) _unicode[code] = Utf16(one);
            }
            else if (target is byte[] { Length: > 0 } start)
            {
                var next = (byte[])start.Clone();
                for (int i = next.Length - 1, carry = code - low; i >= 0 && carry > 0; i--)
                {
                    carry += next[i];
                    next[i] = (byte)carry;
                    carry >>= 8;
                }

                _unicode[code] = Utf16(next);
            }
        }
    }

    private static int Code(byte[] bytes) => bytes.Aggregate(0, static (value, b) => (value << 8) | b);

    private static string Utf16(byte[] bytes) => (bytes.Length == 1 ? ((char)bytes[0]).ToString() : Encoding.BigEndianUnicode.GetString(bytes)).Replace("\0", string.Empty, StringComparison.Ordinal);

    private static string? GlyphText(string name)
    {
        if (name == ".notdef") return null;
        var dot = name.IndexOf('.');
        if (dot > 0) name = name[..dot];
        if (GlyphNames.TryGetValue(name, out var known)) return known;
        if (name.Length == 1) return name;
        var hex = name.StartsWith("uni", StringComparison.Ordinal) && name.Length >= 7 ? name.Substring(3, 4) : name[0] == 'u' && name.Length is >= 5 and <= 7 ? name[1..] : null;
        return hex is not null && int.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code) && code is > 0 and < 0x110000 and not (>= 0xD800 and <= 0xDFFF)
            ? char.ConvertFromUtf32(code)
            : null;
    }

    private static Dictionary<string, string> BuildGlyphNames()
    {
        var names = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["fi"] = "fi", ["fl"] = "fl", ["ff"] = "ff", ["ffi"] = "ffi", ["ffl"] = "ffl", ["nbspace"] = " ", ["sfthyphen"] = "-", ["minus"] = "-",
        };
        const string listed =
            "space:  exclam:! quotedbl:\" numbersign:# dollar:$ percent:% ampersand:& quotesingle:' quoteright:’ quoteleft:‘ parenleft:( parenright:) asterisk:* plus:+ comma:, hyphen:- period:. slash:/ " +
            "zero:0 one:1 two:2 three:3 four:4 five:5 six:6 seven:7 eight:8 nine:9 colon:: semicolon:; less:< equal:= greater:> question:? at:@ bracketleft:[ backslash:\\ bracketright:] asciicircum:^ underscore:_ grave:` " +
            "braceleft:{ bar:| braceright:} asciitilde:~ bullet:• ellipsis:… endash:– quotedblleft:“ quotedblright:” quotesinglbase:‚ quotedblbase:„ trademark:™ copyright:© registered:® degree:° sterling:£ euro:€ Euro:€ section:§ " +
            "agrave:à aacute:á acircumflex:â atilde:ã adieresis:ä aring:å ae:æ ccedilla:ç egrave:è eacute:é ecircumflex:ê edieresis:ë igrave:ì iacute:í icircumflex:î idieresis:ï ntilde:ñ ograve:ò oacute:ó ocircumflex:ô otilde:õ odieresis:ö oslash:ø " +
            "ugrave:ù uacute:ú ucircumflex:û udieresis:ü yacute:ý ydieresis:ÿ germandbls:ß Agrave:À Aacute:Á Adieresis:Ä Aring:Å AE:Æ Ccedilla:Ç Egrave:È Eacute:É Ntilde:Ñ Ograve:Ò Oacute:Ó Odieresis:Ö Oslash:Ø Udieresis:Ü";
        foreach (var pair in listed.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var colon = pair.IndexOf(':');
            names[pair[..colon]] = colon + 1 < pair.Length ? pair[(colon + 1)..] : " ";
        }

        return names;
    }
}
