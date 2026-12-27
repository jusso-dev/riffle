using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>Reads the text of an RTF document, including headers, footers, and table cells.</summary>
internal static class RtfReader
{
    // Groups that hold fonts, colours, images, and other data instead of text.
    private static readonly HashSet<string> SkippedGroups = new(StringComparer.Ordinal)
    {
        "fonttbl", "colortbl", "stylesheet", "listtable", "listoverridetable", "rsidtbl", "generator", "pict", "objdata", "themedata",
        "colorschememapping", "latentstyles", "datastore", "xmlnstbl", "mmathPr", "fldinst", "bkmkstart", "bkmkend", "revtbl", "filetbl",
    };

    private sealed record Group(bool Skip, int UnicodeSkip);

    /// <summary>The files placed in a document, which are written out as hexadecimal digits.</summary>
    public static IEnumerable<(string Name, byte[] Content)> Objects(string rtf)
    {
        const string Start = "\\objdata";
        for (var at = rtf.IndexOf(Start, StringComparison.Ordinal); at >= 0; at = rtf.IndexOf(Start, at, StringComparison.Ordinal))
        {
            at += Start.Length;
            var end = rtf.AsSpan(at).IndexOfAny('}', '{', '\\') is >= 0 and var length ? at + length : rtf.Length;
            var data = new List<byte>((end - at) / 2);
            var high = -1;
            for (; at < end; at++)
            {
                if (!char.IsAsciiHexDigit(rtf[at])) continue;
                var digit = char.IsAsciiDigit(rtf[at]) ? rtf[at] - '0' : (rtf[at] | 0x20) - 'a' + 10;
                if (high >= 0) data.Add((byte)((high << 4) | digit));
                high = high < 0 ? digit : -1;
            }

            if ((OleWrapping.FileIn([.. data]) ?? OleWrapping.FileAnywhereIn([.. data])) is { } file) yield return file;
        }
    }

    public static string Read(string rtf, int maxCharacters)
    {
        var text = new StringBuilder();
        var groups = new Stack<Group>();
        var current = new Group(false, 1);
        var pendingSkip = 0;

        void Emit(string value)
        {
            if (pendingSkip > 0) pendingSkip--;
            else if (!current.Skip) text.Append(value);
        }

        for (var i = 0; i < rtf.Length && text.Length < maxCharacters;)
        {
            var ch = rtf[i++];
            switch (ch)
            {
                case '{':
                    if (groups.Count < 512) groups.Push(current);
                    pendingSkip = 0;
                    break;
                case '}':
                    if (groups.TryPop(out var outer)) current = outer;
                    pendingSkip = 0;
                    break;
                case '\r' or '\n':
                    break;
                case '\\' when i < rtf.Length:
                    ReadControl(rtf, ref i);
                    break;
                default:
                    Emit(ch.ToString());
                    break;
            }
        }

        return text.ToString();

        void ReadControl(string source, ref int i)
        {
            var symbol = source[i];
            if (!char.IsAsciiLetter(symbol))
            {
                i++;
                switch (symbol)
                {
                    case '\'' when i + 1 < source.Length && byte.TryParse(source.AsSpan(i, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code):
                        i += 2;
                        Emit(Windows1252.ToChar(code).ToString());
                        break;
                    case '~': Emit(" "); break;
                    case '_': Emit("-"); break;
                    case '*': IgnoreUnlessKnown(source, i); break;
                    case '\\' or '{' or '}': Emit(symbol.ToString()); break;
                    case '\r' or '\n': Emit("\n"); break;
                }

                return;
            }

            var start = i;
            while (i < source.Length && char.IsAsciiLetter(source[i])) i++;
            var word = source[start..i];
            var numberStart = i;
            if (i < source.Length && source[i] == '-') i++;
            while (i < source.Length && char.IsAsciiDigit(source[i])) i++;
            var hasNumber = int.TryParse(source.AsSpan(numberStart, i - numberStart), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number);
            if (i < source.Length && source[i] == ' ') i++;

            if (SkippedGroups.Contains(word))
            {
                current = current with { Skip = true };
                return;
            }

            switch (word)
            {
                case "par" or "line" or "sect" or "page" or "row" or "nestrow": Emit("\n"); break;
                case "cell" or "nestcell" or "tab": Emit("\t"); break;
                case "emdash" or "endash": Emit("-"); break;
                case "lquote" or "rquote": Emit("'"); break;
                case "ldblquote" or "rdblquote": Emit("\""); break;
                case "uc" when hasNumber: current = current with { UnicodeSkip = number }; break;
                case "u" when hasNumber:
                    Emit(((char)(ushort)number).ToString());
                    pendingSkip = current.UnicodeSkip;
                    break;
                case "bin" when hasNumber: i = Math.Min(source.Length, i + Math.Max(0, number)); break;
            }
        }

        // An asterisk marks a group that a reader may ignore. Comments and shape text are kept.
        void IgnoreUnlessKnown(string source, int at)
        {
            var rest = source.AsSpan(at);
            if (!rest.StartsWith("\\annotation") && !rest.StartsWith("\\shptxt") && !rest.StartsWith("\\footnote")) current = current with { Skip = true };
        }
    }
}

internal static class Windows1252
{
    private const string High = "€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008DŽ\u008F\u0090‘’“”•–\u2014˜™š›œ\u009DžŸ";

    public static char ToChar(byte code) => code is >= 128 and < 160 ? High[code - 128] : (char)code;

    public static string GetString(ReadOnlySpan<byte> bytes)
    {
        var text = new StringBuilder(bytes.Length);
        foreach (var b in bytes) text.Append(ToChar(b));
        return text.ToString();
    }
}
