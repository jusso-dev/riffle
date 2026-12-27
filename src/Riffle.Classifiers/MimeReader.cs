using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Riffle.Classifiers;

/// <param name="Headers">The headers of the message, and of any message inside it, with folded lines joined and names in other alphabets decoded.</param>
/// <param name="Cut">True when some of the message was left out.</param>
internal sealed record MimeMessage(string Headers, IReadOnlyList<MimePart> Parts, bool Cut);

/// <param name="Name">The file name, or empty for the body.</param>
/// <param name="IsAttachment">True for a file, and false for a body that people read in the message.</param>
internal sealed record MimePart(string Name, string Type, string? Charset, byte[] Content, bool IsAttachment)
{
    public string Text() => MimeReader.Decode(Content, Charset);
}

/// <summary>
/// Reads an email as it is saved in .eml and .mbox files (RFC 5322 and 2045 to 2049): bodies in any of the
/// usual encodings, files attached to it, and messages forwarded inside it.
/// </summary>
internal static partial class MimeReader
{
    private const int MaxNesting = 12;
    private const int MaxParts = 200;

    static MimeReader() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    /// <param name="raw">The message with one character for each byte.</param>
    public static MimeMessage Read(string raw)
    {
        var headers = new StringBuilder();
        var parts = new List<MimePart>();
        var cut = false;
        ReadEntity(raw.Replace("\r\n", "\n", StringComparison.Ordinal), headers, parts, 0, isMessage: true, ref cut);
        return new MimeMessage(headers.ToString(), parts, cut);
    }

    /// <summary>Text in the character set it says it is in, or in the likeliest one if it says nothing useful.</summary>
    public static string Decode(byte[] content, string? charset)
    {
        if (charset is { Length: > 0 } && !charset.Equals("us-ascii", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                return Encoding.GetEncoding(charset).GetString(content);
            }
            catch (ArgumentException)
            {
                // Not a character set anyone knows. Go on as if it had not been given.
            }
        }

        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(content);
        }
        catch (DecoderFallbackException)
        {
            return Encoding.GetEncoding(1252).GetString(content);
        }
    }

    private static void ReadEntity(string text, StringBuilder headers, List<MimePart> parts, int depth, bool isMessage, ref bool cut)
    {
        if (depth > MaxNesting || parts.Count >= MaxParts)
        {
            cut = true;
            return;
        }

        var (own, body) = Split(text, isMessage);
        if (isMessage) headers.Append(own).Append('\n');
        var type = Field(own, "Content-Type");
        var kind = type.Split(';')[0].Trim().ToLowerInvariant();
        if (kind.Length == 0) kind = "text/plain";

        if (kind.StartsWith("multipart/", StringComparison.Ordinal) && Parameter(type, "boundary") is { Length: > 0 } boundary)
        {
            var inside = SplitParts(body, boundary, out var around);
            foreach (var part in inside) ReadEntity(part, headers, parts, depth + 1, isMessage: false, ref cut);
            if (around.Trim().Length > 0) parts.Add(new MimePart(string.Empty, "text/plain", null, Encoding.Latin1.GetBytes(around), IsAttachment: false));
            return;
        }

        var disposition = Field(own, "Content-Disposition");
        var name = Parameter(disposition, "filename") ?? Parameter(type, "name") ?? string.Empty;
        var content = Decode(body, Field(own, "Content-Transfer-Encoding").Trim().ToLowerInvariant());
        if (kind == "message/rfc822")
        {
            ReadEntity(Encoding.Latin1.GetString(content).Replace("\r\n", "\n", StringComparison.Ordinal), headers, parts, depth + 1, isMessage: true, ref cut);
            return;
        }

        if (content.Length == 0) return;
        var isAttached = disposition.TrimStart().StartsWith("attachment", StringComparison.OrdinalIgnoreCase);

        // A logo in a signature is part of how the message looks, and not something that was sent.
        if (kind.StartsWith("image/", StringComparison.Ordinal) && !isAttached) return;
        parts.Add(new MimePart(name, kind, Parameter(type, "charset"), content, isAttached || name.Length > 0 || !kind.StartsWith("text/", StringComparison.Ordinal)));
    }

    private static (string Headers, string Body) Split(string text, bool isMessage)
    {
        if (text.StartsWith('\n')) return (string.Empty, text[1..]);

        // A file called .eml may hold only the text of a message.
        if (isMessage && !HeaderLine().IsMatch(text)) return (string.Empty, text);
        var end = text.IndexOf("\n\n", StringComparison.Ordinal);
        var (headers, body) = end < 0 ? (text, string.Empty) : (text[..end], text[(end + 2)..]);
        return (DecodeWords(Utf8IfPossible(Folded().Replace(headers, " "))), body);
    }

    /// <summary>The parts between boundary lines. A message that was cut off has no last line, so its end counts as one.</summary>
    /// <param name="around">Text before the first part and after the last, which mail programs do not show.</param>
    private static List<string> SplitParts(string body, string boundary, out string around)
    {
        around = string.Empty;
        var parts = new List<string>();
        var delimiter = "--" + boundary;
        var start = -1;
        for (var line = 0; line >= 0 && line <= body.Length;)
        {
            var end = body.IndexOf('\n', line);
            var text = body.AsSpan(line, (end < 0 ? body.Length : end) - line).TrimEnd();
            if (text.StartsWith(delimiter, StringComparison.Ordinal) && (text.Length == delimiter.Length || text[delimiter.Length..].SequenceEqual("--")))
            {
                if (start >= 0) parts.Add(body[start..Math.Max(start, line - 1)]);
                else around = body[..line];
                start = text.Length == delimiter.Length && end >= 0 ? end + 1 : -1;
                if (start < 0)
                {
                    if (end >= 0) around += body[(end + 1)..];
                    return parts;
                }
            }

            if (end < 0) break;
            line = end + 1;
        }

        if (start >= 0) parts.Add(body[start..]);
        return parts;
    }

    private static byte[] Decode(string body, string encoding) => encoding switch
    {
        "base64" => FromBase64(body),
        "quoted-printable" => FromQuotedPrintable(body, isWord: false),
        _ => Encoding.Latin1.GetBytes(body),
    };

    /// <summary>Reads as much as is whole, so that a message that was cut off still gives up what it holds.</summary>
    private static byte[] FromBase64(string text)
    {
        var bytes = new List<byte>(text.Length * 3 / 4);
        var (held, bits) = (0, 0);
        foreach (var c in text)
        {
            var value = c switch
            {
                >= 'A' and <= 'Z' => c - 'A',
                >= 'a' and <= 'z' => c - 'a' + 26,
                >= '0' and <= '9' => c - '0' + 52,
                '+' => 62,
                '/' => 63,
                _ => -1,
            };
            if (c == '=') break;
            if (value < 0) continue;
            held = ((held << 6) | value) & 0xFFFFFF;
            bits += 6;
            if (bits < 8) continue;
            bits -= 8;
            bytes.Add((byte)(held >> bits));
        }

        return [.. bytes];
    }

    private static byte[] FromQuotedPrintable(string text, bool isWord)
    {
        var bytes = new List<byte>(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '=' && i + 1 < text.Length && text[i + 1] == '\n') i++;
            else if (text[i] == '=' && i + 2 < text.Length && byte.TryParse(text.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value))
            {
                bytes.Add(value);
                i += 2;
            }
            else bytes.Add(isWord && text[i] == '_' ? (byte)' ' : (byte)text[i]);
        }

        return [.. bytes];
    }

    /// <summary>Reads names and subjects written as "=?utf-8?B?...?=" (RFC 2047).</summary>
    private static string DecodeWords(string headers) => headers.Contains("=?", StringComparison.Ordinal)
        ? EncodedWord().Replace(BetweenWords().Replace(headers, "?==?"), static m =>
            Decode(m.Groups["how"].Value is "b" or "B" ? FromBase64(m.Groups["text"].Value) : FromQuotedPrintable(m.Groups["text"].Value, isWord: true), m.Groups["charset"].Value.Split('*')[0]))
        : headers;

    private static string Utf8IfPossible(string latin)
    {
        if (!latin.Any(static c => c > 127)) return latin;
        return Decode(Encoding.Latin1.GetBytes(latin), null);
    }

    private static string Field(string headers, string name)
    {
        foreach (var line in headers.Split('\n'))
        {
            var colon = line.IndexOf(':');
            if (colon == name.Length && line.StartsWith(name, StringComparison.OrdinalIgnoreCase)) return line[(colon + 1)..].Trim();
        }

        return string.Empty;
    }

    /// <summary>One parameter of a header, including a long file name in several pieces (RFC 2231).</summary>
    private static string? Parameter(string header, string name)
    {
        var pieces = new SortedDictionary<int, (string Value, bool IsEncoded)>();
        foreach (Match match in HeaderParameter().Matches(header))
        {
            if (!match.Groups["name"].Value.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
            var value = match.Groups["quoted"].Success ? match.Groups["quoted"].Value.Replace("\\", string.Empty, StringComparison.Ordinal) : match.Groups["plain"].Value;
            var piece = match.Groups["piece"].Success ? int.Parse(match.Groups["piece"].Value, CultureInfo.InvariantCulture) : 0;
            pieces.TryAdd(piece, (value, match.Groups["star"].Success));
        }

        if (pieces.Count == 0) return null;
        if (!pieces.Values.Any(static p => p.IsEncoded)) return string.Concat(pieces.Values.Select(static p => p.Value));
        var first = pieces.Values.First().Value.Split('\'', 3);
        var charset = first.Length == 3 ? first[0] : null;
        var whole = string.Concat(pieces.Values.Select((p, i) => i == 0 && first.Length == 3 ? first[2] : p.Value));
        return Decode(FromQuotedPrintable(whole.Replace('%', '='), isWord: false), charset);
    }

    [GeneratedRegex(@"\A[!-9;-~]+:")]
    private static partial Regex HeaderLine();

    [GeneratedRegex(@"\n[ \t]+")]
    private static partial Regex Folded();

    [GeneratedRegex(@"=\?(?<charset>[^?\s]+)\?(?<how>[bBqQ])\?(?<text>[^?]*)\?=")]
    private static partial Regex EncodedWord();

    [GeneratedRegex(@"\?=[ \t]+=\?")]
    private static partial Regex BetweenWords();

    [GeneratedRegex(@";\s*(?<name>[\w-]+)(?:\*(?<piece>\d{1,3}))?(?<star>\*)?\s*=\s*(?:""(?<quoted>(?:[^""\\]|\\.)*)""|(?<plain>[^\s;]+))")]
    private static partial Regex HeaderParameter();
}
