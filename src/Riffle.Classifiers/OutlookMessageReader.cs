using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

internal sealed record OutlookMessage(string Headers, string Body, string Html, IReadOnlyList<(string Name, byte[] Content)> Attachments, bool Cut);

/// <summary>Reads an Outlook .msg file, including messages attached to it.</summary>
internal static class OutlookMessageReader
{
    private const int MaxNesting = 5;
    private const int MaxAttachments = 50;

    public static OutlookMessage Read(CompoundFile file)
    {
        var attachments = new List<(string, byte[])>();
        var body = new StringBuilder();
        var html = new StringBuilder();
        var headers = new StringBuilder();
        var isWhole = ReadLevel(file, string.Empty, headers, body, html, attachments, 0);
        return new OutlookMessage(headers.ToString(), body.ToString(), html.ToString(), attachments, !isWhole);
    }

    /// <summary>False when there were more attachments than could be read.</summary>
    private static bool ReadLevel(CompoundFile file, string prefix, StringBuilder headers, StringBuilder body, StringBuilder html, List<(string, byte[])> attachments, int depth)
    {
        void Line(string label, string value)
        {
            if (value.Length > 0) headers.Append(label).Append(": ").Append(value).Append('\n');
        }

        Line("Subject", Text(file, prefix, "0037"));
        Line("From", string.Join(' ', new[] { Text(file, prefix, "0C1A"), Text(file, prefix, "5D01"), Text(file, prefix, "0C1F") }.Where(static v => v.Length > 0).Distinct()));
        Line("To", Text(file, prefix, "0E04"));
        Line("Cc", Text(file, prefix, "0E03"));

        // The original internet headers carry the protective marking.
        headers.Append(Text(file, prefix, "007D")).Append('\n');

        var plain = Text(file, prefix, "1000");
        var rich = file.Read($"{prefix}__substg1.0_10090102");
        body.Append(plain.Length > 0 || rich.Length == 0 ? plain : RtfReader.Read(Encoding.Latin1.GetString(Decompress(rich)), 2 * 1024 * 1024)).Append('\n');
        html.Append(Encoding.UTF8.GetString(file.Read($"{prefix}__substg1.0_10130102"))).Append(Text(file, prefix, "1013"));

        foreach (var storage in file.Streams
            .Where(s => s.StartsWith(prefix + "__attach_version1.0_", StringComparison.OrdinalIgnoreCase))
            .Select(s => s[..(s.IndexOf('/', prefix.Length) + 1)])
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList())
        {
            if (attachments.Count >= MaxAttachments) return false;
            var name = new[] { Text(file, storage, "3707"), Text(file, storage, "3704"), Text(file, storage, "3001") }.FirstOrDefault(static n => n.Length > 0) ?? "attachment.bin";
            var nested = $"{storage}__substg1.0_3701000D/";
            if (file.Streams.Any(s => s.StartsWith(nested, StringComparison.OrdinalIgnoreCase)))
            {
                if (depth >= MaxNesting || !ReadLevel(file, nested, headers, body, html, attachments, depth + 1)) return false;
            }
            else if (file.Read($"{storage}__substg1.0_37010102") is { Length: > 0 } content)
            {
                attachments.Add((name, content));
            }
        }

        return true;
    }

    private static string Text(CompoundFile file, string prefix, string property)
    {
        var wide = file.Read($"{prefix}__substg1.0_{property}001F");
        return (wide.Length > 0 ? Encoding.Unicode.GetString(wide) : Windows1252.GetString(file.Read($"{prefix}__substg1.0_{property}001E"))).TrimEnd('\0').Trim();
    }

    /// <summary>Expands the compressed RTF that Outlook uses for formatted messages.</summary>
    internal static byte[] Decompress(byte[] data)
    {
        const string dictionary = "{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
        if (data.Length < 16) return [];
        if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(8)) == 0x414C454D) return data[16..];

        var window = new byte[4096];
        Encoding.ASCII.GetBytes(dictionary).CopyTo(window, 0);
        var write = dictionary.Length;
        using var output = new MemoryStream();
        void Put(byte value)
        {
            output.WriteByte(value);
            window[write] = value;
            write = (write + 1) & 4095;
        }

        for (var at = 16; at < data.Length && output.Length < 16 * 1024 * 1024;)
        {
            var flags = data[at++];
            for (var bit = 0; bit < 8 && at < data.Length; bit++)
            {
                if ((flags & (1 << bit)) == 0)
                {
                    Put(data[at++]);
                    continue;
                }

                if (at + 1 >= data.Length) return output.ToArray();
                var token = (data[at] << 8) | data[at + 1];
                at += 2;
                var offset = token >> 4;
                if (offset == write) return output.ToArray();
                for (var i = 0; i < (token & 15) + 2; i++) Put(window[(offset + i) & 4095]);
            }
        }

        return output.ToArray();
    }
}
