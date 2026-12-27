using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads "winmail.dat", in which Outlook and Exchange wrap the text and attachments of a message. Most other mail
/// programs cannot open it, so people do not know what it holds.
/// </summary>
internal static class TnefReader
{
    private const uint Mark = 0x223E9F78;
    private const int MostText = 2 * 1024 * 1024;
    private const int MostAttachments = 200;

    private const uint Subject = 0x00018004;
    private const uint Body = 0x0002800C;
    private const uint MessageProperties = 0x00069003;
    private const uint AttachmentStart = 0x00069002;
    private const uint AttachmentTitle = 0x00018010;
    private const uint AttachmentData = 0x0006800F;
    private const uint AttachmentProperties = 0x00069005;

    public static bool IsMatch(ReadOnlySpan<byte> data) => data.Length > 6 && BinaryPrimitives.ReadUInt32LittleEndian(data) == Mark;

    public static OutlookMessage Read(ReadOnlySpan<byte> data)
    {
        var headers = new StringBuilder();
        var (body, html) = (string.Empty, string.Empty);
        var attachments = new List<(string Name, byte[] Content)>();
        var isCut = false;
        for (var at = 6; at < data.Length;)
        {
            // Each part says what it is and how long, and ends with a checksum.
            if (at + 9 > data.Length)
            {
                isCut = true;
                break;
            }

            var kind = BinaryPrimitives.ReadUInt32LittleEndian(data[(at + 1)..]);
            var length = BinaryPrimitives.ReadInt32LittleEndian(data[(at + 5)..]);
            at += 9;
            if (length < 0 || length > data.Length - at)
            {
                isCut = true;
                length = data.Length - at;
            }

            var part = data.Slice(at, length);
            at += length + 2;
            switch (kind)
            {
                case Subject: headers.Append("Subject: ").Append(Text(part)).Append('\n'); break;
                case Body: body = Text(part); break;
                case MessageProperties:
                    var message = Properties(part);
                    foreach (var (label, id) in new[] { ("Subject", 0x0037), ("From", 0x0C1A), ("To", 0x0E04), ("Cc", 0x0E03) })
                    {
                        if (message.GetValueOrDefault(id) is { Length: > 0 } value) headers.Append(label).Append(": ").Append(Text(value)).Append('\n');
                    }

                    if (message.GetValueOrDefault(0x007D) is { } original) headers.Append(Text(original)).Append('\n');
                    if (message.GetValueOrDefault(0x1000) is { Length: > 0 } plain) body = Text(plain);
                    if (body.Length == 0 && message.GetValueOrDefault(0x1009) is { Length: > 0 } rich) body = RtfReader.Read(Encoding.Latin1.GetString(OutlookMessageReader.Decompress(rich)), MostText);
                    if (message.GetValueOrDefault(0x1013) is { Length: > 0 } page) html = Encoding.UTF8.GetString(page);
                    break;
                case AttachmentStart when attachments.Count >= MostAttachments:
                    return new OutlookMessage(headers.ToString(), body, html, attachments, Cut: true);
                case AttachmentStart: attachments.Add((string.Empty, [])); break;
                case AttachmentTitle when attachments.Count > 0 && attachments[^1].Name.Length == 0: attachments[^1] = attachments[^1] with { Name = Text(part) }; break;
                case AttachmentData when attachments.Count > 0: attachments[^1] = attachments[^1] with { Content = part.ToArray() }; break;
                case AttachmentProperties when attachments.Count > 0:
                    var attachment = Properties(part);
                    if ((attachment.GetValueOrDefault(0x3707) ?? attachment.GetValueOrDefault(0x3001)) is { Length: > 0 } name) attachments[^1] = attachments[^1] with { Name = Text(name) };

                    // A message in a message is wrapped the same way, after sixteen bytes that say what it is.
                    if (attachment.GetValueOrDefault(0x3701) is { } held) attachments[^1] = attachments[^1] with { Content = held.Length > 16 && IsMatch(held.AsSpan(16)) ? held[16..] : held };
                    break;
            }
        }

        return new OutlookMessage(headers.ToString(), body, html, [.. attachments.Where(static a => a.Content.Length > 0).Select(static a => a.Name.Length > 0 ? a : ("attachment", a.Content))], isCut);
    }

    /// <summary>The properties of a message or attachment by number, each with its first value. Text is kept as UTF-8.</summary>
    private static Dictionary<int, byte[]> Properties(ReadOnlySpan<byte> data)
    {
        const int Named = 0x8000;
        const int Many = 0x1000;
        var found = new Dictionary<int, byte[]>();
        var at = 4;
        while (at + 4 <= data.Length)
        {
            int type = BinaryPrimitives.ReadUInt16LittleEndian(data[at..]), id = BinaryPrimitives.ReadUInt16LittleEndian(data[(at + 2)..]);
            at += 4;
            if (id >= Named)
            {
                // Its real name follows, as a number or as text.
                if (at + 24 > data.Length) break;
                var isText = BinaryPrimitives.ReadInt32LittleEndian(data[(at + 16)..]) == 1;
                var length = BinaryPrimitives.ReadInt32LittleEndian(data[(at + 20)..]);
                at += 24;
                if (isText && !Skip(data, ref at, length)) break;
            }

            var single = type & ~Many;
            var fixedLength = single switch { 0x02 or 0x03 or 0x04 or 0x0A or 0x0B => 4, 0x05 or 0x06 or 0x07 or 0x14 or 0x40 => 8, 0x48 => 16, _ => 0 };
            var hasCount = (type & Many) != 0 || fixedLength == 0;
            var count = 1;
            if (hasCount)
            {
                if (at + 4 > data.Length) break;
                count = BinaryPrimitives.ReadInt32LittleEndian(data[at..]);
                at += 4;
            }

            for (var i = 0; i < count; i++)
            {
                var length = fixedLength;
                if (length == 0)
                {
                    if (at + 4 > data.Length) return found;
                    length = BinaryPrimitives.ReadInt32LittleEndian(data[at..]);
                    at += 4;
                }

                var from = at;
                if (!Skip(data, ref at, length)) return found;
                if (i > 0 || single is not (0x0D or 0x1E or 0x1F or 0x102)) continue;
                var value = data.Slice(from, length);
                found.TryAdd(id, single == 0x1F ? Encoding.UTF8.GetBytes(Encoding.Unicode.GetString(value)) : single == 0x1E ? Encoding.UTF8.GetBytes(Windows1252.GetString(value.ToArray())) : value.ToArray());
            }
        }

        return found;
    }

    /// <summary>Goes past a value, which takes up a multiple of four bytes.</summary>
    private static bool Skip(ReadOnlySpan<byte> data, ref int at, int length)
    {
        if (length < 0 || length > data.Length - at) return false;
        at = Math.Min(data.Length, at + ((length + 3) & ~3));
        return true;
    }

    private static string Text(ReadOnlySpan<byte> value)
    {
        var end = value.IndexOf((byte)0);
        return Encoding.UTF8.GetString(end < 0 ? value : value[..end]).Trim();
    }
}
