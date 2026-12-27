using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads a section of a OneNote notebook, from [MS-ONESTORE] and [MS-ONE]. OneNote on a computer and Microsoft 365
/// pack a section in different ways, and both keep each piece of text whole, in a set of properties with its
/// length in front. So Riffle looks for those sets wherever they are. That also finds text from earlier versions of
/// a page, which anyone who has the file can recover.
/// </summary>
internal sealed class OneNoteReader
{
    private const int MostProperties = 60;
    private const int DeepestList = 12;
    private const int MostNodes = 1_000_000;

    private static readonly Guid Section = new("7B5C52E4-D88C-4DA7-AEB1-5378D02996D3");
    private static readonly Guid Contents = new("43FF2FA1-EFD9-4C76-9EE2-10EA5722765F");

    private readonly byte[] _data;
    private readonly int _limit;

    /// <summary>Where the parts of each page are kept. Empty for a section from Microsoft 365, which has no such list.</summary>
    private readonly List<(long Start, long End, int Page)> _parts = [];
    private readonly Dictionary<Guid, (long Start, long Length)> _files = [];
    private readonly List<(Guid Id, string Ending)> _attached = [];
    private readonly HashSet<long> _seen = [];
    private readonly List<string> _pages = [];
    private string? _section;
    private int _nodes;
    private bool _isLocked;

    private OneNoteReader(byte[] data, int limit)
    {
        _data = data;
        _limit = limit;
    }

    /// <summary>What was found: the text of each page, and the files attached to them.</summary>
    /// <param name="Pages">A page with no title has none, and so does text that could not be matched to a page.</param>
    /// <param name="NotFound">How many attached files are named and could not be found.</param>
    public sealed record Notebook(List<(string? Title, string Text)> Pages, List<(string Name, byte[] Content)> Attachments, bool IsLocked, bool Cut, int NotFound);

    public static bool IsMatch(ReadOnlySpan<byte> start) => start.Length >= 1024 && (new Guid(start[..16]) == Section || new Guid(start[..16]) == Contents);

    /// <summary>True for the list of sections that each notebook has, which holds nothing but their names.</summary>
    public static bool IsContents(ReadOnlySpan<byte> start) => new Guid(start[..16]) == Contents;

    public static Notebook Read(byte[] data, int limit) => new OneNoteReader(data, limit).Read();

    private Notebook Read()
    {
        try
        {
            ReadList(BinaryPrimitives.ReadInt64LittleEndian(_data.AsSpan(172)), BinaryPrimitives.ReadUInt32LittleEndian(_data.AsSpan(180)), 0, 0);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException or OverflowException)
        {
            // The text can still be found. It only loses the names of its pages.
        }

        _parts.Sort();
        var pages = new SortedDictionary<int, (string? Title, StringBuilder Text, HashSet<string> Seen)>();
        var names = new List<string>();
        var length = 0;
        var cut = false;
        for (var at = 0; at + 6 <= _data.Length;)
        {
            var next = ReadProperties(at, (property, value) =>
            {
                var page = PageAt(at);
                if (!pages.TryGetValue(page, out var found)) found = (null, new StringBuilder(), new HashSet<string>(StringComparer.Ordinal));
                var text = (property == TextInWindows1252 ? Windows1252.GetString(value.ToArray()) : Encoding.Unicode.GetString(value)).TrimEnd('\0').Trim();
                if (text.Length > 0 && property == Title) found.Title = text;
                if (text.Length > 0 && property == FileName && !names.Contains(text)) names.Add(text);

                // The same text is kept again in each version of a page.
                if (text.Length > 0 && found.Seen.Add(text))
                {
                    if (length < _limit) found.Text.Append(text).Append('\n');
                    else cut = true;
                    length += text.Length + 1;
                }

                pages[page] = found;
            });
            at = next > at ? next : at + 1;
        }

        var attachments = new List<(string, byte[])>();
        var endings = new List<string>();
        foreach (var (id, ending) in _attached.Distinct())
        {
            if (!_files.TryGetValue(id, out var place)) continue;
            endings.Add(ending);
            var alike = names.Where(n => Path.GetExtension(n).Equals(ending, StringComparison.OrdinalIgnoreCase)).ToList();
            attachments.Add((alike.Count == 1 ? alike[0] : $"Attached file {attachments.Count + 1}{ending}", _data.AsSpan((int)place.Start, (int)place.Length).ToArray()));
        }

        return new Notebook(
            pages.Where(static p => p.Value.Text.Length > 0).Select(p => (p.Key > 0 && _pages[p.Key - 1] != _section ? p.Value.Title : null, p.Value.Text.ToString())).ToList(),
            attachments,
            _isLocked,
            cut,
            names.GroupBy(static n => Path.GetExtension(n), StringComparer.OrdinalIgnoreCase).Sum(n => Math.Max(0, n.Count() - endings.Count(e => e.Equals(n.Key, StringComparison.OrdinalIgnoreCase)))));
    }

    // ─── Text ────────────────────────────────────────────────────────────────

    private const int TextInWindows1252 = 0x3498;
    private const int Title = 0x1CF3;
    private const int FileName = 0x1D9C;

    /// <summary>The text of a paragraph in both forms, titles, file names, links, what a picture is said to show, and the names of sections.</summary>
    private static bool IsText(int property) => property is 0x1C22 or TextInWindows1252 or Title or FileName or 0x1D3C or 0x1D9D or 0x1DD7 or 0x1E20 or 0x1E58 or 0x1D6B;

    /// <summary>
    /// Reads a set of properties, if there is one here: a count, that many numbers which each say what a property is
    /// and how it is stored, and then the values. Gives where it ends, or 0 when there is none or it has no text.
    /// </summary>
    private int ReadProperties(int at, Action<int, ReadOnlySpan<byte>> found)
    {
        var data = _data.AsSpan();
        int count = BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);
        if (count is 0 or > MostProperties || at + 2 + (count * 4) > data.Length) return 0;
        var hasText = false;
        for (var i = 0; i < count; i++)
        {
            var property = BinaryPrimitives.ReadUInt32LittleEndian(data[(at + 2 + (i * 4))..]);
            if ((property & 0xFFFF) is < 0x1C00 or > 0x3500 || ((property >> 16) & 0x3FF) != 0 || Kind(property) is 0 or > 0x11) return 0;
            hasText |= Kind(property) == 7 && IsText((int)property & 0xFFFF);
        }

        if (!hasText) return 0;
        var texts = new List<(int Property, int Start, int Length)>();
        long value = at + 2 + (count * 4);
        for (var i = 0; i < count; i++)
        {
            var property = BinaryPrimitives.ReadUInt32LittleEndian(data[(at + 2 + (i * 4))..]);
            if (Kind(property) is 0x10 or 0x11) break; // A set inside this one, which is found next.
            long size = Kind(property) switch { 3 => 1, 4 => 2, 5 or 9 or 0xB or 0xD => 4, 6 => 8, _ => 0 };
            if (Kind(property) == 7)
            {
                if (value + 4 > data.Length) return 0;
                size = BinaryPrimitives.ReadUInt32LittleEndian(data[(int)value..]);
                value += 4;
                if (value + size <= data.Length && IsText((int)property & 0xFFFF)) texts.Add(((int)property & 0xFFFF, (int)value, (int)size));
            }

            // The whole set has to fit before any of it is believed.
            value += size;
            if (value > data.Length) return 0;
        }

        foreach (var (property, start, length) in texts) found(property, data.Slice(start, length));
        return (int)value;

        static int Kind(uint property) => (int)(property >> 26) & 0x1F;
    }

    private int PageAt(int at)
    {
        var (low, high) = (0, _parts.Count - 1);
        while (low <= high)
        {
            var middle = (low + high) / 2;
            if (at < _parts[middle].Start) high = middle - 1;
            else if (at >= _parts[middle].End) low = middle + 1;
            else return _parts[middle].Page;
        }

        return 0;
    }

    // ─── Lists ───────────────────────────────────────────────────────────────

    /// <summary>
    /// Follows the lists that hold a section together, to learn which page each part belongs to and where the
    /// attached files are.
    /// </summary>
    private void ReadList(long at, long length, int page, int depth)
    {
        while (at > 0 && length >= 36 && at + length <= _data.Length)
        {
            if (depth > DeepestList || !_seen.Add(at)) return;
            var fragment = _data.AsSpan((int)at, (int)length);
            if (BinaryPrimitives.ReadUInt64LittleEndian(fragment) != 0xA4567AB1F5F7F4C4) return;
            for (var i = 16; i + 4 <= fragment.Length - 20;)
            {
                var header = BinaryPrimitives.ReadUInt32LittleEndian(fragment[i..]);
                var (id, size) = ((int)header & 0x3FF, (int)(header >> 10) & 0x1FFF);
                if (id is 0 or 0xFF || size < 4 || i + size > fragment.Length || ++_nodes > MostNodes) break;
                ReadNode(id, header, fragment.Slice(i + 4, size - 4), page, depth);
                i += size;
            }

            // A long list goes on somewhere else.
            var next = fragment[^20..];
            (at, length) = (BinaryPrimitives.ReadInt64LittleEndian(next), BinaryPrimitives.ReadUInt32LittleEndian(next[8..]));
        }
    }

    private void ReadNode(int id, uint header, ReadOnlySpan<byte> node, int page, int depth)
    {
        var refersTo = (int)(header >> 27) & 0xF; // Nothing, a part of the file, or another list.
        switch (id)
        {
            case 0x04:
                _section = Convert.ToHexString(node);
                return;
            case 0x7C:
                _isLocked = true;
                return;
            case 0x72 or 0x73:
                var texts = node[(id == 0x72 ? 9 : 12)..];
                var reference = Text(ref texts);
                if (reference.StartsWith("<ifndf>", StringComparison.Ordinal) && Guid.TryParse(reference["<ifndf>".Length..], out var file)) _attached.Add((file, Text(ref texts)));
                return;
        }

        if (refersTo is not (1 or 2)) return;
        var (start, length) = Reference(header, ref node);
        if (start <= 0 || length <= 0 || start + length > _data.Length) return;
        if (refersTo == 2)
        {
            // Each page has a list of its own, and so does the section, which keeps a copy of the titles.
            if (id == 0x08) _pages.Add(Convert.ToHexString(node));
            ReadList(start, length, id == 0x08 ? _pages.Count : page, depth + 1);
            return;
        }

        if (id == 0x94 && node.Length >= 16 && length > 52)
        {
            // An attached file has 36 bytes in front that say how long it is.
            var held = BinaryPrimitives.ReadInt64LittleEndian(_data.AsSpan((int)start + 16));
            if (held > 0 && held <= length - 36) _files[new Guid(node[..16])] = (start + 36, held);
            return;
        }

        if (page > 0) _parts.Add((start, start + length, page));
    }

    /// <summary>A place in the file and a length, each stored in one of four ways to save room.</summary>
    private static (long Start, long Length) Reference(uint header, ref ReadOnlySpan<byte> node)
    {
        var start = Take((int)(header >> 23) & 3, isPlace: true, ref node);
        return (start, Take((int)(header >> 25) & 3, isPlace: false, ref node));

        static long Take(int form, bool isPlace, ref ReadOnlySpan<byte> node)
        {
            var (width, times) = (isPlace, form) switch { (true, 0) or (false, 1) => (8, 1), (true, 1) or (false, 0) => (4, 1), (true, 2) or (false, 3) => (2, 8), (true, _) => (4, 8), _ => (1, 8) };
            var value = width switch { 8 => BinaryPrimitives.ReadInt64LittleEndian(node), 4 => BinaryPrimitives.ReadUInt32LittleEndian(node), 2 => BinaryPrimitives.ReadUInt16LittleEndian(node), _ => node[0] };
            node = node[width..];
            return value * times;
        }
    }

    private static string Text(ref ReadOnlySpan<byte> node)
    {
        var length = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(node) * 2);
        var text = Encoding.Unicode.GetString(node.Slice(4, length));
        node = node[(4 + length)..];
        return text;
    }
}
