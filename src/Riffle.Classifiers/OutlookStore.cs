using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>A message, a note, an appointment or a contact that is kept in an Outlook data file.</summary>
/// <param name="Folder">The folder it is in, such as "Inbox/Payroll".</param>
/// <param name="Attachments">The files attached to it, each with a way to read so many bytes of it.</param>
/// <param name="Cut">True when there was more in the message than was read.</param>
internal sealed record StoredMessage(
    string Folder, DateTime? Date, string Headers, string Body, string Html, string Contact, IReadOnlyList<(string Name, Func<int, byte[]> Read)> Attachments, bool Cut);

/// <summary>
/// Reads the messages in an Outlook data file: a .pst archive, or the .ost copy that Outlook keeps of a mailbox. It
/// follows the published format, [MS-PST]. The three versions differ in the width of their numbers and the size
/// of their pages. A password set in Outlook only makes Outlook ask for it, and hides nothing.
/// </summary>
internal sealed class OutlookStore
{
    /// <summary>As much of the file as says what it is. It changes every time that Outlook saves the file.</summary>
    public const int HeaderLength = 564;

    private const int Folder = 0x02;
    private const int NormalMessage = 0x04;
    private const int Attachment = 0x05;

    private const int LongestText = 4 * 1024 * 1024;
    private const int LargestHeap = 2 * 1024 * 1024;
    private const int MostAttachments = 50;
    private const int MostProperties = 20_000;
    private const int MostInside = 20_000;
    private const int DeepestTree = 12;
    private const int DeepestMessage = 4;
    private const int DeepestFolder = 32;

    /// <summary>Pages of the list of messages. A list with more is read here and there, all the way through.</summary>
    private const int MostListPages = 2_048;

    /// <summary>A file can be made to refer to the same blocks without end.</summary>
    private const int MostBlocks = 500_000;

    private const int PageBytesKept = 32 * 1024 * 1024;

    private readonly RangedFile _file;
    private readonly bool _isWide;
    private readonly bool _hasLargePages;
    private readonly int _encoding;
    private readonly long _nodes;
    private readonly long _blocks;
    private readonly Dictionary<long, ReadOnlyMemory<byte>> _pages = [];
    private readonly Dictionary<uint, string> _folders = [];
    private int _blocksRead;
    private bool _leftSome;

    private OutlookStore(RangedFile file)
    {
        _file = file;
        var header = file.Read(0, HeaderLength).Span;
        var version = BinaryPrimitives.ReadUInt16LittleEndian(header[10..]);
        _isWide = version is not (14 or 15);
        _hasLargePages = version == 36;
        _encoding = header[_isWide ? 513 : 461];
        if (Number(header[(_isWide ? 184 : 168)..]) > file.Length) throw new DataFileRows.UnreadableException("Only the start of the Outlook file could be read, and its messages cannot be found without the rest");
        if (_encoding is not (0 or 1 or 2)) throw new DataFileRows.UnreadableException("Windows has encrypted the Outlook file, so its messages were not read");
        _nodes = Number(header[(_isWide ? 224 : 188)..]);
        _blocks = Number(header[(_isWide ? 240 : 196)..]);
    }

    /// <summary>How many messages the file holds. This is worked out from a part of the list when the list is very long.</summary>
    public long Total { get; private set; }

    public bool IsTotalExact { get; private set; } = true;

    /// <summary>True when a part of the list of messages could not be read.</summary>
    public bool IsListDamaged { get; private set; }

    public static bool IsMatch(ReadOnlySpan<byte> start) => start.Length >= HeaderLength && start.StartsWith("!BDN"u8) && start[8] == 'S' && start[9] is (byte)'M' or (byte)'O';

    public static OutlookStore Open(RangedFile file) => new(file);

    /// <summary>Where messages are kept, in the order they were added.</summary>
    public List<Node> Messages()
    {
        var found = new List<Node>();
        var seen = new HashSet<long>();
        var pages = new List<long> { _nodes };
        var share = 1.0;
        for (var depth = 0; depth <= DeepestTree && pages.Count > 0; depth++)
        {
            var next = new List<long>();
            foreach (var at in pages.Where(seen.Add))
            {
                try
                {
                    var (page, count, width, level) = ReadPage(at);
                    for (var i = 0; i < count; i++)
                    {
                        var entry = page.Span.Slice(i * width, width);
                        if (level > 0) next.Add(Number(entry[(NumberWidth * 2)..]));
                        else if ((entry[0] & 0x1F) == NormalMessage) found.Add(ReadNode(entry));
                    }
                }
                catch (Exception ex) when (IsDamage(ex))
                {
                    if (depth == 0) throw;
                    IsListDamaged = true;
                }
            }

            if (next.Count > MostListPages)
            {
                var step = (double)next.Count / MostListPages;
                share *= step;
                next = Enumerable.Range(0, MostListPages).Select(i => next[(int)(i * step)]).ToList();
            }

            pages = next;
        }

        IsTotalExact = share == 1.0;
        Total = IsTotalExact ? found.Count : (long)Math.Round(found.Count * share / 100) * 100;
        return found;
    }

    /// <summary>True when a problem is with one part of the file, so that the rest is still worth reading.</summary>
    public static bool IsDamage(Exception problem) => problem is not (OutOfMemoryException or RangedFile.SpentException or RangedFile.FetchException);

    public StoredMessage ReadMessage(Node node)
    {
        _leftSome = false;
        var text = (Headers: new StringBuilder(), Body: new StringBuilder(), Html: new StringBuilder());
        var attachments = new List<(string Name, Func<int, byte[]> Read)>();
        var item = AddMessage(node, 0, text, attachments);

        var contact = new List<string>();
        foreach (var (heading, property) in ContactFields)
        {
            if (item.Text(property) is { Length: > 0 } value) contact.Add($"{heading}: {value.ReplaceLineEndings(" ")}");
        }

        return new StoredMessage(
            FolderName(node.Parent), item.Time(0x0E06) ?? item.Time(0x0039) ?? item.Time(0x3007), text.Headers.ToString(), text.Body.ToString(), text.Html.ToString(),
            contact.Count > 1 ? string.Join(" ; ", contact) : string.Empty, attachments, _leftSome);
    }

    private Item AddMessage(Node node, int depth, (StringBuilder Headers, StringBuilder Body, StringBuilder Html) text, List<(string Name, Func<int, byte[]> Read)> attachments)
    {
        var inside = Inside(node.Sub);
        var item = new Item(this, node.Data, inside);

        // Outlook puts two characters in front of a subject to say where "RE: " ends.
        var subject = item.Text(0x0037);
        Line("Subject", subject.Length > 1 && subject[0] == '\u0001' ? subject[2..] : subject);
        Line("From", string.Join(' ', new[] { item.Text(0x0C1A), item.Text(0x5D01), item.Text(0x0C1F) }.Where(static v => v.Length > 0).Distinct()));
        Line("To", item.Text(0x0E04));
        Line("Cc", item.Text(0x0E03));

        // The original internet headers carry the protective marking.
        text.Headers.Append(item.Text(0x007D)).Append('\n');

        var body = item.Text(0x1000);
        if (body.Length == 0 && item.Bytes(0x1009, LongestText) is { Length: > 0 } rich)
        {
            body = RtfReader.Read(Encoding.Latin1.GetString(OutlookMessageReader.Decompress(rich.ToArray())), LongestText / 2);
        }

        text.Body.Append(body).Append('\n');
        text.Html.Append(item.Bytes(0x1013, LongestText) is { Length: > 0 } page ? MimeReader.Decode(page.ToArray(), null) : item.Text(0x1013));

        foreach (var attached in inside.Values.Where(static n => (n.Id & 0x1F) == Attachment))
        {
            if (attachments.Count >= MostAttachments || text.Body.Length + text.Html.Length > LongestText)
            {
                _leftSome = true;
                break;
            }

            try
            {
                var file = new Item(this, attached.Data, Inside(attached.Sub));
                if (file.Embedded(0x3701) is { } message)
                {
                    // A message attached to a message is kept as one, and not as a file.
                    if (depth < DeepestMessage) AddMessage(message, depth + 1, text, attachments);
                    else _leftSome = true;
                }
                else if (file.Holds(0x3701))
                {
                    var name = new[] { file.Text(0x3707), file.Text(0x3704), file.Text(0x3001) }.FirstOrDefault(static n => n.Length > 0) ?? "attachment.bin";
                    attachments.Add((name, most => file.Bytes(0x3701, most).ToArray()));
                }
            }
            catch (Exception ex) when (IsDamage(ex))
            {
                _leftSome = true;
            }
        }

        return item;

        void Line(string label, string value)
        {
            if (value.Length > 0) text.Headers.Append(label).Append(": ").Append(value).Append('\n');
        }
    }

    /// <summary>What a contact says about a person.</summary>
    private static readonly (string Heading, int Property)[] ContactFields =
    [
        ("First name", 0x3A06), ("Last name", 0x3A11), ("Mobile", 0x3A1C), ("Phone", 0x3A08), ("Home phone", 0x3A09), ("Address", 0x3A15), ("Home address", 0x3A5D), ("Date of birth", 0x3A42),
    ];

    /// <summary>Where a folder is, from the top. The folders that Outlook does not show are left out.</summary>
    private string FolderName(uint id)
    {
        if (_folders.TryGetValue(id, out var known)) return known;
        var names = new List<string>();
        try
        {
            for (var at = id; names.Count < DeepestFolder && (at & 0x1F) == Folder && FindEntry(_nodes, at, uint.MaxValue) is { Length: > 0 } entry;)
            {
                var folder = ReadNode(entry.Span);
                var name = new Item(this, folder.Data, Inside(folder.Sub)).Text(0x3001);
                if (folder.Parent == at || name == "IPM_SUBTREE" || name.StartsWith("Top of ", StringComparison.Ordinal)) break;
                names.Insert(0, name.Replace(':', ' ').Replace('/', ' ').ReplaceLineEndings(" "));
                at = folder.Parent;
            }
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            // The message is worth reading without the name of its folder.
        }

        return _folders[id] = string.Join('/', names.Where(static n => n.Length > 0));
    }

    /// <summary>One entry in the list of nodes: where its own data is, where the list of what is inside it is, and the folder it is in.</summary>
    internal readonly record struct Node(uint Id, long Data, long Sub, uint Parent);

    private Node ReadNode(ReadOnlySpan<byte> entry) =>
        new(BinaryPrimitives.ReadUInt32LittleEndian(entry), Number(entry[NumberWidth..]), Number(entry[(NumberWidth * 2)..]), BinaryPrimitives.ReadUInt32LittleEndian(entry[(NumberWidth * 3)..]));

    // ─── Pages ───────────────────────────────────────────────────────────────

    private int PageSize => _hasLargePages ? 4096 : 512;

    private int NumberWidth => _isWide ? 8 : 4;

    private long Number(ReadOnlySpan<byte> at) => _isWide ? BinaryPrimitives.ReadInt64LittleEndian(at) : BinaryPrimitives.ReadUInt32LittleEndian(at);

    /// <summary>The entries of a page: how many, how long each is, and whether they point to more pages.</summary>
    private (ReadOnlyMemory<byte> Page, int Count, int Width, int Level) ReadPage(long at)
    {
        if (!_pages.TryGetValue(at, out var page))
        {
            page = _file.Read(at, PageSize).ToArray();
            if (_pages.Count < PageBytesKept / PageSize) _pages[at] = page;
        }

        var span = page.Span;
        var (count, width, level, room, kind) = _hasLargePages
            ? (BinaryPrimitives.ReadUInt16LittleEndian(span[4056..]), span[4060], span[4061], 4056, 4072)
            : _isWide ? (span[488], span[490], span[491], 488, 496) : (span[496], span[498], span[499], 496, 500);

        // Every page says twice what it is. Without this check, a wrong place in the file could pass for an empty list.
        if (span[kind] is not (0x80 or 0x81) || span[kind + 1] != span[kind] || width < NumberWidth * 2 || count * width > room || level > DeepestTree) throw new InvalidDataException("A page of the Outlook file is damaged.");
        return (page, count, width, level);
    }

    /// <summary>Looks up a number in one of the two sorted lists. Empty when it is not there.</summary>
    private ReadOnlyMemory<byte> FindEntry(long at, long id, long mask)
    {
        for (var depth = 0; depth <= DeepestTree; depth++)
        {
            var (page, count, width, level) = ReadPage(at);
            if (count == 0) return default;
            var (low, high) = (0, count - 1);
            while (low < high)
            {
                var middle = (low + high + 1) / 2;
                if ((Number(page.Span[(middle * width)..]) & mask) <= id) low = middle;
                else high = middle - 1;
            }

            var entry = page.Slice(low * width, width);
            if (level == 0) return (Number(entry.Span) & mask) == id ? entry : default;
            at = Number(entry.Span[(NumberWidth * 2)..]);
        }

        return default;
    }

    // ─── Blocks ──────────────────────────────────────────────────────────────

    private ReadOnlyMemory<byte> ReadBlock(long id)
    {
        if (++_blocksRead > MostBlocks) throw new RangedFile.SpentException();
        var found = FindEntry(_blocks, id & ~1L, ~1L);
        if (found.IsEmpty) throw new InvalidDataException("A block of the Outlook file is missing.");
        var entry = found.Span;
        int size = BinaryPrimitives.ReadUInt16LittleEndian(entry[(NumberWidth * 2)..]);
        int whole = _hasLargePages ? BinaryPrimitives.ReadUInt16LittleEndian(entry[((NumberWidth * 2) + 2)..]) : size;
        var data = _file.Read(Number(entry[NumberWidth..]), size);
        if (whole > size) data = Unpack(data, whole);

        // Blocks that hold the file together are not encoded, and their numbers say so.
        return IsList(id) || _encoding == 0 ? data : Decode(data.Span, _encoding, (uint)id & ~1U);
    }

    private static bool IsList(long id) => (id & 2) != 0;

    private static byte[] Unpack(ReadOnlyMemory<byte> data, int length)
    {
        using var stream = new ZLibStream(ZipContainer.AsStream(data), CompressionMode.Decompress);
        var plain = new byte[length];
        stream.ReadExactly(plain);
        return plain;
    }

    /// <summary>The blocks that hold a value, in order. A long one is a list of blocks, or a list of such lists.</summary>
    private List<ReadOnlyMemory<byte>> ReadBlocks(long id, int most)
    {
        var blocks = new List<ReadOnlyMemory<byte>>();
        var length = 0;
        if (id != 0) Add(id, 0);
        return blocks;

        void Add(long block, int depth)
        {
            if (length >= most)
            {
                _leftSome = true;
                return;
            }

            var data = ReadBlock(block);
            if (!IsList(block))
            {
                blocks.Add(data);
                length += data.Length;
                return;
            }

            if (depth > 1 || data.Length < 8 || data.Span[0] != 1) throw new InvalidDataException("A list of blocks is damaged.");
            var count = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(data.Span[2..]), (data.Length - 8) / NumberWidth);
            for (var i = 0; i < count && length < most; i++) Add(Number(data.Span[(8 + (i * NumberWidth))..]), depth + 1);
            _leftSome |= length >= most;
        }
    }

    /// <summary>What is kept inside a message or an attachment: long values, attachments, and tables that Riffle does not need.</summary>
    private Dictionary<uint, Node> Inside(long id)
    {
        var found = new Dictionary<uint, Node>();
        if (id != 0) Add(id, 0);
        return found;

        void Add(long block, int depth)
        {
            var data = ReadBlock(block);
            if (depth > 1 || data.Length < 8 || data.Span[0] != 2) throw new InvalidDataException("The list of what is in a message is damaged.");
            var isIndex = data.Span[1] > 0;
            var start = _isWide ? 8 : 4;
            var width = NumberWidth * (isIndex ? 2 : 3);
            var count = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(data.Span[2..]), (data.Length - start) / width);
            for (var i = 0; i < count; i++)
            {
                if (found.Count >= MostInside) throw new InvalidDataException("The list of what is in a message is damaged.");
                var entry = data.Span.Slice(start + (i * width), width);
                if (isIndex) Add(Number(entry[NumberWidth..]), depth + 1);
                else if (BinaryPrimitives.ReadUInt32LittleEndian(entry) is var node) found[node] = new Node(node, Number(entry[NumberWidth..]), Number(entry[(NumberWidth * 2)..]), 0);
            }
        }
    }

    // ─── Properties ──────────────────────────────────────────────────────────

    /// <summary>The properties of one message, attachment or folder, looked up by number.</summary>
    private sealed class Item
    {
        private readonly OutlookStore _store;
        private readonly Dictionary<uint, Node> _inside;
        private readonly List<ReadOnlyMemory<byte>> _heap;
        private readonly Dictionary<int, (int Type, uint Value)> _properties = [];
        private int _records;

        public Item(OutlookStore store, long data, Dictionary<uint, Node> inside)
        {
            _store = store;
            _inside = inside;
            _heap = store.ReadBlocks(data, LargestHeap);
            if (_heap.Count == 0) return;
            var header = _heap[0].Span;
            var tree = header.Length >= 12 && header[2] == 0xEC && header[3] == 0xBC ? Heap(BinaryPrimitives.ReadUInt32LittleEndian(header[4..])).Span : default;
            if (tree.Length < 8 || tree[0] != 0xB5 || tree[1] != 2 || tree[2] != 6) throw new InvalidDataException("The properties of a message are damaged.");
            List(BinaryPrimitives.ReadUInt32LittleEndian(tree[4..]), tree[3]);
        }

        private void List(uint at, int level)
        {
            var records = Heap(at).Span;
            var width = level > 0 ? 6 : 8;
            for (var i = 0; i + width <= records.Length; i += width)
            {
                if (level > 8 || ++_records > MostProperties) throw new InvalidDataException("The properties of a message are damaged.");
                if (level > 0) List(BinaryPrimitives.ReadUInt32LittleEndian(records[(i + 2)..]), level - 1);
                else _properties[BinaryPrimitives.ReadUInt16LittleEndian(records[i..])] = (BinaryPrimitives.ReadUInt16LittleEndian(records[(i + 2)..]), BinaryPrimitives.ReadUInt32LittleEndian(records[(i + 4)..]));
            }
        }

        public bool Holds(int property) => _properties.TryGetValue(property, out var found) && found.Value != 0;

        public string Text(int property)
        {
            if (!_properties.TryGetValue(property, out var found)) return string.Empty;
            if (found.Type == 0x0040) return Time(property)?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty;
            if (found.Type is not (0x001F or 0x001E)) return string.Empty;
            var bytes = Value(found.Value, LongestText).Span;
            return (found.Type == 0x001F ? Encoding.Unicode.GetString(bytes) : MimeReader.Decode(bytes.ToArray(), null)).TrimEnd('\0').Trim(' ', '\r', '\n', '\t');
        }

        public DateTime? Time(int property) =>
            _properties.TryGetValue(property, out var found) && found.Type == 0x0040 && Value(found.Value, 8) is { Length: 8 } time &&
            BinaryPrimitives.ReadInt64LittleEndian(time.Span) is > 0 and < 2_650_000_000_000_000_000 and var ticks
                ? DateTime.FromFileTimeUtc(ticks)
                : null;

        public ReadOnlyMemory<byte> Bytes(int property, int most) => _properties.TryGetValue(property, out var found) && found.Type == 0x0102 ? Value(found.Value, most) : default;

        /// <summary>A message kept inside this one, if that is what the property holds.</summary>
        public Node? Embedded(int property) =>
            _properties.TryGetValue(property, out var found) && found.Type == 0x000D && Value(found.Value, 8) is { Length: >= 4 } place &&
            _inside.TryGetValue(BinaryPrimitives.ReadUInt32LittleEndian(place.Span), out var node) && (node.Id & 0x1F) == NormalMessage
                ? node
                : null;

        /// <summary>A value is in the heap when it is short, and in a node of its own when it is long.</summary>
        private ReadOnlyMemory<byte> Value(uint at, int most)
        {
            if ((at & 0x1F) == 0) return Heap(at) is var small && small.Length > most ? small[..most] : small;
            if (!_inside.TryGetValue(at, out var node)) return default;
            var blocks = _store.ReadBlocks(node.Data, most);
            var joined = new byte[Math.Min(most, blocks.Sum(static b => b.Length))];
            var filled = 0;
            foreach (var block in blocks)
            {
                var part = block[..Math.Min(block.Length, joined.Length - filled)];
                part.CopyTo(joined.AsMemory(filled));
                filled += part.Length;
            }

            return joined;
        }

        /// <summary>One allocation in the heap. Its number says which block it is in, and which one of those there.</summary>
        private ReadOnlyMemory<byte> Heap(uint at)
        {
            var (place, number) = _store._hasLargePages ? ((int)(at >> 19), (int)(at >> 5) & 0x3FFF) : ((int)(at >> 16), (int)(at >> 5) & 0x7FF);
            if (number == 0 || place >= _heap.Count) return default;
            var block = _heap[place];
            var map = BinaryPrimitives.ReadUInt16LittleEndian(block.Span);
            if (number > BinaryPrimitives.ReadUInt16LittleEndian(block.Span[map..])) return default;
            var starts = block.Span[(map + 4 + ((number - 1) * 2))..];
            return block[BinaryPrimitives.ReadUInt16LittleEndian(starts)..BinaryPrimitives.ReadUInt16LittleEndian(starts[2..])];
        }
    }

    // ─── Encoding ────────────────────────────────────────────────────────────

    /// <summary>Undoes the scrambling that Outlook gives every block. It has no key, so it keeps nothing secret.</summary>
    internal static byte[] Decode(ReadOnlySpan<byte> data, int method, uint id)
    {
        var plain = new byte[data.Length];
        if (method == 1)
        {
            for (var i = 0; i < data.Length; i++) plain[i] = Back[data[i]];
            return plain;
        }

        var key = (ushort)(id ^ (id >> 16));
        for (var i = 0; i < data.Length; i++)
        {
            var (low, high) = ((byte)key, (byte)(key >> 8));
            var b = First[(byte)(data[i] + low)];
            b = Second[(byte)(b + high)];
            plain[i] = (byte)(Back[(byte)(b - high)] - low);
            key++;
        }

        return plain;
    }

    private static ReadOnlySpan<byte> First =>
    [
        65, 54, 19, 98, 168, 33, 110, 187, 244, 22, 204, 4, 127, 100, 232, 93, 30, 242, 203, 42, 116, 197, 94, 53, 210, 149, 71, 158, 150, 45, 154, 136,
        76, 125, 132, 63, 219, 172, 49, 182, 72, 95, 246, 196, 216, 57, 139, 231, 35, 59, 56, 142, 200, 193, 223, 37, 177, 32, 165, 70, 96, 78, 156, 251,
        170, 211, 86, 81, 69, 124, 85, 0, 7, 201, 43, 157, 133, 155, 9, 160, 143, 173, 179, 15, 99, 171, 137, 75, 215, 167, 21, 90, 113, 102, 66, 191,
        38, 74, 107, 152, 250, 234, 119, 83, 178, 112, 5, 44, 253, 89, 58, 134, 126, 206, 6, 235, 130, 120, 87, 199, 141, 67, 175, 180, 28, 212, 91, 205,
        226, 233, 39, 79, 195, 8, 114, 128, 207, 176, 239, 245, 40, 109, 190, 48, 77, 52, 146, 213, 14, 60, 34, 50, 229, 228, 249, 159, 194, 209, 10, 129,
        18, 225, 238, 145, 131, 118, 227, 151, 230, 97, 138, 23, 121, 164, 183, 220, 144, 122, 92, 140, 2, 166, 202, 105, 222, 80, 26, 17, 147, 185, 82, 135,
        88, 252, 237, 29, 55, 73, 27, 106, 224, 41, 51, 153, 189, 108, 217, 148, 243, 64, 84, 111, 240, 198, 115, 184, 214, 62, 101, 24, 68, 31, 221, 103,
        16, 241, 12, 25, 236, 174, 3, 161, 20, 123, 169, 11, 255, 248, 163, 192, 162, 1, 247, 46, 188, 36, 104, 117, 13, 254, 186, 47, 181, 208, 218, 61,
    ];

    private static ReadOnlySpan<byte> Second =>
    [
        20, 83, 15, 86, 179, 200, 122, 156, 235, 101, 72, 23, 22, 21, 159, 2, 204, 84, 124, 131, 0, 13, 12, 11, 162, 98, 168, 118, 219, 217, 237, 199,
        197, 164, 220, 172, 133, 116, 214, 208, 167, 155, 174, 154, 150, 113, 102, 195, 99, 153, 184, 221, 115, 146, 142, 132, 125, 165, 94, 209, 93, 147, 177, 87,
        81, 80, 128, 137, 82, 148, 79, 78, 10, 107, 188, 141, 127, 110, 71, 70, 65, 64, 68, 1, 17, 203, 3, 63, 247, 244, 225, 169, 143, 60, 58, 249,
        251, 240, 25, 48, 130, 9, 46, 201, 157, 160, 134, 73, 238, 111, 77, 109, 196, 45, 129, 52, 37, 135, 27, 136, 170, 252, 6, 161, 18, 56, 253, 76,
        66, 114, 100, 19, 55, 36, 106, 117, 119, 67, 255, 230, 180, 75, 54, 92, 228, 216, 53, 61, 69, 185, 44, 236, 183, 49, 43, 41, 7, 104, 163, 14,
        105, 123, 24, 158, 33, 57, 190, 40, 26, 91, 120, 245, 35, 202, 42, 176, 175, 62, 254, 4, 140, 231, 229, 152, 50, 149, 211, 246, 74, 232, 166, 234,
        233, 243, 213, 47, 112, 32, 242, 31, 5, 103, 173, 85, 16, 206, 205, 227, 39, 59, 218, 186, 215, 194, 38, 212, 145, 29, 210, 28, 34, 51, 248, 250,
        241, 90, 239, 207, 144, 182, 139, 181, 189, 192, 191, 8, 151, 30, 108, 226, 97, 224, 198, 193, 89, 171, 187, 88, 222, 95, 223, 96, 121, 126, 178, 138,
    ];

    /// <summary>The first table the other way round.</summary>
    private static readonly byte[] Back = Reverse();

    private static byte[] Reverse()
    {
        var back = new byte[256];
        for (var i = 0; i < 256; i++) back[First[i]] = (byte)i;
        return back;
    }
}
