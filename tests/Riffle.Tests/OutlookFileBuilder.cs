using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;

namespace Riffle.Tests;

/// <summary>The three versions of the format: Outlook 97 to 2002, Outlook 2003 and later, and the mailbox copies of Outlook 2013 and later.</summary>
public enum OutlookVersion
{
    Outlook97 = 15,
    Outlook2003 = 23,
    Outlook2013 = 36,
}

internal sealed record OutlookItem((int Property, object Value)[] Properties, params (string Name, object Content)[] Attachments);

/// <summary>
/// Writes an Outlook data file from [MS-PST], with made-up people in it. It splits lists and values into more
/// blocks than Outlook would, so that a small file has every kind of list in it.
/// </summary>
internal sealed class OutlookFileBuilder(OutlookVersion version, int encoding = 1)
{
    public const int Subject = 0x0037, Headers = 0x007D, Sender = 0x0C1A, To = 0x0E04, Received = 0x0E06, Body = 0x1000, Rtf = 0x1009, Html = 0x1013;
    public const int FirstName = 0x3A06, LastName = 0x3A11, Mobile = 0x3A1C, HomeAddress = 0x3A5D;

    private const uint Root = 0x122;
    private const int MostInHeap = 2_000;
    private const int BlocksInList = 6;
    private const int NodesInList = 4;

    private readonly SortedDictionary<long, byte[]> _blocks = [];
    private readonly SortedDictionary<uint, (long Data, long Sub, uint Parent)> _nodes = [];
    private long _nextBlock = 4;
    private uint _nextNode = 0x400;

    private bool IsWide => version != OutlookVersion.Outlook97;

    private int NumberWidth => IsWide ? 8 : 4;

    private int BlockSize => version == OutlookVersion.Outlook2013 ? 65_512 : IsWide ? 8_176 : 8_180;

    public uint AddFolder(string name, uint parent = 0)
    {
        if (_nodes.Count == 0) Add(Root, new OutlookItem([(0x3001, "Root")]), Root);
        return Add(NextNode(0x02), new OutlookItem([(0x3001, name)]), parent == 0 ? Root : parent);
    }

    public uint AddMessage(uint folder, OutlookItem message) => Add(NextNode(0x04), message, folder);

    /// <summary>Where the text of a message is kept in the file, so that a test can damage it.</summary>
    public int PlaceOf(uint node) => _places[_nodes[node].Data];

    private readonly Dictionary<long, int> _places = [];

    private uint NextNode(uint type) => (_nextNode++ << 5) | type;

    private uint Add(uint node, OutlookItem item, uint parent)
    {
        var (data, sub) = Write(item);
        _nodes[node] = (data, sub, parent);
        return node;
    }

    // ─── Properties ──────────────────────────────────────────────────────────

    private (long Data, long Sub) Write(OutlookItem item)
    {
        var inside = new SortedDictionary<uint, (long Data, long Sub)>();
        var heap = new List<List<byte[]>> { new() { Array.Empty<byte>() } };
        var records = new List<byte[]>();
        foreach (var (property, value) in item.Properties.OrderBy(static p => p.Property))
        {
            var (type, place) = value switch
            {
                string text => IsWide ? (0x001F, Keep(Encoding.Unicode.GetBytes(text))) : (0x001E, Keep(Encoding.Latin1.GetBytes(text))),
                DateTime time => (0x0040, Keep(BitConverter.GetBytes(time.ToFileTimeUtc()))),
                OutlookItem message => (0x000D, Keep(Number(KeepInside(0x04, Write(message)), 4).Concat(new byte[4]).ToArray())),
                _ => (0x0102, Keep((byte[])value)),
            };
            records.Add([.. Number(property, 2), .. Number(type, 2), .. Number(place, 4)]);
        }

        foreach (var (name, content) in item.Attachments) KeepInside(0x05, Write(new OutlookItem([(0x3701, content), (0x3707, name)])));

        // The records are in order, and a list of them says where each part starts.
        var levels = 0;
        while (records.Count > 6)
        {
            records = records.Chunk(6).Select(part => (byte[])[.. part[0][..2], .. Number(Keep(part.SelectMany(static r => r).ToArray()), 4)]).ToList();
            levels++;
        }

        heap[0][0] = [0xB5, 2, 6, (byte)levels, .. Number(Keep(records.SelectMany(static r => r).ToArray()), 4)];
        return (WriteValue(heap.Select(WriteHeap).ToList()), WriteInside(inside.Select(static n => (n.Key, n.Value.Data, n.Value.Sub)).ToList()));

        uint KeepInside(uint type, (long, long) place)
        {
            var node = (uint)((0x40 + inside.Count) << 5) | type;
            inside[node] = place;
            return node;
        }

        uint Keep(byte[] value)
        {
            if (value.Length == 0) return 0;
            if (value.Length > MostInHeap) return KeepInside(0x1F, (WriteValue(value.Chunk(BlockSize).ToList()), 0));
            if (heap[^1].Sum(static v => v.Length) + value.Length > MostInHeap) heap.Add([]);
            heap[^1].Add(value);
            return (uint)((heap.Count - 1) << (version == OutlookVersion.Outlook2013 ? 19 : 16)) | (uint)(heap[^1].Count << 5);
        }
    }

    private static byte[] WriteHeap(List<byte[]> values, int number)
    {
        var start = number == 0 ? 12 : 2;
        var map = start + values.Sum(static v => v.Length);
        map += map & 1;
        var block = new byte[map + 4 + ((values.Count + 1) * 2)];
        BinaryPrimitives.WriteUInt16LittleEndian(block, (ushort)map);
        if (number == 0) ((byte[])[0xEC, 0xBC, 1 << 5]).CopyTo(block, 2);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(map), (ushort)values.Count);
        for (var i = 0; i <= values.Count; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(map + 4 + (i * 2)), (ushort)start);
            if (i == values.Count) break;
            values[i].CopyTo(block, start);
            start += values[i].Length;
        }

        return block;
    }

    // ─── Blocks ──────────────────────────────────────────────────────────────

    private long WriteBlock(byte[] data, bool isList = false)
    {
        var id = _nextBlock | (isList ? 2L : 0L);
        _nextBlock += 4;
        _blocks[id] = data;
        return id;
    }

    /// <summary>One block, or a list of blocks, or a list of lists.</summary>
    private long WriteValue(List<byte[]> parts)
    {
        var blocks = parts.Select(p => WriteBlock(p)).ToList();
        for (var level = 1; blocks.Count > 1; level++)
        {
            Assert(level <= 2);
            blocks = blocks.Chunk(level == 1 && blocks.Count > BlocksInList ? Math.Max(BlocksInList, (blocks.Count / 200) + 1) : int.MaxValue)
                .Select(some => WriteBlock([1, (byte)level, .. Number(some.Length, 2), .. new byte[4], .. some.SelectMany(b => Number(b, NumberWidth))], isList: true)).ToList();
        }

        return blocks[0];

        static void Assert(bool holds) => Xunit.Assert.True(holds, "The value is too long for the builder.");
    }

    private long WriteInside(List<(uint Node, long Data, long Sub)> nodes)
    {
        if (nodes.Count == 0) return 0;
        var padding = new byte[IsWide ? 4 : 0];
        var lists = nodes.Chunk(NodesInList)
            .Select(some => (First: some[0].Node, Block: WriteBlock([2, 0, .. Number(some.Length, 2), .. padding, .. some.SelectMany(n => (byte[])[.. Number(n.Node, NumberWidth), .. Number(n.Data, NumberWidth), .. Number(n.Sub, NumberWidth)])], isList: true)))
            .ToList();
        return lists.Count == 1
            ? lists[0].Block
            : WriteBlock([2, 1, .. Number(lists.Count, 2), .. padding, .. lists.SelectMany(l => (byte[])[.. Number(l.First, NumberWidth), .. Number(l.Block, NumberWidth)])], isList: true);
    }

    // ─── The file ────────────────────────────────────────────────────────────

    /// <param name="size">How large to make the file, if that is more than what is in it.</param>
    public byte[] Build(int size = 0)
    {
        using var file = new MemoryStream();
        file.SetLength(1024);
        file.Position = 1024;
        var places = new List<(long, byte[])>();
        foreach (var (id, plain) in _blocks)
        {
            var data = (id & 2) == 0 && encoding is 1 or 2 ? Encode(plain, (uint)id) : plain;
            if (version == OutlookVersion.Outlook2013 && Compress(data) is { } packed && packed.Length < data.Length) data = packed;
            _places[id] = (int)file.Position;
            byte[] sizes = version == OutlookVersion.Outlook2013 ? [.. Number(data.Length, 2), .. Number(plain.Length, 2)] : Number(data.Length, 2);
            places.Add((id, [.. Number(id, NumberWidth), .. Number(file.Position, NumberWidth), .. sizes, .. Number(2, 2), .. new byte[version == OutlookVersion.Outlook2003 ? 4 : version == OutlookVersion.Outlook2013 ? 2 : 0]]));
            file.Write(data);
            Align(16);
        }

        var nodes = WriteTree(0x81, _nodes.Select(n => ((long)n.Key, (byte[])[.. Number(n.Key, NumberWidth), .. Number(n.Value.Data, NumberWidth), .. Number(n.Value.Sub, NumberWidth), .. Number(n.Value.Parent, NumberWidth)])).ToList());
        var blocks = WriteTree(0x80, places);
        file.SetLength(Math.Max(size, file.Length));

        var written = file.ToArray();
        "!BDN"u8.CopyTo(written);
        "SM"u8.CopyTo(written.AsSpan(8));
        written[10] = (byte)version;
        written[12] = 19;
        Number(_blocks.Count, 4).CopyTo(written, IsWide ? 40 : 32); // Goes up each time that Outlook saves the file.
        Number(written.Length, NumberWidth).CopyTo(written, IsWide ? 184 : 168);
        Number(nodes, NumberWidth).CopyTo(written, IsWide ? 224 : 188);
        Number(blocks, NumberWidth).CopyTo(written, IsWide ? 240 : 196);
        written[IsWide ? 512 : 460] = 0x80;
        written[IsWide ? 513 : 461] = (byte)encoding;
        return written;

        void Align(int to) => file.Position = (file.Position + to - 1) / to * to;

        long WriteTree(byte kind, List<(long Key, byte[] Entry)> entries)
        {
            for (var level = 0; ; level++)
            {
                var (pageSize, room, trailer) = version switch
                {
                    OutlookVersion.Outlook97 => (512, 496, 500),
                    OutlookVersion.Outlook2003 => (512, 488, 496),
                    _ => (4096, 4056, 4072),
                };
                var width = entries[0].Entry.Length;
                var pages = new List<(long, byte[])>();
                foreach (var some in entries.Chunk(room / width))
                {
                    Align(pageSize);
                    var page = new byte[pageSize];
                    for (var i = 0; i < some.Length; i++) some[i].Entry.CopyTo(page, i * width);
                    byte[] counts = version == OutlookVersion.Outlook2013
                        ? [.. Number(some.Length, 2), .. Number(room / width, 2), (byte)width, (byte)level]
                        : [(byte)some.Length, (byte)(room / width), (byte)width, (byte)level];
                    counts.CopyTo(page, room);
                    page[trailer] = page[trailer + 1] = kind;
                    pages.Add((some[0].Key, [.. Number(some[0].Key, NumberWidth), .. new byte[NumberWidth], .. Number(file.Position, NumberWidth)]));
                    file.Write(page);
                }

                if (pages.Count == 1) return file.Position - pageSize;
                entries = pages;
            }
        }
    }

    private static byte[] Compress(byte[] data)
    {
        using var packed = new MemoryStream();
        using (var stream = new ZLibStream(packed, CompressionLevel.Fastest, leaveOpen: true)) stream.Write(data);
        return packed.ToArray();
    }

    private byte[] Encode(byte[] data, uint id)
    {
        if (encoding == 2) return OutlookStore.Decode(data, 2, id); // The same steps encode and decode.
        return data.Select(static b => Scrambled.Value[b]).ToArray();
    }

    private static readonly Lazy<byte[]> Scrambled = new(static () =>
    {
        var plain = OutlookStore.Decode(Enumerable.Range(0, 256).Select(static b => (byte)b).ToArray(), 1, 0);
        var scrambled = new byte[256];
        for (var i = 0; i < 256; i++) scrambled[plain[i]] = (byte)i;
        return scrambled;
    });

    private static byte[] Number(long value, int width) => BitConverter.GetBytes(value)[..width];
}
