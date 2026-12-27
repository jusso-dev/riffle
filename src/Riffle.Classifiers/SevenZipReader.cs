using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads .7z archives. Files are packed one after another in blocks, and a header at the end, which is usually packed
/// as well, says what each is called and how long it is.
/// </summary>
internal static class SevenZipReader
{
    private const int MostItems = 100_000;

    private sealed record Coder(ulong Method, byte[] Settings);

    /// <summary>Files that are packed together.</summary>
    private sealed class Block
    {
        public List<Coder> Coders { get; } = [];

        /// <summary>How much each step of the packing gives, the last of which is the files.</summary>
        public List<long> Sizes { get; } = [];

        /// <summary>True when a step takes or gives more than one stream, as one for programs does.</summary>
        public bool IsBranched { get; set; }

        /// <summary>The steps in the order that undoes them. The last one gives the files.</summary>
        public List<int> Order { get; set; } = [];

        public bool HasChecksum { get; set; }

        public int Packed { get; set; } = 1;

        public List<long> Files { get; set; } = [];
    }

    public static bool IsMatch(ReadOnlySpan<byte> data) => data.Length >= 32 && data.StartsWith((ReadOnlySpan<byte>)[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);

    /// <summary>The files in an archive, in order.</summary>
    /// <param name="limit">How much to unpack in all.</param>
    /// <param name="problem">Told once for each reason why some files could not be read.</param>
    /// <returns>The name of each file, its contents, and whether they stop short. A file that could not be read has none.</returns>
    public static IEnumerable<(string Name, byte[]? Content, bool Cut)> Read(ReadOnlyMemory<byte> file, int limit, Action<string> problem)
    {
        var (starts, sizes, blocks, names) = ReadHeader(file, limit, problem);
        var (name, stream) = (0, 0);
        foreach (var block in blocks)
        {
            byte[]? content = null;
            var isSpent = limit <= 0;
            if (!isSpent && stream < starts.Count) content = Unpack(file, starts[stream], sizes[stream], block, limit, problem);
            stream += block.Packed;
            limit -= content?.Length ?? 0;

            long from = 0;
            foreach (var size in block.Files)
            {
                var title = name < names.Count ? names[name] : $"file {name + 1}";
                name++;
                if (content is null || from >= content.Length) yield return (title, null, true);
                else yield return (title, content[(int)from..(int)Math.Min(content.Length, from + size)], from + size > content.Length);
                from += size;
            }
        }
    }

    private static InvalidDataException Damaged() => new("The 7Z file is damaged, so not all of it was read");

    private static byte[]? Unpack(ReadOnlyMemory<byte> file, long start, long size, Block block, int limit, Action<string> problem)
    {
        if (start < 0 || start >= file.Length) return null;
        if (block.IsBranched)
        {
            problem("Files in it are packed in a way that Riffle does not know, so they were not read");
            return null;
        }

        var data = file[(int)start..(int)Math.Min(file.Length, start + size)];
        try
        {
            foreach (var step in block.Order)
            {
                var (method, settings) = block.Coders[step];
                var length = step < block.Sizes.Count ? block.Sizes[step] : long.MaxValue;
                var room = (int)Math.Min(limit, length);
                switch (method)
                {
                    case 0x00: break;
                    case 0x030101: data = LzmaDecoder.Lzma(data, settings, length, room, out _); break;
                    case 0x21: data = LzmaDecoder.Lzma2(data, room, out _, out _); break;
                    case 0x040202: data = Bzip2Reader.Unpack(data, room, out _); break;
                    case 0x040108: data = Deflate(data, room); break;
                    case 0x06F10701:
                        problem("Files in it need a password, so they were not read");
                        return null;
                    default:
                        problem("Files in it are packed in a way that Riffle does not know, so they were not read");
                        return null;
                }
            }

            return data.ToArray();
        }
        catch (InvalidDataException)
        {
            problem("Some of the files in it are damaged");
            return null;
        }
    }

    private static byte[] Deflate(ReadOnlyMemory<byte> data, int limit)
    {
        using var stream = new CappedStream(new System.IO.Compression.DeflateStream(ZipContainer.AsStream(data), System.IO.Compression.CompressionMode.Decompress), limit);
        using var output = new MemoryStream();
        stream.CopyTo(output);
        return output.ToArray();
    }

    // ─── The header ──────────────────────────────────────────────────────────

    private static (List<long> Starts, List<long> Sizes, List<Block> Blocks, List<string> Names) ReadHeader(ReadOnlyMemory<byte> file, int limit, Action<string> problem)
    {
        var start = file.Span;
        long at = 32 + BinaryPrimitives.ReadInt64LittleEndian(start[12..]), length = BinaryPrimitives.ReadInt64LittleEndian(start[20..]);

        // An archive that was never finished has files in it, but no list of them.
        if (length == 0) return file.Length <= 32 ? ([], [], [], []) : throw new InvalidDataException("The archive was not finished, so what is in it cannot be told");
        if (at < 32 || length < 0 || at > file.Length || length > file.Length - at) throw Damaged();
        var header = file.Slice((int)at, (int)length);
        for (var depth = 0; depth < 4; depth++)
        {
            var reader = new Reader(header);
            var kind = reader.Byte();
            if (kind == 0x01) return ReadFiles(reader);
            if (kind != 0x17) throw Damaged();

            // The header is packed like a file is.
            var (starts, sizes, blocks) = ReadStreams(reader);
            if (starts.Count == 0 || blocks.Count == 0) throw Damaged();
            if (Unpack(file, starts[0], sizes[0], blocks[0], limit, problem) is not { } unpacked) return ([], [], [], []);
            header = unpacked;
        }

        throw Damaged();
    }

    private static (List<long>, List<long>, List<Block>, List<string>) ReadFiles(Reader reader)
    {
        List<long> starts = [], sizes = [];
        List<Block> blocks = [];
        List<string> names = [];
        var kind = reader.Byte();
        if (kind == 0x02)
        {
            while (reader.Byte() != 0) reader.Skip(reader.Number());
            kind = reader.Byte();
        }

        if (kind == 0x03)
        {
            ReadStreams(reader);
            kind = reader.Byte();
        }

        if (kind == 0x04)
        {
            (starts, sizes, blocks) = ReadStreams(reader);
            kind = reader.Byte();
        }

        if (kind != 0x05) return (starts, sizes, blocks, names);
        var count = reader.Count(MostItems);
        bool[] isEmpty = [];
        while (reader.Byte() is var property and not 0)
        {
            var size = reader.Number();
            var end = reader.At + size;
            if (property == 0x0E) isEmpty = reader.Flags(count);
            else if (property == 0x11 && reader.Byte() == 0) names = reader.Names(count, end);
            reader.MoveTo(end);
        }

        // Folders and empty files have a name, but nothing packed.
        return (starts, sizes, blocks, [.. names.Where((_, i) => i >= isEmpty.Length || !isEmpty[i])]);
    }

    private static (List<long> Starts, List<long> Sizes, List<Block> Blocks) ReadStreams(Reader reader)
    {
        List<long> starts = [], sizes = [];
        List<Block> blocks = [];
        var kind = reader.Byte();
        if (kind == 0x06)
        {
            var start = 32 + reader.Number();
            var count = reader.Count(MostItems);
            while ((kind = reader.Byte()) != 0)
            {
                if (kind == 0x09) for (var i = 0; i < count; i++) sizes.Add(reader.Number());
                else if (kind == 0x0A) reader.Checksums(count);
                else throw Damaged();
            }

            foreach (var size in sizes)
            {
                starts.Add(start);
                start += size;
            }

            kind = reader.Byte();
        }

        if (kind == 0x07)
        {
            if (reader.Byte() != 0x0B) throw Damaged();
            var count = reader.Count(MostItems);
            if (reader.Byte() != 0) throw Damaged(); // The list is somewhere else, which no program does.
            for (var i = 0; i < count; i++) blocks.Add(ReadBlock(reader));
            while ((kind = reader.Byte()) != 0)
            {
                if (kind == 0x0C) foreach (var block in blocks) for (var i = 0; i < block.Coders.Count; i++) block.Sizes.Add(reader.Number());
                else if (kind == 0x0A) blocks.Zip(reader.Checksums(count)).ToList().ForEach(static b => b.First.HasChecksum = b.Second);
                else throw Damaged();
            }

            foreach (var block in blocks) block.Files = [block.Order.Count > 0 && block.Order[^1] < block.Sizes.Count ? block.Sizes[block.Order[^1]] : 0];
            kind = reader.Byte();
        }

        if (kind == 0x08)
        {
            var counts = blocks.ConvertAll(static _ => 1);
            var isDone = false;
            kind = reader.Byte();
            if (kind == 0x0D)
            {
                for (var i = 0; i < counts.Count; i++) counts[i] = reader.Count(MostItems);
                kind = reader.Byte();
            }

            if (kind == 0x09 || counts.Exists(static c => c != 1))
            {
                // The last file of each block takes what the others leave.
                for (var i = 0; i < blocks.Count; i++)
                {
                    var left = blocks[i].Files[0];
                    blocks[i].Files = [];
                    for (var f = 0; f + 1 < counts[i]; f++)
                    {
                        blocks[i].Files.Add(kind == 0x09 ? reader.Number() : 0);
                        left -= blocks[i].Files[^1];
                    }

                    if (left < 0) throw Damaged();
                    if (counts[i] > 0) blocks[i].Files.Add(left);
                }

                isDone = kind != 0x09;
            }
            else
            {
                isDone = true;
            }

            if (!isDone) kind = reader.Byte();
            while (kind != 0)
            {
                if (kind != 0x0A) throw Damaged();
                reader.Checksums(blocks.Where(static b => b.Files.Count != 1 || !b.HasChecksum).Sum(static b => b.Files.Count));
                kind = reader.Byte();
            }

            kind = reader.Byte();
        }

        return kind == 0 ? (starts, sizes, blocks) : throw Damaged();
    }

    private static Block ReadBlock(Reader reader)
    {
        var block = new Block();
        var count = reader.Count(32);
        var (inputs, outputs) = (0, 0);
        for (var i = 0; i < count; i++)
        {
            var flags = reader.Byte();
            ulong method = 0;
            for (var b = 0; b < (flags & 0x0F); b++) method = (method << 8) | reader.Byte();
            var (takes, gives) = (flags & 0x10) != 0 ? (reader.Count(32), reader.Count(32)) : (1, 1);
            block.IsBranched |= takes != 1 || gives != 1;
            block.Coders.Add(new Coder(method, (flags & 0x20) != 0 ? reader.Bytes(reader.Count(MostItems)) : []));
            inputs += takes;
            outputs += gives;
        }

        var links = new List<(int In, int Out)>();
        for (var i = 0; i < outputs - 1; i++) links.Add((reader.Count(64), reader.Count(64)));
        block.Packed = Math.Max(1, inputs - links.Count);
        if (block.Packed > 1) for (var i = 0; i < block.Packed; i++) reader.Number();
        if (block.IsBranched) return block;

        // The step that no other takes from gives the files. Each step before it is the one that it takes from.
        for (var step = Enumerable.Range(0, count).FirstOrDefault(o => !links.Exists(l => l.Out == o)); step < count && !block.Order.Contains(step);)
        {
            block.Order.Insert(0, step);
            if (links.FindIndex(l => l.In == step) is >= 0 and var link) step = links[link].Out;
            else break;
        }

        return block.Order.Count == count ? block : throw Damaged();
    }

    private sealed class Reader(ReadOnlyMemory<byte> data)
    {
        public long At { get; private set; }

        public byte Byte() => At < data.Length ? data.Span[(int)At++] : throw Damaged();

        /// <summary>The first byte says, in its highest bits, how many more there are.</summary>
        public long Number()
        {
            var first = Byte();
            ulong value = 0;
            var mask = 0x80;
            for (var i = 0; i < 8; i++, mask >>= 1)
            {
                if ((first & mask) == 0)
                {
                    value |= (ulong)(first & (mask - 1)) << (8 * i);
                    break;
                }

                value |= (ulong)Byte() << (8 * i);
            }

            return value <= long.MaxValue / 4 ? (long)value : throw Damaged();
        }

        public int Count(int most) => Number() is var count && count <= most ? (int)count : throw Damaged();

        public void Skip(long count) => MoveTo(At + count);

        public void MoveTo(long at) => At = at >= At && at <= data.Length ? at : throw Damaged();

        public byte[] Bytes(int count)
        {
            var from = At;
            Skip(count);
            return data.Slice((int)from, count).ToArray();
        }

        public bool[] Flags(int count)
        {
            var flags = new bool[count];
            byte bits = 0;
            for (var i = 0; i < count; i++)
            {
                if (i % 8 == 0) bits = Byte();
                flags[i] = (bits & (0x80 >> (i % 8))) != 0;
            }

            return flags;
        }

        /// <summary>Goes past the checksums, and says which of the items have one.</summary>
        public bool[] Checksums(int count)
        {
            var given = Byte() != 0 ? [.. Enumerable.Repeat(true, count)] : Flags(count);
            Skip(given.Count(static g => g) * 4L);
            return given;
        }

        public List<string> Names(int count, long end)
        {
            var names = new List<string>();
            var text = data.Span[(int)At..(int)Math.Clamp(end, At, data.Length)];
            for (var i = 0; i < count && text.Length >= 2; i++)
            {
                var length = 0;
                while (length + 1 < text.Length && (text[length] != 0 || text[length + 1] != 0)) length += 2;
                names.Add(Encoding.Unicode.GetString(text[..length]).Replace('\\', '/'));
                text = text[Math.Min(text.Length, length + 2)..];
            }

            return names;
        }
    }
}
