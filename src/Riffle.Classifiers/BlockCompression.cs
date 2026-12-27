using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;

namespace Riffle.Classifiers;

/// <summary>Unpacks the blocks inside data files, never to more than a limit, because the sizes they give cannot be trusted.</summary>
internal static class BlockCompression
{
    public const int LargestBlock = 64 * 1024 * 1024;

    public static byte[] Gzip(ReadOnlyMemory<byte> data) => ReadAll(new GZipStream(ZipContainer.AsStream(data), CompressionMode.Decompress));

    public static byte[] Deflate(ReadOnlyMemory<byte> data) => ReadAll(new DeflateStream(ZipContainer.AsStream(data), CompressionMode.Decompress));

    public static byte[] Brotli(ReadOnlyMemory<byte> data) => ReadAll(new BrotliStream(ZipContainer.AsStream(data), CompressionMode.Decompress));

    public static byte[] Zstandard(ReadOnlyMemory<byte> data) => ReadAll(new ZstandardStream(ZipContainer.AsStream(data), CompressionMode.Decompress));

    /// <summary>Snappy's raw format, as Parquet and Avro use it.</summary>
    public static byte[] Snappy(ReadOnlySpan<byte> data)
    {
        var at = 0;
        var output = new byte[Checked(ReadVarint(data, ref at))];
        var written = 0;
        while (at < data.Length)
        {
            var tag = data[at++];
            var length = tag >> 2;
            int distance;
            switch (tag & 3)
            {
                case 0:
                    if (length >= 60)
                    {
                        var extra = length - 59;
                        length = 0;
                        for (var i = 0; i < extra; i++) length |= data[at++] << (8 * i);
                    }

                    data.Slice(at, ++length).CopyTo(output.AsSpan(written));
                    at += length;
                    written += length;
                    continue;
                case 1:
                    length = (length & 7) + 4;
                    distance = ((tag >> 5) << 8) | data[at++];
                    break;
                case 2:
                    length++;
                    distance = BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);
                    at += 2;
                    break;
                default:
                    length++;
                    distance = BinaryPrimitives.ReadInt32LittleEndian(data[at..]);
                    at += 4;
                    break;
            }

            Repeat(output, ref written, distance, length);
        }

        return written == output.Length ? output : throw new InvalidDataException("A compressed block is damaged.");
    }

    /// <summary>One LZ4 block, or a run of them with their sizes in front, as Hadoop writes them.</summary>
    public static byte[] Lz4(ReadOnlySpan<byte> data, int size)
    {
        var output = new byte[Checked(size)];
        var written = 0;
        if (HasSizes(data, size))
        {
            for (var at = 0; at + 8 <= data.Length;)
            {
                var length = BinaryPrimitives.ReadInt32BigEndian(data[(at + 4)..]);
                Lz4Block(data.Slice(at + 8, length), output, ref written);
                at += 8 + length;
            }
        }
        else
        {
            Lz4Block(data, output, ref written);
        }

        return output[..written];

        static bool HasSizes(ReadOnlySpan<byte> data, int size)
        {
            var at = 0;
            var total = 0L;
            while (at + 8 <= data.Length)
            {
                total += BinaryPrimitives.ReadUInt32BigEndian(data[at..]);
                var next = at + 8L + BinaryPrimitives.ReadUInt32BigEndian(data[(at + 4)..]);
                if (next > data.Length || total > size) return false;
                at = (int)next;
            }

            return at == data.Length && total == size;
        }
    }

    private static void Lz4Block(ReadOnlySpan<byte> data, byte[] output, ref int written)
    {
        var at = 0;
        while (at < data.Length)
        {
            var token = data[at++];
            var literals = Length(data, ref at, token >> 4);
            data.Slice(at, literals).CopyTo(output.AsSpan(written));
            at += literals;
            written += literals;
            if (at >= data.Length) return; // The last run has nothing to repeat.

            var distance = BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);
            at += 2;
            Repeat(output, ref written, distance, Length(data, ref at, token & 15) + 4);
        }

        static int Length(ReadOnlySpan<byte> data, ref int at, int length)
        {
            if (length < 15) return length;
            byte more;
            do
            {
                more = data[at++];
                length = checked(length + more);
            }
            while (more == 255);
            return length;
        }
    }

    private static void Repeat(byte[] output, ref int written, int distance, int length)
    {
        if (distance <= 0 || distance > written || length > output.Length - written) throw new InvalidDataException("A compressed block is damaged.");

        // The copy can overlap itself, which is how a run of one byte is written.
        for (var end = written + length; written < end; written++) output[written] = output[written - distance];
    }

    public static long ReadVarint(ReadOnlySpan<byte> data, ref int at)
    {
        var value = 0UL;
        for (var shift = 0; shift < 64; shift += 7)
        {
            var b = data[at++];
            value |= (ulong)(b & 0x7F) << shift;
            if (b < 0x80) return (long)value;
        }

        throw new InvalidDataException("A number in the file is damaged.");
    }

    public static long ReadZigZag(ReadOnlySpan<byte> data, ref int at)
    {
        var value = ReadVarint(data, ref at);
        return (long)((ulong)value >> 1) ^ -(value & 1);
    }

    private static int Checked(long size) => size is >= 0 and <= LargestBlock ? (int)size : throw new InvalidDataException("A block in the file is larger than Riffle unpacks.");

    private static byte[] ReadAll(Stream stream)
    {
        using (stream)
        {
            using var output = new MemoryStream();
            var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                int read;
                while ((read = stream.Read(buffer)) > 0)
                {
                    output.Write(buffer, 0, read);
                    Checked(output.Length);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }

            return output.ToArray();
        }
    }
}
