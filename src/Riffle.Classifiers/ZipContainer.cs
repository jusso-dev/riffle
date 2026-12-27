using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.InteropServices;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the parts of a ZIP-based document. A ZIP lists its contents at the very end, so when only
/// the start of a large file is available the parts are recovered from their own headers instead.
/// </summary>
internal sealed class ZipContainer : IDisposable
{
    private const uint LocalHeader = 0x04034B50;
    private const int LocalHeaderLength = 30;
    private const ushort HasTrailingSizes = 0x0008;
    private const ushort Encrypted = 0x0001;

    private readonly MemoryStream? _stream;
    private readonly ZipArchive? _archive;

    private ZipContainer(IReadOnlyList<Part> parts, bool salvaged, MemoryStream? stream = null, ZipArchive? archive = null)
    {
        Parts = parts;
        Salvaged = salvaged;
        _stream = stream;
        _archive = archive;
    }

    public IReadOnlyList<Part> Parts { get; }

    /// <summary>True when the file was cut short, so later parts are missing.</summary>
    public bool Salvaged { get; }

    public Part? Find(string name) => Parts.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    public sealed class Part(string name, Func<Stream> open, bool isLocked = false, long length = 0)
    {
        public string Name { get; } = name;

        /// <summary>How long it is once unpacked, or 0 when that is not known.</summary>
        public long Length { get; } = length;

        /// <summary>The contents as they are unpacked, or null when the part is damaged.</summary>
        public Stream? TryOpen()
        {
            try
            {
                return open();
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
            {
                return null;
            }
        }

        /// <summary>True when it takes a password to read this part. The names of the parts can be read without one.</summary>
        public bool IsLocked { get; } = isLocked;

        /// <summary>Reads up to a limit. A damaged or shortened part returns whatever could be read.</summary>
        public byte[] Read(int maxBytes, out bool truncated)
        {
            truncated = false;
            using var buffer = new MemoryStream();
            var chunk = new byte[16 * 1024];
            try
            {
                using var stream = open();
                while (buffer.Length < maxBytes)
                {
                    var read = stream.Read(chunk, 0, (int)Math.Min(chunk.Length, maxBytes - buffer.Length));
                    if (read == 0) return buffer.ToArray();
                    buffer.Write(chunk, 0, read);
                }

                truncated = stream.ReadByte() != -1;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
            {
                // Damaged, encrypted, or compressed in a way that is not supported.
                truncated = true;
            }

            return buffer.ToArray();
        }
    }

    public static ZipContainer Open(ReadOnlyMemory<byte> bytes)
    {
        var stream = AsStream(bytes);
        try
        {
            var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            var parts = archive.Entries.Select(static e => new Part(e.FullName.Replace('\\', '/'), e.Open, e.IsEncrypted, e.Length)).ToList();
            return new ZipContainer(parts, salvaged: false, stream, archive);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException)
        {
            stream.Dispose();
            var parts = Salvage(bytes);
            return parts.Count > 0
                ? new ZipContainer(parts, salvaged: true)
                : throw new InvalidDataException("No readable parts were found in the ZIP file.");
        }
    }

    internal static MemoryStream AsStream(ReadOnlyMemory<byte> bytes) =>
        MemoryMarshal.TryGetArray(bytes, out var segment)
            ? new MemoryStream(segment.Array!, segment.Offset, segment.Count, writable: false)
            : new MemoryStream(bytes.ToArray(), writable: false);

    private static List<Part> Salvage(ReadOnlyMemory<byte> bytes)
    {
        var parts = new List<Part>();
        var span = bytes.Span;
        var offset = 0;
        while (offset + LocalHeaderLength <= span.Length && BinaryPrimitives.ReadUInt32LittleEndian(span[offset..]) == LocalHeader)
        {
            var header = span.Slice(offset, LocalHeaderLength);
            var flags = BinaryPrimitives.ReadUInt16LittleEndian(header[6..]);
            var method = BinaryPrimitives.ReadUInt16LittleEndian(header[8..]);
            var compressedSize = BinaryPrimitives.ReadUInt32LittleEndian(header[18..]);
            var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(header[26..]);
            var dataStart = offset + LocalHeaderLength + nameLength + BinaryPrimitives.ReadUInt16LittleEndian(header[28..]);
            if (dataStart > span.Length) break;

            var name = System.Text.Encoding.UTF8.GetString(span.Slice(offset + LocalHeaderLength, nameLength)).Replace('\\', '/');
            var sizeKnown = (flags & HasTrailingSizes) == 0 && compressedSize != uint.MaxValue;
            var dataEnd = sizeKnown ? dataStart + (long)compressedSize : NextHeader(span, dataStart);
            var data = bytes[dataStart..(int)Math.Min(dataEnd, span.Length)];
            if ((flags & Encrypted) == 0 && method is 0 or 8 && !name.EndsWith('/'))
            {
                parts.Add(new Part(name, () => method == 0 ? AsStream(data) : new DeflateStream(AsStream(data), CompressionMode.Decompress)));
            }

            if (dataEnd >= span.Length) break;
            offset = NextHeader(span, (int)dataEnd);
        }

        return parts;
    }

    private static int NextHeader(ReadOnlySpan<byte> span, int from)
    {
        var next = span[from..].IndexOf("PK\u0003\u0004"u8);
        return next < 0 ? span.Length : from + next;
    }

    public void Dispose()
    {
        _archive?.Dispose();
        _stream?.Dispose();
    }
}
