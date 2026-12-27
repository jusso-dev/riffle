using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>
/// Reads the source of the macros in an Office file. People type passwords and connection strings into them. A project
/// that is locked for viewing only asks Office not to show it.
/// </summary>
internal static class MacroReader
{
    private const int MostText = 4 * 1024 * 1024;

    private const int ProjectVersion = 0x0009;
    private const int StreamName = 0x001A;
    private const int SourceOffset = 0x0031;

    /// <summary>The name and source of each module.</summary>
    public static IEnumerable<(string Name, byte[] Content)> Modules(CompoundFile file)
    {
        // The project is a folder called VBA, which each kind of Office file keeps in a different place.
        foreach (var directory in file.Streams.Where(static s => s.EndsWith("VBA/dir", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            var folder = directory[..^3];
            foreach (var (name, offset) in Offsets(Unpack(file.Read(directory))))
            {
                var module = file.Read(folder + name);
                if (offset < module.Length && Unpack(module.AsSpan(offset)) is { Length: > 0 } source) yield return ($"{name}.bas", Encoding.UTF8.GetBytes(Encoding.Latin1.GetString(source)));
            }
        }
    }

    /// <summary>Where the source of each module starts in its stream. What comes before is for the version of Office that wrote it.</summary>
    private static List<(string Name, int Offset)> Offsets(byte[] directory)
    {
        var found = new List<(string, int)>();
        var name = string.Empty;
        for (var at = 0; at + 6 <= directory.Length;)
        {
            int kind = BinaryPrimitives.ReadUInt16LittleEndian(directory.AsSpan(at)), length = BinaryPrimitives.ReadInt32LittleEndian(directory.AsSpan(at + 2));
            at += 6;
            if (kind == ProjectVersion) length = 6; // The only record whose length is not its length.
            if (length < 0 || length > directory.Length - at) break;
            if (kind == StreamName) name = Encoding.Latin1.GetString(directory, at, length);
            else if (kind == SourceOffset && length == 4 && BinaryPrimitives.ReadInt32LittleEndian(directory.AsSpan(at)) is >= 0 and var offset) found.Add((name, offset));
            at += length;
        }

        return found;
    }

    /// <summary>Undoes the compression that Office uses for macros, which repeats what came before within each 4 KB.</summary>
    internal static byte[] Unpack(ReadOnlySpan<byte> packed)
    {
        if (packed.Length < 3 || packed[0] != 1) return [];
        var output = new List<byte>(packed.Length * 2);
        for (var at = 1; at + 2 <= packed.Length && output.Count < MostText;)
        {
            int header = BinaryPrimitives.ReadUInt16LittleEndian(packed[at..]);
            var end = Math.Min(packed.Length, at + (header & 0x0FFF) + 3);
            at += 2;
            if ((header & 0x8000) == 0)
            {
                output.AddRange(packed[at..end]);
                at = end;
                continue;
            }

            var start = output.Count;
            while (at < end)
            {
                var flags = packed[at++];
                for (var bit = 0; bit < 8 && at < end; bit++)
                {
                    if ((flags & (1 << bit)) == 0)
                    {
                        output.Add(packed[at++]);
                        continue;
                    }

                    if (at + 2 > end) return [.. output];
                    int token = BinaryPrimitives.ReadUInt16LittleEndian(packed[at..]);
                    at += 2;

                    // The further into the chunk, the more bits say how far back to look, and the fewer how much to repeat.
                    var bits = 4;
                    while (1 << bits < output.Count - start) bits++;
                    var from = output.Count - ((token >> (16 - bits)) + 1);
                    if (from < start) return [.. output];
                    for (var left = (token & (0xFFFF >> bits)) + 3; left > 0; left--) output.Add(output[from++]);
                }
            }
        }

        return [.. output];
    }
}
