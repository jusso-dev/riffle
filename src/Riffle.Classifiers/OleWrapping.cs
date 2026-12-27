using System.Buffers.Binary;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>Finds the file that was placed in a document. Office wraps it, and says little about what it is.</summary>
internal static class OleWrapping
{
    private const string Native = "\u0001Ole10Native";

    /// <summary>The name and contents of the file in a wrapping, or null when it holds something else, such as a drawing.</summary>
    public static (string Name, byte[] Content)? FileIn(CompoundFile file)
    {
        if (file.Has("Package")) return ("document", file.Read("Package"));
        if (file.Has(Native)) return FromNative(file.Read(Native), at: 6); // Its length, and a mark.
        return file.Has("CONTENTS") ? ("document", file.Read("CONTENTS")) : null;
    }

    /// <summary>The name, where the file came from and where it was copied to stand before its contents.</summary>
    private static (string Name, byte[] Content)? FromNative(byte[] data, int at)
    {
        var name = Text(data, ref at);
        Text(data, ref at);
        at += 4;
        if (at + 4 > data.Length) return null;
        at += 4 + Math.Max(0, BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(at)));
        if (at < 0 || at + 4 > data.Length) return null;
        var length = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(at));
        at += 4;
        return length <= 0 ? null : (Path.GetFileName(name.Replace('\\', '/')) is { Length: > 0 } last ? last : "document", data[at..(int)Math.Min(data.Length, (long)at + length)]);
    }

    /// <summary>The file in an object as RTF has it, with the program it belongs to and its length before it.</summary>
    public static (string Name, byte[] Content)? FileIn(byte[] data)
    {
        const int Embedded = 2;
        if (data.Length < 12 || BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(4)) != Embedded) return null;
        var at = 8;
        var program = string.Empty;
        for (var i = 0; i < 3; i++)
        {
            // The program, and two names that are only there for a link.
            if (at + 4 > data.Length) return null;
            var length = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(at));
            at += 4;
            if (length < 0 || length > data.Length - at) return null;
            if (i == 0) program = Encoding.Latin1.GetString(data, at, length).TrimEnd('\0');
            at += length;
        }

        if (at + 4 > data.Length) return null;
        return program == "Package" ? FromNative(data, at + 6) : (string.Empty, data[(at + 4)..]);
    }

    /// <summary>A document in data that is not wrapped as it should be, which is known by how it starts.</summary>
    public static (string Name, byte[] Content)? FileAnywhereIn(byte[] data)
    {
        foreach (var start in (byte[][])[[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], [.. "PK\u0003\u0004"u8], [.. "%PDF-"u8]])
        {
            if (data.AsSpan().IndexOf(start) is >= 0 and var at) return (string.Empty, data[at..]);
        }

        return null;
    }

    private static string Text(byte[] data, ref int at)
    {
        if (at >= data.Length) return string.Empty;
        var end = Array.IndexOf(data, (byte)0, at);
        if (end < 0) end = data.Length;
        var text = Encoding.Latin1.GetString(data, at, end - at);
        at = end + 1;
        return text;
    }
}
