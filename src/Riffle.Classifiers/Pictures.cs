using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Riffle.Classifiers;

/// <summary>Reads the text in a picture. Riffle has none of its own, and uses one only when it is told to.</summary>
public interface IPictureReader
{
    /// <summary>The text, which is empty when there is none to be made out. Null when the picture could not be read at all.</summary>
    string? Read(ReadOnlyMemory<byte> picture);
}

/// <summary>What the first bytes of a picture say about it. This is looked at before any other program is given the picture.</summary>
internal static class PictureFile
{
    /// <summary>An A3 page at 600 dots to the inch. A small file can claim to be far larger, to use up all the memory there is.</summary>
    private const long MostPixels = 70_000_000;
    private const int LongestSide = 30_000;

    /// <summary>Anything smaller is an icon, or a line of a drawing.</summary>
    private const int ShortestSide = 40;

    /// <summary>True for a kind of picture that can be read, of a size that is safe to open.</summary>
    /// <param name="isTooSmall">True when it is too small to hold any text.</param>
    public static bool CanRead(ReadOnlySpan<byte> data, out bool isTooSmall)
    {
        var (width, height) = SizeOf(data);
        isTooSmall = width > 0 && height > 0 && (width < ShortestSide || height < ShortestSide);
        return width > 0 && height > 0 && width <= LongestSide && height <= LongestSide && (long)width * height <= MostPixels;
    }

    /// <summary>The width and height, or zeros when it is not a picture of a kind that Riffle knows.</summary>
    public static (int Width, int Height) SizeOf(ReadOnlySpan<byte> data)
    {
        if (data.Length < 26) return default;
        if (data.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return (Big(data, 16), Big(data, 20));
        if (data.StartsWith("GIF8"u8)) return (BinaryPrimitives.ReadUInt16LittleEndian(data[6..]), BinaryPrimitives.ReadUInt16LittleEndian(data[8..]));
        if (data.StartsWith("BM"u8)) return (BinaryPrimitives.ReadInt32LittleEndian(data[18..]), Math.Abs(BinaryPrimitives.ReadInt32LittleEndian(data[22..]) is var height && height != int.MinValue ? height : 0));
        if (data[0] == 0xFF && data[1] == 0xD8) return Jpeg(data);
        if (data.StartsWith("II*\0"u8) || data.StartsWith("MM\0*"u8)) return Tiff(data);
        return data[0] == 'P' && data[1] is (byte)'4' or (byte)'5' or (byte)'6' ? Plain(data) : default;
    }

    private static int Big(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadInt32BigEndian(data[at..]);

    private static (int, int) Jpeg(ReadOnlySpan<byte> data)
    {
        for (var at = 2; at + 9 < data.Length;)
        {
            if (data[at] != 0xFF) return default;
            var kind = data[at + 1];
            if (kind == 0xFF)
            {
                at++;
                continue;
            }

            // The size is with the start of the picture itself, after any number of notes from the camera.
            if (kind is >= 0xC0 and <= 0xCF and not 0xC4 and not 0xC8 and not 0xCC) return (BinaryPrimitives.ReadUInt16BigEndian(data[(at + 7)..]), BinaryPrimitives.ReadUInt16BigEndian(data[(at + 5)..]));
            at += 2 + (kind is >= 0xD0 and <= 0xD9 or 0x01 ? 0 : BinaryPrimitives.ReadUInt16BigEndian(data[(at + 2)..]));
        }

        return default;
    }

    private static (int, int) Tiff(ReadOnlySpan<byte> data)
    {
        var isLittle = data[0] == 'I';
        int Short(ReadOnlySpan<byte> d, int at) => isLittle ? BinaryPrimitives.ReadUInt16LittleEndian(d[at..]) : BinaryPrimitives.ReadUInt16BigEndian(d[at..]);
        int Long(ReadOnlySpan<byte> d, int at) => isLittle ? BinaryPrimitives.ReadInt32LittleEndian(d[at..]) : BinaryPrimitives.ReadInt32BigEndian(d[at..]);

        // Each page has a list of its own. The largest is what matters.
        var (width, height) = (0, 0);
        var list = Long(data, 4);
        for (var page = 0; page < 200 && list > 0 && list <= data.Length - 2; page++)
        {
            var count = Short(data, list);
            for (var i = 0; i < count; i++)
            {
                var at = list + 2 + (i * 12);
                if (at + 12 > data.Length) return (width, height);
                var value = Short(data, at + 2) == 3 ? Short(data, at + 8) : Long(data, at + 8);
                if (value < 0) return default;
                if (Short(data, at) == 256) width = Math.Max(width, value);
                else if (Short(data, at) == 257) height = Math.Max(height, value);
            }

            var next = list + 2 + (count * 12);
            list = next + 4 <= data.Length ? Long(data, next) : 0;
        }

        return (width, height);
    }

    private static (int, int) Plain(ReadOnlySpan<byte> data)
    {
        var parts = Encoding.ASCII.GetString(data[..Math.Min(data.Length, 40)]).Split([' ', '\n'], 4);
        return parts.Length == 4 && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var width) && int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var height) ? (width, height) : default;
    }
}

/// <summary>Turns a picture in a PDF into a file of its own. A PDF keeps some as JPEG or fax, and others as nothing but dots.</summary>
internal static class PdfPicture
{
    public static byte[]? AsFile(PdfDocument document, PdfStream picture)
    {
        var data = document.DecodePicture(picture, out var kind, out var settings);
        if (data.Length == 0) return null;
        var map = picture.Dictionary;
        int Whole(string name, string shortName) => (int)Math.Clamp(document.Number(map, name, document.Number(map, shortName, 0)), 0, int.MaxValue);
        var (width, height) = (Whole("Width", "W"), Whole("Height", "H"));
        switch (kind)
        {
            case "DCTDecode" or "DCT": return data;
            case "CCITTFaxDecode" or "CCF": return Fax(data, settings is null ? 1728 : (int)document.Number(settings, "Columns", 1728), height, settings is null ? 0 : (int)document.Number(settings, "K", 0), settings is not null && document.Resolve(settings.GetValueOrDefault("BlackIs1")) is true);
            case not null: return null;
        }

        if (width <= 0 || height <= 0 || (long)width * height > 100_000_000) return null;
        var isMask = document.Resolve(map.GetValueOrDefault("ImageMask")) is true;
        var depth = isMask ? 1 : Whole("BitsPerComponent", "BPC");
        var (colours, palette) = isMask ? (1, null) : ColoursOf(document, map.GetValueOrDefault("ColorSpace") ?? map.GetValueOrDefault("CS"));
        var isReversed = document.Resolve(map.GetValueOrDefault("Decode")) is List<object?> { Count: >= 2 } range && document.Resolve(range[0]) is double and > 0.5;
        var stride = ((width * colours * depth) + 7) / 8;
        if (colours == 0 || depth is not (1 or 8) || (long)stride * height > data.Length) return null;

        if (depth == 1 && colours == 1 && palette is null)
        {
            // Here a one is white. In the file that is made, a one is black.
            var dots = data[..(stride * height)];
            if (!isReversed) for (var i = 0; i < dots.Length; i++) dots[i] = (byte)~dots[i];
            return [.. Encoding.ASCII.GetBytes($"P4\n{width} {height}\n"), .. dots];
        }

        // Shades of grey are all that is needed to read by.
        var grey = new byte[width * height];
        for (var y = 0; y < height; y++)
        {
            for (var x = 0; x < width; x++)
            {
                var at = (y * stride) + (x * colours);
                int shade = depth == 1 ? ((data[(y * stride) + (x >> 3)] >> (7 - (x & 7))) & 1) : data[at];
                if (palette is not null) shade = (shade + 1) * 3 <= palette.Length ? (palette[shade * 3] + palette[(shade * 3) + 1] + palette[(shade * 3) + 2]) / 3 : 0;
                else if (depth == 1) shade *= 255;
                else if (colours == 3) shade = (data[at] + data[at + 1] + data[at + 2]) / 3;
                else if (colours == 4) shade = Math.Max(0, 255 - ((data[at] + data[at + 1] + data[at + 2]) / 3) - data[at + 3]);
                grey[(y * width) + x] = (byte)(isReversed ? 255 - shade : shade);
            }
        }

        return [.. Encoding.ASCII.GetBytes($"P5\n{width} {height}\n255\n"), .. grey];
    }

    /// <summary>How many numbers each dot takes, and the list of colours when it has one.</summary>
    private static (int Count, byte[]? Palette) ColoursOf(PdfDocument document, object? space)
    {
        switch (document.Resolve(space))
        {
            case PdfName { Value: "DeviceGray" or "G" or "CalGray" }: return (1, null);
            case PdfName { Value: "DeviceRGB" or "RGB" }: return (3, null);
            case PdfName { Value: "DeviceCMYK" or "CMYK" }: return (4, null);
            case List<object?> { Count: >= 2 } parts when document.Resolve(parts[0]) is PdfName { Value: var kind }:
                if (kind is "CalGray") return (1, null);
                if (kind is "CalRGB" or "Lab") return (3, null);
                if (kind == "ICCBased" && document.Resolve(parts[1]) is PdfStream profile) return document.Number(profile.Dictionary, "N", 0) is var count && count is 1 or 3 or 4 ? ((int)count, null) : (0, null);
                if (kind is "Indexed" or "I" && parts.Count >= 4 && ColoursOf(document, parts[1]).Count == 3)
                {
                    var colours = document.Resolve(parts[3]) switch { byte[] text => text, PdfStream stream => document.Decode(stream), _ => [] };
                    if (colours.Length > 0) return (1, colours);
                }

                return (0, null);
            default: return (0, null);
        }
    }

    /// <summary>A page that was sent by fax, in the smallest file that says so.</summary>
    private static byte[] Fax(byte[] data, int width, int height, int kind, bool isReversed)
    {
        const int Start = 8 + 2 + (9 * 12) + 4;
        byte[] Entry(int tag, int type, int value) => [.. BitConverter.GetBytes((ushort)tag), .. BitConverter.GetBytes((ushort)type), .. BitConverter.GetBytes(1), .. BitConverter.GetBytes(value)];
        return
        [
            .. "II*\0"u8, .. BitConverter.GetBytes(8), .. BitConverter.GetBytes((ushort)9),
            .. Entry(256, 4, width), .. Entry(257, 4, height), .. Entry(258, 3, 1), .. Entry(259, 3, kind < 0 ? 4 : 3), .. Entry(262, 3, isReversed ? 1 : 0),
            .. Entry(273, 4, Start), .. Entry(278, 4, height), .. Entry(279, 4, data.Length), .. Entry(292, 4, kind > 0 ? 1 : 0),
            .. BitConverter.GetBytes(0), .. data,
        ];
    }
}
