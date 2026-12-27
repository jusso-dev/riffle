namespace Riffle.Classifiers;

/// <summary>
/// Files that hold no text Riffle could read, going by their names. They are listed as not inspected without
/// being fetched, because a photo of a passport is worth knowing about and a video is slow to download.
/// </summary>
public static class MediaFiles
{
    private static readonly Dictionary<string, string> Kinds = new(StringComparer.OrdinalIgnoreCase);

    static MediaFiles()
    {
        Add("pictures", ".png", ".jpg", ".jpeg", ".jfif", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".heic", ".heif", ".avif", ".psd");
        Add("sound or video", ".mp4", ".m4v", ".mov", ".avi", ".mkv", ".wmv", ".webm", ".mpg", ".mpeg", ".mp3", ".m4a", ".wav", ".aac", ".ogg", ".flac", ".wma");
        Add("fonts", ".woff", ".woff2", ".ttf", ".otf", ".eot");
        Add("programs", ".exe", ".dll", ".so", ".dylib", ".wasm", ".class", ".pdb", ".msi", ".dmg", ".deb", ".rpm");

        static void Add(string kind, params string[] endings)
        {
            foreach (var ending in endings) Kinds[ending] = kind;
        }
    }

    /// <summary>What a file is, such as "pictures", or null when it may hold text.</summary>
    public static string? KindOf(string filename) => Kinds.GetValueOrDefault(Path.GetExtension(filename));

    /// <summary>True for a picture of a kind that text can be read in, when Riffle is told to.</summary>
    public static bool IsReadablePicture(string filename) => Path.GetExtension(filename).ToLowerInvariant() is ".png" or ".jpg" or ".jpeg" or ".jfif" or ".gif" or ".bmp" or ".tif" or ".tiff";

    /// <summary>How much of a file shows whether its name is right.</summary>
    public const int Start = 4096;

    /// <summary>False when the start of a file is text after all, such as a spreadsheet that was given the name of a photo.</summary>
    public static bool IsAsNamed(ReadOnlyMemory<byte> start, string filename) => !DocumentExtractor.CouldInspect(DocumentExtractor.Extract(start, filename).Format);
}
