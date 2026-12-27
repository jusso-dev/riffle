using System.IO.Compression;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Files that an application keeps in a column of a table, such as scanned forms. They are listed as an item of
/// their own, and packed together so that they are read like the files in any archive.
/// </summary>
internal static class StoredFiles
{
    /// <summary>How many files to ask for. One more than are read shows that there are more.</summary>
    public const int ToAskFor = Most + 1;

    /// <summary>How much of each file to ask for. One that is longer is left out, because part of a document cannot be opened.</summary>
    public const int BytesToAskFor = Largest + 1;

    private const int Most = 40;
    private const int Largest = 3 * 1024 * 1024;
    private const int MostBytes = 12 * 1024 * 1024;
    private const string ColumnKey = "filesIn";

    /// <summary>Lists the files in a column of a table that is already listed, open to the same people.</summary>
    public static void AddTo(LiveInventory found, RepositoryRecord repository, DiscoveredAsset table, string column, Func<string, IReadOnlyList<AccessGrant>> grants)
    {
        var id = $"{table.Id}#{column}";
        found.Item(
            repository, id, $"{table.Name} (files in {column})", $"{table.Path}/{column}", $"{table.CanonicalUri}#{Uri.EscapeDataString(column)}", "application/zip", grants(id),
            new Dictionary<string, string>(table.Metadata!.Where(static m => m.Key != DiscoveredAsset.RowsHeldKey)) { [ColumnKey] = column }, owner: table.OwnerDisplayName);
    }

    /// <summary>The column that an item stands for, or null when it is a table.</summary>
    public static string? ColumnOf(DiscoveredAsset asset) => asset.Metadata?.GetValueOrDefault(ColumnKey);

    /// <summary>
    /// Packs the files that hold something Riffle can read. Of pictures, and of what it does not know, it takes one of
    /// each, which says in the results what the rest are.
    /// </summary>
    /// <param name="files">Files in the order they are kept, each no longer than <see cref="BytesToAskFor"/>. No more are taken than there is room for.</param>
    public static Task<byte[]> PackAsync(DiscoveredAsset asset, IAsyncEnumerable<byte[]> files) => PackAsync(asset, files.Select(static f => (Name: string.Empty, File: f)));

    /// <inheritdoc cref="PackAsync(DiscoveredAsset, IAsyncEnumerable{byte[]})"/>
    /// <param name="files">Files as above, each with the name it was given. The name can be empty.</param>
    public static async Task<byte[]> PackAsync(DiscoveredAsset asset, IAsyncEnumerable<(string Name, byte[] File)> files)
    {
        using var packed = new MemoryStream();
        var (seen, written) = (0, 0);
        var known = new HashSet<string>(StringComparer.Ordinal);
        using (var archive = new ZipArchive(packed, ZipArchiveMode.Create, leaveOpen: true))
        {
            await foreach (var (name, file) in files)
            {
                seen++;
                var ending = EndingOf(file);
                var kind = ending is ".jpg" or ".png" or ".gif" or ".tif" or ".bmp" ? "picture" : ending == Unknown ? $"{Unknown}{Path.GetExtension(name)}" : null;
                if (seen > Most || file.Length > Largest || packed.Length + file.Length > MostBytes || (kind is not null && !known.Add(kind)))
                {
                    asset.MarkSampled();
                    if (packed.Length > MostBytes - Largest) break; // There is hardly room for any more.
                    continue;
                }

                using var entry = archive.CreateEntry(NameOf(name, ending) ?? $"file {seen}{ending}", CompressionLevel.NoCompression).Open();
                entry.Write(file);
                written++;
            }
        }

        if (written > 0) return packed.ToArray();
        if (seen == 0) return "\n"u8.ToArray();
        throw new InvalidOperationException("Every file in this column that Riffle looked at is too large to read.");
    }

    private const string Unknown = ".bin";

    /// <summary>The name a file was given, with an ending that fits what it holds. Null when it has none.</summary>
    private static string? NameOf(string given, string ending)
    {
        var name = given[(given.LastIndexOfAny(['/', '\\']) + 1)..].Trim();
        if (name.Length == 0) return null;

        // How a file starts cannot tell a table of text from other text, or one kind of Office file from another.
        var isKnownByName = ending is ".txt" or ".zip" or ".doc" or Unknown && Path.GetExtension(name).Length > 1;
        return isKnownByName || name.EndsWith(ending, StringComparison.OrdinalIgnoreCase) ? name : name + ending;
    }

    /// <summary>The ending that a file would have, going by how it starts.</summary>
    private static string EndingOf(ReadOnlySpan<byte> file)
    {
        if (file.StartsWith("%PDF"u8)) return ".pdf";
        if (file.StartsWith("PK\u0003\u0004"u8)) return file[..Math.Min(file.Length, 8192)] is var start && start.IndexOf("word/"u8) >= 0 ? ".docx" : start.IndexOf("xl/"u8) >= 0 ? ".xlsx" : start.IndexOf("ppt/"u8) >= 0 ? ".pptx" : ".zip";
        if (file.StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0])) return ".doc"; // Word, Excel, PowerPoint and Outlook alike.
        if (file.StartsWith((ReadOnlySpan<byte>)[0x1F, 0x8B])) return ".gz";
        if (file.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF])) return ".jpg";
        if (file.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47])) return ".png";
        if (file.StartsWith("GIF8"u8)) return ".gif";
        if (file.StartsWith("II*\0"u8) || file.StartsWith("MM\0*"u8)) return ".tif";
        if (file.StartsWith("BM"u8) && file.Length > 54) return ".bmp";
        if (file.StartsWith("{\\rtf"u8)) return ".rtf";
        return DatabaseServer.Text(file) is null ? Unknown : ".txt";
    }
}
