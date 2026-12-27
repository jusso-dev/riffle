using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Documents that an application keeps in a table, whichever database the table is in.</summary>
public sealed class StoredFilesTests
{
    /// <summary>Two documents with a tax file number each, two photos, and something that nobody could name.</summary>
    internal static byte[][] Files { get; } =
    [
        WordDocument("Tax file number: 123 456 782"), "Tax file number: 865 414 088"u8.ToArray(), [0xFF, 0xD8, 0xFF, 0xE0, .. new byte[60]], [0xFF, 0xD8, 0xFF, 0xE0, .. new byte[70]], [0x00, 0x01, 0x02, 0x03],
    ];

    /// <summary>The short text fits in one piece, and the document in several.</summary>
    internal static void AreRead(ScannedAssetRecord item)
    {
        Assert.Equal(2, item.Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal(["file 1.docx", "file 2.txt"], item.Classification.FoundIn!.Select(static p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(InspectionStatuses.PartlyInspected, item.InspectionStatus);
        Assert.Equal(
            ["file 3.jpg: Riffle does not open files of this kind (jpeg)", "file 5.bin: The file does not hold text that Riffle can read. It may be compressed or encrypted"],
            item.Classification.Warnings); // One photo speaks for the rest.
    }

    private static byte[] WordDocument(string text)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var entry = zip.CreateEntry("word/document.xml").Open();
            entry.Write(Encoding.UTF8.GetBytes($"<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"));
        }

        return buffer.ToArray();
    }

    private static DiscoveredAsset Item() => new("i", "u", "s", ConnectorTypes.PostgreSql, "r", "R", "hr.forms (files in scan)", "/", "application/zip", 0, string.Empty, [], Metadata: []);

    private static Task<byte[]> PackAsync(DiscoveredAsset item, byte[][] files) => StoredFiles.PackAsync(item, files.ToAsyncEnumerable());

    [Fact]
    public async Task ManyOrLargeFiles_AreReadInPart()
    {
        var many = Item();
        using var archive = new ZipArchive(new MemoryStream(await PackAsync(many, [.. Enumerable.Range(0, StoredFiles.ToAskFor).Select(static i => Encoding.UTF8.GetBytes($"Form {i}"))])));
        Assert.Equal((StoredFiles.ToAskFor - 1, true), (archive.Entries.Count, many.Metadata!.ContainsKey(DiscoveredAsset.SampledKey)));

        var whole = Item();
        await PackAsync(whole, ["%PDF-1.7"u8.ToArray()]);
        Assert.False(whole.Metadata!.ContainsKey(DiscoveredAsset.SampledKey));

        // Nothing at all is not the same as nothing that Riffle can open.
        Assert.Equal("\n"u8.ToArray(), await PackAsync(Item(), []));
        await Assert.ThrowsAsync<InvalidOperationException>(() => PackAsync(Item(), [new byte[StoredFiles.BytesToAskFor]]));
    }

    [Fact]
    public async Task FilesWithNames_KeepThemSoThatEachIsReadAsWhatItIs()
    {
        static (string, byte[]) File(string name, string text) => (name, Encoding.Latin1.GetBytes(text));
        var packed = await StoredFiles.PackAsync(Item(), new[]
        {
            File("exports/payroll 2026.csv", "name,tax file number\nCasey,123456782\nRobin,865414088\nAlex,459599230\nKim,112474082\n" + string.Concat(Enumerable.Repeat("Sam,none\n", 30)) + "Lee,565051603\n"),
            File(string.Empty, "nothing"), File("scan", "%PDF-1.7"), File("scan.pdf", "\xFF\xD8\xFF"), File(@"C:\old\notes", "nothing"),
        }.ToAsyncEnumerable());

        using var archive = new ZipArchive(new MemoryStream(packed));
        Assert.Equal(["payroll 2026.csv", "file 2.txt", "scan.pdf", "scan.pdf.jpg", "notes.txt"], archive.Entries.Select(static e => e.Name));
        Assert.Equal(5, AustralianClassifierEngine.ClassifyBuffer(packed, "portal.fs (files)", "application/zip").CountsByRule[ClassifierRuleIds.AuTfn]);
    }

    [Fact]
    public async Task PackedFiles_AreReadWholeWhateverTheyAreCalled()
    {
        // Text is read up to 2 MB, and a pack of documents can be larger.
        var packed = await PackAsync(Item(), [Encoding.UTF8.GetBytes(new string('.', 2_900_000)), "Tax file number: 123 456 782"u8.ToArray()]);
        Assert.Equal(1, AustralianClassifierEngine.ClassifyBuffer(packed, "hr.forms (files in scan)", "application/zip").CountsByRule[ClassifierRuleIds.AuTfn]);
    }
}
