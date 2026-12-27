using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Files packed inside other files, large files, and how many values are counted in them.</summary>
public sealed class ClassifierArchiveTests
{
    private const string TfnLine = "Tax file number: 123 456 782";

    private static byte[] Zip(params IEnumerable<(string Name, byte[] Content)> parts)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in parts)
            {
                using var entry = archive.CreateEntry(name).Open();
                entry.Write(content);
            }
        }

        return buffer.ToArray();
    }

    private static byte[] Text(string text) => Encoding.UTF8.GetBytes(text);

    private static ClassificationResult Classify(byte[] content, string name) => AustralianClassifierEngine.ClassifyBuffer(content, name);

    /// <summary>Different tax file numbers, each with a correct check digit.</summary>
    private static IEnumerable<string> TaxFileNumbers(int count)
    {
        int[] weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
        return Enumerable.Range(12_345_678, int.MaxValue - 12_345_678)
            .Select(static n => n.ToString("D8", null))
            .Select(first => (first, check: Enumerable.Range(0, 10).FirstOrDefault(d => (first.Select((c, i) => (c - '0') * weights[i]).Sum() + d * 10) % 11 == 0, -1)))
            .Where(static x => x.check >= 0)
            .Select(static x => $"{x.first}{x.check}")
            .Take(count);
    }

    private static byte[] WordDocument(string text) => Zip(
        ("word/document.xml", Text($"<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>")),
        ("word/media/photo.jpg", [0xFF, 0xD8, 0xFF, 0xE0, .. System.Security.Cryptography.RandomNumberGenerator.GetBytes(3_000_000)]));

    [Fact]
    public void DocumentInAnArchive_IsReadInFull()
    {
        var result = Classify(Zip(("hr/contract.docx", WordDocument($"{TfnLine} {string.Concat(Enumerable.Repeat("These are the terms that we agreed. ", 10))}"))), "backup.zip");

        Assert.Contains(result.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn && h.SourceSegment.StartsWith("zip:hr/contract.docx:", StringComparison.Ordinal));
        Assert.False(result.Truncated);
    }

    [Fact]
    public void EveryFileInAnArchive_IsRead()
    {
        var numbers = TaxFileNumbers(300).ToList();
        var result = Classify(Zip(numbers.Select((tfn, i) => ($"payslips/{i}.txt", Text($"Tax file number: {tfn}")))), "payslips.zip");

        Assert.Equal(300, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.False(result.Truncated);
    }

    [Fact]
    public void ArchiveInAnEmailOrAnotherArchive_IsOpened()
    {
        var inner = Zip(("notes.txt", Text(TfnLine)));
        var email = Text($"Subject: Files\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/zip; name=\"files.zip\"\r\nContent-Disposition: attachment; filename=\"files.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(inner)}\r\n--b--\r\n");

        foreach (var result in new[] { Classify(email, "mail.eml"), Classify(Zip(("mail.eml", email)), "mail.zip"), Classify(Zip(("inner.zip", inner)), "outer.zip") })
        {
            Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
            Assert.False(result.Truncated);
        }
    }

    [Fact]
    public void ArchivePackedInsideTooManyOthers_IsNotCalledClean()
    {
        var packed = Zip(("notes.txt", Text(TfnLine)));
        for (var i = 0; i < 8; i++) packed = Zip(("inner.zip", packed));

        var result = Classify(packed, "outer.zip");

        Assert.Empty(result.Hits);
        Assert.True(result.Truncated);
        Assert.Contains(result.Warnings, static w => w.EndsWith("The archive is packed inside too many others, so it was not opened", StringComparison.Ordinal));
    }

    [Fact]
    public void ArchiveMadeToUnpackWithoutEnd_StopsAndSaysSo()
    {
        var blank = new byte[8 * 1024 * 1024];
        var many = Zip(Enumerable.Range(0, 40).Select(i => ($"{i}.pdf", blank)));
        var nested = Zip(Enumerable.Range(0, 40).Select(i => ($"{i}.zip", many)));
        using var tar = new MemoryStream();
        using (var gzip = new GZipStream(tar, CompressionLevel.Fastest, leaveOpen: true))
        using (var writer = new TarWriter(gzip))
        {
            for (var i = 0; i < 60; i++) writer.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, $"{i}.txt") { DataStream = new MemoryStream(blank) });
        }

        var timer = Stopwatch.StartNew();
        Assert.True(Classify(many, "a.zip").Truncated);
        Assert.True(Classify(nested, "b.zip").Truncated);
        Assert.True(Classify(tar.ToArray(), "c.tar.gz").Truncated);
        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(30), $"Took {timer.Elapsed}.");
    }

    [Fact]
    public void MatchInOnePart_DoesNotHideAMatchInTheSamePlaceInAnother()
    {
        // The same length and position in each file and each sheet, but not the same kind of number.
        var cards = Text("payment card,note\n5555 5555 5555 4444,none\n");
        var medicare = Text("medicare card,note\n2428 77813 1      ,none\n");
        var zipped = Classify(Zip(("a.csv", cards), ("b.csv", medicare)), "export.zip");
        Assert.Contains(ClassifierRuleIds.PaymentCardLuhn, zipped.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, zipped.UniqueRuleIds);

        static byte[] Sheet(string value) => Text($"<worksheet><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>TFN</t></is></c></row><row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>{value}</t></is></c></row></sheetData></worksheet>");
        var numbers = TaxFileNumbers(3).ToList();
        var workbook = Classify(Zip(numbers.Select((tfn, i) => ($"xl/worksheets/sheet{i + 1}.xml", Sheet(tfn)))), "staff.xlsx");
        Assert.Equal(3, workbook.CountsByRule[ClassifierRuleIds.AuTfn]);
    }

    [Theory]
    [InlineData("backup.7z")]
    [InlineData("backup.sql.gpg")]
    [InlineData("notes.txt")]
    public void FileThatIsNotText_IsNotCalledClean(string name)
    {
        var result = Classify(System.Security.Cryptography.RandomNumberGenerator.GetBytes(5_000), name);

        Assert.False(DocumentExtractor.CouldInspect(result.FormatInspected));
        Assert.Contains("The file does not hold text that Riffle can read. It may be compressed or encrypted", result.Warnings);
    }

    [Fact]
    public void OlderWindowsText_IsRead()
    {
        // As Excel saves a CSV file, with the space that does not break a line inside the number.
        byte[] csv = [.. "name,tfn\nRen"u8, 0xE9, .. " Dubois,123"u8, 0xA0, .. "456"u8, 0xA0, .. "782\nZo"u8, 0xEB, .. ",none\n"u8];
        Assert.Contains(ClassifierRuleIds.AuTfn, Classify(csv, "staff.csv").UniqueRuleIds);
        Assert.Contains("René Dubois", DocumentExtractor.Extract(csv, "staff.csv").Segments[0].Text, StringComparison.Ordinal);

        foreach (var encoding in new[] { Encoding.Unicode, Encoding.BigEndianUnicode })
        {
            Assert.Contains(ClassifierRuleIds.AuTfn, Classify(encoding.GetBytes($"Notes about Renée.\r\n{TfnLine}\r\n"), "notes.txt").UniqueRuleIds);
        }

        // One damaged character does not change how the rest of a UTF-8 file is read.
        byte[] damaged = [.. "Renée, Zoë and Noël "u8, 0xFF, .. " met."u8];
        Assert.StartsWith("Renée, Zoë and Noël", DocumentExtractor.Extract(damaged, "notes.txt").Segments[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Counts_AreOfDifferentValuesAndHaveNoLimit()
    {
        var numbers = TaxFileNumbers(4_000).ToList();
        var csv = Text("name,tfn\n" + string.Join('\n', numbers.Concat(numbers.Take(500)).Select((tfn, i) => $"Person {i},{tfn}")));

        var result = Classify(csv, "staff.csv");

        Assert.Equal(4_000, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal(50, result.Hits.Count(static h => h.RuleId == ClassifierRuleIds.AuTfn));

        // Numbers past the ones kept as examples are still tax file numbers, and not something else.
        Assert.Equal([ClassifierRuleIds.AuTfn], result.UniqueRuleIds);
    }

    [Fact]
    public void LongOrCutJson_KeepsTheNameOfEachValue()
    {
        var filler = string.Join(',', Enumerable.Range(0, 5_000).Select(static i => $$"""{"id":{{i}},"note":"nothing"}"""));
        var whole = Text($$"""{"people":[{{filler}},{"tfn":"123456782"}]}""");
        Assert.Contains(ClassifierRuleIds.AuTfn, Classify(whole, "people.json").UniqueRuleIds);

        var deep = string.Concat(Enumerable.Repeat("""{"a":""", 30)) + """{"tfn":"123456782"}""" + new string('}', 30);
        Assert.Contains(ClassifierRuleIds.AuTfn, Classify(Text(deep), "deep.json").UniqueRuleIds);

        // An order number that happens to pass the check for a tax file number.
        var cut = Text($$$"""{"orders":[{"order_id":"123456782","card":{"tfn":"865414088"}},{"order_id":"{{{new string('x', DocumentExtractor.DefaultMaxBytes)}}}"}]}""");
        var result = Classify(cut, "orders.json");
        Assert.True(result.Truncated);
        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
    }
}
