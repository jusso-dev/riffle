using System.Diagnostics;
using System.Text.RegularExpressions;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Tables in PDF files, which only say where each piece of text goes.</summary>
public sealed class PdfTablesTests
{
    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    private static PlacedText At(double from, double down, string text) => new(text, from, from + (text.Length * 5), down, 10);

    /// <summary>
    /// Sixty people on two pages, with the headings only on the first. Some names run into the next column, and the
    /// numbers are at the right of theirs. About one order number in eleven passes the check for a tax file number.
    /// </summary>
    [Theory]
    [InlineData("pay-report.pdf", "TFN")]
    [InlineData("pay-listing.pdf", "TAX FILE NUMBER")]
    public void EveryNumber_IsUnderItsOwnHeadingOnEveryPage(string name, string heading)
    {
        Assert.Equal(5, AustralianClassifierEngine.ClassifyBuffer(Sample(name), name, null).CountsByRule[ClassifierRuleIds.AuTfn]);

        var rows = string.Concat(DocumentExtractor.Extract(Sample(name), name, null).Segments.Where(static s => s.Source.EndsWith(":csv:rows", StringComparison.Ordinal)).Select(static s => s.Text));
        Assert.Equal(60, Regex.Count(rows, $@"\n?id: \d{{4}} ; name: [A-Z][a-z]+ [A-Z][a-z]+ ; {heading}: (?:none|\d[\d ]+) ; order no: \d{{9}} ; amount: [\d.]+\n", RegexOptions.IgnoreCase));
    }

    /// <summary>Pages of a letter, with scanned forms behind it. Only the letter can be read.</summary>
    [Theory]
    [InlineData("text scan scan", "2 of its 3 pages are pictures, such as a scan. Riffle does not read text in pictures")]
    [InlineData("text stamped", "1 of its 2 pages is a picture, such as a scan. Riffle does not read text in pictures")]
    [InlineData("text strips", "1 of its 2 pages is a picture, such as a scan. Riffle does not read text in pictures")]
    [InlineData("text logo", null)]
    [InlineData("text readable", null)]
    public void ScannedPages_AreSaidToBeUnread(string pages, string? warning)
    {
        const string letter = "BT /F1 12 Tf 50 700 Td (Please find the signed forms attached. We checked each of them with the applicant.) Tj ET ";
        const string scan = "q 595 0 0 842 0 0 cm /Im1 Do Q ";
        var file = Pdf([.. pages.Split(' ').Select(static p => p switch
        {
            "scan" => scan,
            "stamped" => scan + "BT /F1 9 Tf 50 20 Td (Page 2 of 2) Tj ET",
            "strips" => string.Concat(Enumerable.Range(0, 10).Select(static i => $"q 595 0 0 84 0 {i * 84} cm /Im1 Do Q ")),
            "logo" => letter + "q 60 0 0 60 50 750 cm /Im1 Do Q",
            "readable" => scan + letter, // The scanner added the text it could make out.
            _ => letter,
        })]);

        var result = AustralianClassifierEngine.ClassifyBuffer(file, "letter.pdf", null);
        Assert.Equal(warning is null ? [] : [warning], result.Warnings);
        Assert.Equal(warning is not null, result.Truncated);
    }

    private static byte[] Pdf(string[] pages)
    {
        var parts = new List<string> { "<</Type/XObject/Subtype/Image/Width 1/Height 1/ColorSpace/DeviceGray/BitsPerComponent 8/Length 1>>stream\nx\nendstream", "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>" };
        var list = parts.Count + (pages.Length * 2) + 1;
        foreach (var page in pages)
        {
            parts.Add($"<</Length {page.Length}>>stream\n{page}\nendstream");
            parts.Add($"<</Type/Page/Parent {list} 0 R/MediaBox[0 0 595 842]/Contents {parts.Count} 0 R/Resources<</Font<</F1 2 0 R>>/XObject<</Im1 1 0 R>>>>>>");
        }

        parts.Add($"<</Type/Pages/Count {pages.Length}/Kids[{string.Join(' ', pages.Select(static (_, i) => $"{4 + (i * 2)} 0 R"))}]>>");
        parts.Add($"<</Type/Catalog/Pages {list} 0 R>>");
        return System.Text.Encoding.Latin1.GetBytes($"%PDF-1.4\n{string.Concat(parts.Select(static (p, i) => $"{i + 1} 0 obj\n{p}\nendobj\n"))}trailer<</Size {parts.Count + 1}/Root {parts.Count} 0 R>>\n%%EOF");
    }

    [Fact]
    public void TextInTwoColumns_IsNotATable()
    {
        var page = Enumerable.Range(0, 30).SelectMany(static i => new[]
        {
            At(0, i * 12, $"This is line {i} of a long story that goes on down the page"),
            At(320, i * 12, $"and this is line {i} of the other column beside the first"),
        });
        Assert.Empty(new PdfTables().Read(page));
    }

    [Fact]
    public void AnotherTableOnTheNextPage_DoesNotTakeTheHeadingsOfTheFirst()
    {
        var tables = new PdfTables();
        Assert.EndsWith("Name: Casey ; TFN: 123456782\n", tables.Read([At(0, 0, "Name"), At(100, 0, "TFN"), At(0, 12, "Robin"), At(100, 12, "none"), At(0, 24, "Casey"), At(100, 24, "123456782")]), StringComparison.Ordinal);
        Assert.Equal("Name: Alex ; TFN: 865414088\nName: Kim ; TFN: none\n", tables.Read([At(0, 0, "Alex"), At(100, 0, "865414088"), At(0, 12, "Kim"), At(100, 12, "none")]));

        var other = tables.Read([At(0, 0, "Room"), At(50, 0, "Desk"), At(90, 0, "Parcel"), At(0, 12, "10001"), At(50, 12, "20002"), At(90, 12, "112474082"), At(0, 24, "10003"), At(50, 24, "20004"), At(90, 24, "459599230")]);
        Assert.EndsWith("Room: 10003 ; Desk: 20004 ; Parcel: 459599230\n", other, StringComparison.Ordinal);
    }

    [Fact]
    public void PageMadeToTakeForEver_TakesSeconds()
    {
        var clock = Stopwatch.StartNew();
        new PdfTables().Read(Enumerable.Range(0, 2_000_000).Select(static i => At(i % 1_000 * 7, i / 1_000, "a"))); // Too many to be a page.
        new PdfTables().Read(Enumerable.Range(0, 49_000).Select(static i => At(i % 490 * 7, i / 490 * 12, "a")));
        new PdfTables().Read(Enumerable.Range(0, 49_000).Select(static i => At(i * 5, 0, "a"))); // One endless line.
        Assert.InRange(clock.Elapsed.TotalSeconds, 0, 20);
    }
}
