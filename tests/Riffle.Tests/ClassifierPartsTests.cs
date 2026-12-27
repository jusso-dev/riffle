using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Where in a file something was found, in words that a person can follow to it.</summary>
public sealed class ClassifierPartsTests
{
    private const string TfnLine = "Tax file number: 123 456 782";

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    private static ClassificationResult Classify(byte[] content, string name) => AustralianClassifierEngine.ClassifyBuffer(content, name);

    private static string[] Names(ClassificationResult result) => result.FoundIn?.Select(static p => p.Name).ToArray() ?? [];

    private static byte[] Zip(params (string Name, string Text)[] files)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, text) in files)
            {
                using var entry = zip.CreateEntry(name).Open();
                entry.Write(Encoding.UTF8.GetBytes(text));
            }
        }

        return buffer.ToArray();
    }

    private static byte[] Workbook() => Zip(
        ("xl/workbook.xml", """<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Pay &amp; tax" sheetId="2" state="hidden" r:id="rId2"/><sheet name="Old" sheetId="3" state="veryHidden" r:id="rId9"/></sheets></workbook>"""),
        ("xl/_rels/workbook.xml.rels", """<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/><Relationship Id="rId9" Target="worksheets/sheet7.xml"/></Relationships>"""),
        ("xl/worksheets/sheet1.xml", Sheet("Email", "casey@example.com")),
        ("xl/worksheets/sheet2.xml", Sheet("TFN", "123 456 782", "865 414 088")),
        ("xl/worksheets/sheet7.xml", Sheet("TFN", "123 456 782")),
        ("xl/worksheets/sheet8.xml", Sheet("TFN", "123 456 782")));

    private static string Sheet(params string[] cells) =>
        $"<worksheet><sheetData>{string.Concat(cells.Select(static (c, i) => $"<row r=\"{i + 1}\"><c r=\"A{i + 1}\" t=\"inlineStr\"><is><t>{c}</t></is></c></row>"))}</sheetData></worksheet>";

    [Fact]
    public void Workbook_NamesEachSheetAndSaysWhichAreHidden()
    {
        var result = Classify(Workbook(), "staff.xlsx");

        Assert.Equal(["Hidden sheet 'Pay & tax'", "Hidden sheet 'Old'", "Sheet 8"], Names(result));
        Assert.Equal(3, result.FoundInCount);
        Assert.Equal(2, result.FoundIn![0].Counts[ClassifierRuleIds.AuTfn]);
        Assert.Equal(2, result.CountsByRule[ClassifierRuleIds.AuTfn]); // Each number counts once for the file, wherever it is.
    }

    [Fact]
    public void FileInsideAnother_IsNamedAllTheWayDown()
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var entry = zip.CreateEntry("hr/staff.xlsx").Open()) entry.Write(Workbook());
            using (var entry = zip.CreateEntry("notes.txt").Open()) entry.Write(Encoding.UTF8.GetBytes(TfnLine));
        }

        Assert.Equal(["hr/staff.xlsx > Hidden sheet 'Pay & tax'", "hr/staff.xlsx > Hidden sheet 'Old'", "hr/staff.xlsx > Sheet 8", "notes.txt"], Names(Classify(buffer.ToArray(), "backup.zip")));

        var mail = $"Subject: Hello\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{TfnLine}\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"backup.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(buffer.ToArray())}\r\n--b--\r\n";
        var names = Names(Classify(Encoding.UTF8.GetBytes(mail), "mail.eml"));
        Assert.Equal("backup.zip > hr/staff.xlsx > Hidden sheet 'Pay & tax'", names[0]);
        Assert.Contains("The main text", names);
    }

    [Theory]
    [InlineData("doc.pdf", "Page 1")]
    [InlineData("staff.xls", "Sheet '")]
    [InlineData("staff.ods", "Sheet '")]
    [InlineData("app.db", "Table 'staff'")]
    [InlineData("archive.mbox", "Message 70")]
    [InlineData("deck.pptx", "Slide 1")]
    public void RealDocument_NamesItsParts(string file, string expected) =>
        Assert.Contains(Names(Classify(Sample(file), file)), name => name.StartsWith(expected, StringComparison.Ordinal));

    [Fact]
    public async Task Finding_SaysWhereInTheFile()
    {
        var root = Directory.CreateTempSubdirectory("riffle-parts-");
        try
        {
            await File.WriteAllBytesAsync(Path.Combine(root.FullName, "staff.xlsx"), Workbook());
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));
            var scan = await engine.RunScanAsync();

            var finding = Assert.Single(scan.Findings);
            Assert.Equal("Hidden sheet 'Pay & tax'", finding.FoundIn![0].Name);
            Assert.EndsWith(",Hidden sheet 'Pay & tax'; Hidden sheet 'Old'; Sheet 8", Spreadsheets.Findings(scan.Findings, FindingSlaPolicy.Default()).TrimEnd(), StringComparison.Ordinal);
            Assert.EndsWith(",Hidden sheet 'Pay & tax'; Hidden sheet 'Old'; Sheet 8", Spreadsheets.Items(scan.Assets).TrimEnd(), StringComparison.Ordinal);
            using var line = System.Text.Json.JsonDocument.Parse(EvidenceExporter.ExportFindingsNdjson(scan.Findings));
            Assert.Equal("Hidden sheet 'Pay & tax'", line.RootElement.GetProperty("foundIn")[0].GetString());
            using var sarif = System.Text.Json.JsonDocument.Parse(SarifExporter.ExportFindingsSarif(scan.Findings));
            Assert.Equal("Hidden sheet 'Pay & tax'", sarif.RootElement.GetProperty("runs")[0].GetProperty("results")[0].GetProperty("locations")[0].GetProperty("logicalLocations")[0].GetProperty("fullyQualifiedName").GetString());
            Assert.Contains("- Hidden sheet 'Pay & tax': Tax file number (2)", engine.GetFindingTicketDraft(finding.Id)!.Description, StringComparison.Ordinal);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("hr.pdf")]
    [InlineData("hr.csv")]
    [InlineData("hr.tar")]
    [InlineData("hr.html")]
    public void TableRows_AreReadAsRowsWhateverTheTableIsCalled(string table)
    {
        var rows = Encoding.UTF8.GetBytes("{\"order_no\":865414088,\"tax_file_number\":\"123 456 782\"}\n");
        var result = AustralianClassifierEngine.ClassifyBuffer(rows, table, DiscoveredAsset.RowsType);
        Assert.Equal(("jsonl", 1), (result.FormatInspected, result.CountsByRule[ClassifierRuleIds.AuTfn]));
    }

    [Fact]
    public void PlainFile_HasNoParts()
    {
        Assert.Null(Classify(Encoding.UTF8.GetBytes(TfnLine), "notes.txt").FoundIn);
        Assert.Null(Classify(Encoding.UTF8.GetBytes("name,tfn\nCasey,123 456 782\n"), "staff.csv").FoundIn);
    }

    [Fact]
    public void KindThatIsTurnedOff_IsNotCountedInAnyPart()
    {
        var files = Enumerable.Range(0, 30).Select(static i => ($"{i:D2}.txt", i % 2 == 0 ? TfnLine : "Medicare card number: 2428 77910 1")).ToArray();
        var whole = Classify(Zip(files), "a.zip");
        Assert.Equal(20, whole.FoundIn!.Count);
        Assert.Equal(["00.txt", "01.txt", "02.txt"], Names(whole)[..3]); // As much in each, so in the order of the file.
        Assert.Equal(30, whole.FoundInCount);

        var kept = PolicyFilters.WithoutDataKinds(whole, [ClassifierRuleIds.AuMedicare]);
        Assert.All(kept.FoundIn!, static p => Assert.Equal([ClassifierRuleIds.AuTfn], p.Counts.Keys));
        Assert.Equal(20, kept.FoundInCount);
        Assert.Null(PolicyFilters.WithoutDataKinds(whole, [ClassifierRuleIds.AuMedicare, ClassifierRuleIds.AuTfn]).FoundIn);
    }
}
