using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>What an Office file holds out of sight: other files, the rows behind a pivot table, macros and more.</summary>
public sealed class OfficeExtrasTests
{
    private const string Main = "xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"";
    private const string Drawing = "xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"";
    private const string Document = "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:p><w:r><w:t>See below.</w:t></w:r></w:p></w:document>";
    private const string Sheet = $"<worksheet {Main}><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>TFN</t></is></c></row><row r=\"2\"><c r=\"A2\"><v>123456782</v></c></row></sheetData></worksheet>";

    private static byte[] Zip(params (string Name, byte[] Content)[] parts)
    {
        using var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in parts)
            {
                using var part = zip.CreateEntry(name).Open();
                part.Write(content);
            }
        }

        return file.ToArray();
    }

    private static (string, byte[]) Part(string name, string text) => (name, Encoding.UTF8.GetBytes(text));

    private static byte[] Workbook => Zip(Part("xl/workbook.xml", "<workbook/>"), Part("xl/worksheets/sheet1.xml", Sheet));

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    private static ClassificationResult Classify(byte[] content, string name) => AustralianClassifierEngine.ClassifyBuffer(content, name);

    /// <summary>The place where the only tax file number in a file is.</summary>
    private static string? PlaceOfTheNumber(byte[] content, string name)
    {
        var result = Classify(content, name);
        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        return Assert.Single(result.FoundIn!).Name;
    }

    [Theory]
    [InlineData("a.docx", "word/document.xml", "word/embeddings/Microsoft_Excel_Worksheet.xlsx", "Embedded Microsoft_Excel_Worksheet.xlsx > Sheet 1")]
    [InlineData("a.pptx", "ppt/presentation.xml", "ppt/embeddings/Workbook1.xlsx", "Embedded Workbook1.xlsx > Sheet 1")]
    [InlineData("a.odt", "content.xml", "Object 1.xlsx", "Embedded Object 1.xlsx > Sheet 1")]
    public void WorkbookBehindAChart_IsRead(string name, string main, string embedded, string place)
    {
        Assert.Equal(place, PlaceOfTheNumber(Zip(Part(main, Document), (embedded, Workbook)), name));
    }

    [Fact]
    public void FileWithAnotherEnding_IsReadAsWhatItIs()
    {
        Assert.Equal("Sheet 1", PlaceOfTheNumber(Workbook, "pay.xlsx.bak"));

        const string sheet = "<d><table name=\"Pay\"><table-row><table-cell><p>TFN</p></table-cell></table-row><table-row><table-cell><p>123456782</p></table-cell></table-row></table></d>";
        var file = Zip(Part("mimetype", "application/vnd.oasis.opendocument.spreadsheet"), Part("content.xml", sheet), ("Thumbnails/thumbnail.png", [0x89, 0x50, 0x4E, 0x47]));
        foreach (var name in new[] { "pay.ods", "pay.ots", "pay.old" })
        {
            Assert.Equal("Sheet 'Pay'", PlaceOfTheNumber(file, name));
            Assert.False(Classify(file, name).Truncated);
        }
    }

    [Theory]
    [InlineData("xl/drawings/drawing1.xml", $"<d {Drawing}><a:p><a:r><a:t>TFN 123 456 782</a:t></a:r></a:p></d>", "Text box")]
    [InlineData("xl/threadedComments/threadedComment1.xml", "<ThreadedComments><threadedComment ref=\"A1\"><text>TFN 123 456 782</text></threadedComment></ThreadedComments>", "Comments")]
    [InlineData("xl/diagrams/data1.xml", $"<d {Drawing}><a:p><a:r><a:t>TFN 123 456 782</a:t></a:r></a:p></d>", "Diagram")]
    [InlineData("xl/charts/chart1.xml", "<c><tx><v>TFN 123 456 782</v></tx></c>", "Chart")]
    [InlineData("xl/externalLinks/externalLink1.xml", "<externalLink><externalBook><sheetDataSet><sheetData sheetId=\"0\"><row r=\"1\"><cell r=\"A1\" t=\"str\"><v>TFN</v></cell></row><row r=\"2\"><cell r=\"A2\"><v>123456782</v></cell></row></sheetData></sheetDataSet></externalBook></externalLink>", "Values kept from another workbook")]
    [InlineData("customXml/item1.xml", "<form><TaxFileNumber>123456782</TaxFileNumber></form>", "Form data")]
    [InlineData("docProps/core.xml", "<p><title>TFN 123 456 782</title></p>", "Document properties")]
    [InlineData("xl/worksheets/_rels/sheet1.xml.rels", "<Relationships><Relationship Id=\"rId1\" Target=\"https://forms.example.gov.au/?tfn=123456782\" TargetMode=\"External\"/></Relationships>", "Links")]
    public void PartsBesideTheSheets_AreRead(string part, string content, string place) =>
        Assert.Equal(place, PlaceOfTheNumber(Zip(Part("xl/worksheets/sheet1.xml", $"<worksheet {Main}/>"), Part(part, content)), "a.xlsx"));

    [Fact]
    public void PivotTable_KeepsTheRowsItWasMadeFrom()
    {
        const string definition = $"<pivotCacheDefinition {Main}><cacheFields><cacheField name=\"Name\"><sharedItems><s v=\"Casey\"/><s v=\"Robin\"/></sharedItems></cacheField><cacheField name=\"TFN\"><sharedItems/></cacheField><cacheField name=\"Total\" databaseField=\"0\"/><cacheField name=\"Order\"><sharedItems/></cacheField></cacheFields></pivotCacheDefinition>";
        const string records = $"<pivotCacheRecords {Main}><r><x v=\"1\"/><n v=\"123456782\"/><n v=\"865414088\"/></r><r><x v=\"0\"/><m/><n v=\"4.59599230E8\"/></r></pivotCacheRecords>";
        var file = Zip(Part("xl/worksheets/sheet1.xml", $"<worksheet {Main}/>"), Part("xl/pivotCache/pivotCacheDefinition1.xml", definition), Part("xl/pivotCache/pivotCacheRecords1.xml", records));

        Assert.Equal("Rows kept by a pivot table", PlaceOfTheNumber(file, "a.xlsx"));
        Assert.Equal("Name: Robin ; TFN: 123456782 ; Order: 865414088\nName: Casey ; Order: 459599230\n", Assert.Single(DocumentExtractor.Extract(file, "a.xlsx", null).Segments).Text);

        // Without its rows, the file still has the values that repeat.
        var alone = Zip(Part("xl/worksheets/sheet1.xml", $"<worksheet {Main}/>"), Part("xl/pivotCache/pivotCacheDefinition1.xml", definition));
        Assert.Equal("Name: Casey\nName: Robin\n", Assert.Single(DocumentExtractor.Extract(alone, "a.xlsx", null).Segments).Text);
    }

    [Fact]
    public void DataThatRiffleCannotOpen_IsSaidToBeUnread()
    {
        var result = Classify(Zip(Part("xl/worksheets/sheet1.xml", Sheet), ("xl/model/item.data", new byte[64])), "a.xlsx");
        Assert.True(result.Truncated);
        Assert.Contains(result.Warnings, static w => w.StartsWith("The data model of the workbook was not read", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("a.docx", "word/document.xml", "word/media/image1.jpeg")]
    [InlineData("a.pptx", "ppt/slides/slide1.xml", "ppt/media/image1.png")]
    [InlineData("a.odt", "content.xml", "Pictures/10.jpg")]
    public void DocumentThatIsMostlyAPhoto_IsNotCalledClean(string name, string main, string picture)
    {
        var photo = new byte[60_000];
        var result = Classify(Zip(Part(main, Document), (picture, photo)), name);
        Assert.True(result.Truncated);
        Assert.Equal(["It holds 1 picture and hardly any text. The text in it was not read"], result.Warnings);

        // A logo, or pictures in a document with something to say, are as they should be.
        Assert.False(Classify(Zip(Part(main, Document), (picture, photo[..5_000])), name).Truncated);
        var longer = Document.Replace("See below.", string.Concat(Enumerable.Repeat("We met and spoke about the plan. ", 20)), StringComparison.Ordinal);
        Assert.False(Classify(Zip(Part(main, longer), (picture, photo)), name).Truncated);
    }

    [Fact]
    public void PasswordInADatabaseConnection_IsFound()
    {
        const string connection = "<connections><connection id=\"1\"><dbPr connection=\"Provider=SQLOLEDB;Data Source=db01.corp.example;User ID=app;Password=k9P3mX7qR2vT8wZ4\" command=\"SELECT 1\"/></connection></connections>";
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, Classify(Zip(Part("xl/worksheets/sheet1.xml", $"<worksheet {Main}/>"), Part("xl/connections.xml", connection)), "a.xlsx").UniqueRuleIds);
    }

    // ─── Binary workbooks ────────────────────────────────────────────────────

    private static byte[] Row(int kind, params byte[][] content)
    {
        var body = content.SelectMany(static c => c).ToArray();
        return [.. kind < 128 ? new[] { (byte)kind } : [(byte)(kind & 0x7F | 0x80), (byte)(kind >> 7)], (byte)(body.Length & 0x7F | 0x80), (byte)(body.Length >> 7), .. body];
    }

    private static byte[] Words(string text) => [.. BitConverter.GetBytes(text.Length), .. Encoding.Unicode.GetBytes(text)];

    private static byte[] Cell(int column) => [.. BitConverter.GetBytes(column), 0, 0, 0, 0];

    private static byte[] BinaryWorkbook()
    {
        byte[] start(int number) => Row(0, BitConverter.GetBytes(number), new byte[21]);
        byte[][] sheet =
        [
            start(0), Row(7, Cell(0), BitConverter.GetBytes(0)),
            start(2), Row(6, Cell(0), Words("Name")), Row(7, Cell(1), BitConverter.GetBytes(1)), Row(6, Cell(2), Words("Order")),
            start(3), Row(6, Cell(0), Words("Casey")), Row(5, Cell(1), BitConverter.GetBytes(123456782d)), Row(2, Cell(2), BitConverter.GetBytes((86541408 << 2) | 2)), Row(4, Cell(3), [1]),
            Row(479, [0, 0], Words("&C&\"Arial\"&8Page one"), BitConverter.GetBytes(-1)),
        ];
        return Zip(
            ("xl/workbook.bin", Row(156, BitConverter.GetBytes(1), BitConverter.GetBytes(1), Words("rId1"), Words("Pay"))),
            Part("xl/_rels/workbook.bin.rels", "<Relationships><Relationship Id=\"rId1\" Target=\"worksheets/sheet1.bin\"/></Relationships>"),
            ("xl/sharedStrings.bin", [.. Row(19, [0], Words("Staff")), .. Row(19, [0], Words("TFN"))]),
            ("xl/worksheets/sheet1.bin", sheet.SelectMany(static r => r).ToArray()),
            ("xl/worksheets/binaryIndex1.bin", [42, 0]),
            ("xl/comments1.bin", Row(637, [0], Words("Medicare 2428 77813 2"))));
    }

    [Fact]
    public void BinaryWorkbook_IsReadLikeAnyOther()
    {
        var segments = DocumentExtractor.Extract(BinaryWorkbook(), "pay.xlsb", null).Segments;
        Assert.Equal("Staff\ncol1: Name ; col2: TFN ; col3: Order\nName: Casey ; TFN: 123456782 ; Order: 86541408 ; col4: TRUE\n", segments[0].Text);
        Assert.Equal("Hidden sheet 'Pay'", segments[0].Place);
        Assert.Contains(segments, static s => s.Text.Trim() == "Page one");

        var result = Classify(BinaryWorkbook(), "pay.xlsb");
        Assert.Equal((1, 1), (result.CountsByRule[ClassifierRuleIds.AuTfn], result.CountsByRule[ClassifierRuleIds.AuMedicare]));
        Assert.False(result.Truncated);
        Assert.Empty(result.Warnings);
    }

    // ─── Office 97 to 2003, and macros ───────────────────────────────────────

    private static Dictionary<string, byte[]> StreamsOf(string sample, string folder = "")
    {
        var file = CompoundFile.TryOpen(Sample(sample))!;
        return file.Streams.ToDictionary(s => folder + s, file.Read);
    }

    private static byte[] Compound(params IEnumerable<KeyValuePair<string, byte[]>> streams) => CompoundFileBuilder.Build(new Dictionary<string, byte[]>(streams));

    [Fact]
    public void DocumentsPlacedInAnOldFile_AreRead()
    {
        var both = Compound([.. StreamsOf("doc.doc"), .. StreamsOf("staff.xls", "ObjectPool/_12/"), .. StreamsOf("staff.xls", "ObjectPool/_12/MBD01/"), new("ObjectPool/_34/Package", Workbook), new("ObjectPool/_56/\u0001Ole10Native", Native("notes.txt", "TFN 865 414 088"))]);
        var places = DocumentExtractor.Extract(both, "a.doc", null).Segments.Select(static s => s.Place).ToList();

        Assert.Contains("Embedded document 1 > Sheet 'staff'", places);
        Assert.Contains("Embedded document 1 > Embedded document 1 > Sheet 'staff'", places);
        Assert.Contains("Embedded document 2 > document > Sheet 1", places);
        Assert.Contains("Embedded document 3 > notes.txt", places);
    }

    /// <summary>A file of any kind, as Windows wraps it.</summary>
    private static byte[] Native(string name, string content) =>
        [0, 0, 0, 0, 2, 0, .. Encoding.Latin1.GetBytes($"{name}\0C:\\Users\\casey\\{name}\0"), 0, 0, 3, 0, .. BitConverter.GetBytes(3), 0x61, 0x62, 0, .. BitConverter.GetBytes(content.Length), .. Encoding.Latin1.GetBytes(content), 0, 0];

    /// <summary>Packs text as Office does for macros, but without repeating anything.</summary>
    private static byte[] Pack(byte[] text) =>
        [1, .. text.Chunk(3_000).SelectMany(static chunk => chunk.Chunk(8).SelectMany(static eight => (byte[])[0, .. eight]).ToArray() is var body ? (byte[])[.. BitConverter.GetBytes((ushort)(0xB000 | (body.Length - 1))), .. body] : [])];

    private static Dictionary<string, byte[]> Macros(string folder)
    {
        static byte[] Entry(int kind, byte[] content) => [.. BitConverter.GetBytes((ushort)kind), .. BitConverter.GetBytes(content.Length), .. content];
        var directory = (byte[])[.. Entry(1, new byte[4]), 9, 0, 4, 0, 0, 0, 1, 2, 3, 4, 5, 6, .. Entry(0x1A, "Module1"u8.ToArray()), .. Entry(0x31, BitConverter.GetBytes(7))];
        const string source = "Sub Refresh()\r\n  ' Do not change\r\n  Set c = CreateObject(\"ADODB.Connection\")\r\n  c.Open \"Provider=SQLOLEDB;Data Source=db01.corp.example;User ID=app;Password=k9P3mX7qR2vT8wZ4\"\r\nEnd Sub\r\n";
        return new() { [$"{folder}VBA/dir"] = Pack(directory), [$"{folder}VBA/Module1"] = [.. new byte[7], .. Pack(Encoding.Latin1.GetBytes(source))] };
    }

    [Theory]
    [InlineData("a.doc", "Macros/")]
    [InlineData("a.xls", "_VBA_PROJECT_CUR/")]
    [InlineData("a.docm", "")]
    [InlineData("a.xlsm", "")]
    [InlineData("a.pptm", "")]
    public void PasswordInAMacro_IsFound(string name, string folder)
    {
        var project = Compound(Macros(folder));
        var file = name switch
        {
            "a.doc" => Compound([.. StreamsOf("doc.doc"), .. Macros(folder)]),
            "a.xls" => Compound([.. StreamsOf("staff.xls"), .. Macros(folder)]),
            "a.docm" => Zip(Part("word/document.xml", Document), ("word/vbaProject.bin", project)),
            "a.xlsm" => Zip(Part("xl/worksheets/sheet1.xml", Sheet), ("xl/vbaProject.bin", project)),
            _ => Zip(Part("ppt/slides/slide1.xml", Document), ("ppt/vbaProject.bin", project)),
        };

        var result = Classify(file, name);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, result.UniqueRuleIds);
        Assert.Contains(result.FoundIn!, static f => f.Name == "Macros > Module1.bas");
        Assert.Empty(result.Warnings);
    }

    [Fact]
    public void ObjectsInRtf_AreRead()
    {
        static byte[] Field(string text) => [.. BitConverter.GetBytes(text.Length + 1), .. Encoding.Latin1.GetBytes(text), 0];
        static string Rtf(string program, byte[] data) =>
            $"{{\\rtf1 See the sheet.{{\\object\\objemb{{\\*\\objclass {program}}}{{\\*\\objdata {string.Join("\r\n", Convert.ToHexStringLower([1, 5, 0, 0, 2, 0, 0, 0, .. Field(program), 0, 0, 0, 0, 0, 0, 0, 0, .. BitConverter.GetBytes(data.Length), .. data]).Chunk(80).Select(static c => new string(c)))}}}}}}}";

        Assert.Equal("Embedded document 1 > Sheet 1", PlaceOfTheNumber(Encoding.Latin1.GetBytes(Rtf("Excel.Sheet.12", Workbook)), "a.rtf"));
        Assert.Equal("Embedded document 1 > Sheet 1", PlaceOfTheNumber(Encoding.Latin1.GetBytes($"{{\\rtf1 {{\\*\\objdata 01050000 {Convert.ToHexString(Workbook)}}}}}"), "a.rtf"));
        Assert.Equal("Embedded notes.txt", PlaceOfTheNumber(Encoding.Latin1.GetBytes(Rtf("Package", Native("notes.txt", "TFN 865 414 088")[4..])), "a.rtf"));
    }

    [Fact]
    public void MacrosInOpenDocument_AreRead()
    {
        var file = Zip(
            Part("content.xml", "<d><p>Hello</p></d>"),
            Part("Basic/Standard/script-lb.xml", "<library/>"),
            Part("Basic/Standard/Module1.xml", "<module>c = &quot;Provider=SQLOLEDB;Data Source=db01.corp.example;User ID=app;Password=k9P3mX7qR2vT8wZ4&quot;</module>"),
            Part("Scripts/python/load.py", "# TFN 123 456 782\n"));
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, Classify(file, "a.odt").UniqueRuleIds);
        Assert.Equal(["Macros > Module1.bas", "Macros > load.py"], Classify(file, "a.odt").FoundIn!.Select(static f => f.Name).Order(StringComparer.Ordinal));
    }

    /// <summary>The example that Microsoft gives for this kind of compression.</summary>
    [Fact]
    public void MacroThatRepeatsItself_IsUnpacked() =>
        Assert.Equal(
            "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa",
            Encoding.Latin1.GetString(MacroReader.Unpack(Convert.FromHexString("012FB00023616161626364658266007061676869" + "6A013808616B6C00306D6E6F700671027004107273747576107778797A003C"))));

    [Fact]
    public void DamagedFiles_AreReadAsFarAsTheyGo()
    {
        var random = new Random(9);
        (string Name, byte[] Content)[] files = [("a.xlsb", BinaryWorkbook()), ("a.doc", Compound([.. StreamsOf("doc.doc"), .. StreamsOf("staff.xls", "ObjectPool/_12/"), .. Macros("Macros/")])), ("a.bin", Compound(Macros(string.Empty)))];
        for (var i = 0; i < 600; i++)
        {
            var (name, whole) = files[i % files.Length];
            var data = whole.ToArray();
            for (var n = random.Next(1, 30); n > 0; n--) data[random.Next(data.Length)] = (byte)random.Next(256);
            Assert.Null(Record.Exception(() => DocumentExtractor.Extract(data, name, null)));
        }

        // The parts of a workbook are packed, so damage to them has to be tried on its own.
        for (var i = 0; i < 20_000; i++)
        {
            var part = new byte[random.Next(1, 200)];
            random.NextBytes(part);
            Assert.Null(Record.Exception(() => (BinaryWorkbookReader.ReadWorksheet(part, [], 1_000).Rows, BinaryWorkbookReader.ReadSharedStrings(part), BinaryWorkbookReader.ReadComments(part), BinaryWorkbookReader.ReadSheetNames(part, new Dictionary<string, string>()))));
            Assert.Null(Record.Exception(() => MacroReader.Unpack([1, .. part])));
        }
    }
}
