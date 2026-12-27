using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Documents as people really save them: large, illustrated, templated, and edited.</summary>
public sealed class ClassifierDocumentTests
{
    private const string W = "xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"";
    private const string S = "xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"";
    private const string TfnLine = "Employee tax file number (TFN): 865 414 088";

    private static string Paragraph(string text) => $"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>";

    private static string Document(string body) => $"<w:document {W}><w:body>{body}</w:body></w:document>";

    private static byte[] Zip(params (string Name, byte[] Content)[] parts)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in parts)
            {
                using var stream = archive.CreateEntry(name).Open();
                stream.Write(content);
            }
        }

        return buffer.ToArray();
    }

    private static (string, byte[]) Part(string name, string content) => (name, Encoding.UTF8.GetBytes(content));

    private static (string, byte[]) Photo(int bytes) => ("word/media/image1.png", RandomNumberGenerator.GetBytes(bytes));

    private static ClassificationResult Classify(byte[] file, string name) => AustralianClassifierEngine.ClassifyBuffer(file, name);

    [Fact]
    public async Task WordDocumentWithAPhoto_IsReadInFullDuringAScan()
    {
        var root = Directory.CreateTempSubdirectory("riffle-docs-");
        try
        {
            var docx = Zip(Part("word/document.xml", Document(Paragraph(TfnLine))), Photo(DocumentExtractor.DefaultMaxBytes + 1), Part("word/header1.xml", $"<w:hdr {W}>{Paragraph("PROTECTED")}</w:hdr>"));
            Assert.True(docx.Length > DocumentExtractor.DefaultMaxBytes);
            await File.WriteAllBytesAsync(Path.Combine(root.FullName, "brief.docx"), docx);
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Files", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "local", RootPath: root.FullName)));

            var asset = Assert.Single((await engine.RunScanAsync()).Assets);

            Assert.Contains(ClassifierRuleIds.AuTfn, asset.Classification.UniqueRuleIds);
            Assert.Equal(PspfLevels.Protected, asset.Classification.Pspf.HighestLevel);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public void DocumentTooLargeToReadWhole_StillYieldsItsFirstParts()
    {
        var docx = Zip(Part("[Content_Types].xml", "<Types/>"), Part("word/document.xml", Document(Paragraph(TfnLine))), Photo(300_000));

        var result = Classify(docx[..200_000], "brief.docx");

        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.True(result.Truncated);
    }

    [Theory]
    [InlineData("form.docm")]
    [InlineData("form.dotx")]
    public void MacroFilesAndTemplates_AreReadLikeDocuments(string name) =>
        Assert.Contains(ClassifierRuleIds.AuTfn, Classify(Zip(Part("word/document.xml", Document(Paragraph(TfnLine)))), name).UniqueRuleIds);

    [Fact]
    public void ManyImages_DoNotCrowdOutTheHeader()
    {
        var parts = new List<(string, byte[])> { Part("word/document.xml", Document(Paragraph("Brief"))) };
        for (var i = 0; i < 200; i++) parts.Add(($"word/media/image{i}.png", [1, 2, 3]));
        parts.Add(Part("word/footer1.xml", $"<w:ftr {W}>{Paragraph("SECRET")}</w:ftr>"));

        Assert.Equal(PspfLevels.Secret, Classify(Zip([.. parts]), "brief.docx").Pspf.HighestLevel);
    }

    [Fact]
    public void TextDeletedWithTrackedChanges_IsStillFound()
    {
        var body = $"<w:p><w:del><w:r><w:delText>{TfnLine}</w:delText></w:r></w:del><w:r><w:t>Removed.</w:t></w:r></w:p>";

        Assert.Contains(ClassifierRuleIds.AuTfn, Classify(Zip(Part("word/document.xml", Document(body))), "brief.docx").UniqueRuleIds);
    }

    [Fact]
    public void FooterWithPageNumberField_IsReadAsAMarking()
    {
        const string footer = "<w:p><w:r><w:t>PROT</w:t></w:r><w:r><w:t>ECTED</w:t></w:r><w:r><w:tab/><w:t>Page </w:t></w:r><w:r><w:instrText> PAGE </w:instrText></w:r><w:r><w:t>2</w:t></w:r><w:r><w:t> of 9</w:t></w:r></w:p>";

        Assert.Equal(PspfLevels.Protected, Classify(Zip(Part("word/footer2.xml", $"<w:ftr {W}>{footer}</w:ftr>")), "brief.docx").Pspf.HighestLevel);
    }

    [Fact]
    public void WorkbookWithAnOversizedStringTable_KeepsTheStringsItCanRead()
    {
        // About 20 MB of shared strings, more than is read. Rows near the top still resolve.
        var strings = new StringBuilder($"<sst {S}><si><t>Name</t></si><si><t>Tax file number</t></si><si><t>Casey Lee</t></si><si><t>865 414 088</t></si>");
        var filler = $"<si><t>{new string('x', 2000)}</t></si>";
        for (var i = 0; i < 10_000; i++) strings.Append(filler);
        strings.Append("</sst>");
        const string sheet = $"<worksheet {S}><sheetData><row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\" t=\"s\"><v>1</v></c></row><row r=\"2\"><c r=\"A2\" t=\"s\"><v>2</v></c><c r=\"B2\" t=\"s\"><v>3</v></c></row></sheetData></worksheet>";

        var result = Classify(Zip(Part("xl/sharedStrings.xml", strings.ToString()), Part("xl/worksheets/sheet1.xml", sheet)), "staff.xlsx");

        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
    }

    [Theory]
    [InlineData("Card number", "4.111111111111111E15", ClassifierRuleIds.PaymentCardLuhn)]
    [InlineData("TFN", "865414088", ClassifierRuleIds.AuTfn)]
    public void NumbersStoredAsExcelValues_AreRecognised(string header, string stored, string rule)
    {
        var sheet = $"<worksheet {S}><sheetData><row r=\"1\"><c r=\"C1\" t=\"inlineStr\"><is><t>{header}</t></is></c></row><row r=\"2\"><c r=\"C2\"><v>{stored}</v></c></row></sheetData></worksheet>";

        Assert.Contains(rule, Classify(Zip(Part("xl/worksheets/sheet1.xml", sheet)), "staff.xlsx").UniqueRuleIds);
    }

    [Fact]
    public void OpenDocumentPageHeader_IsReadAsAMarking()
    {
        const string styles = "<office:document-styles xmlns:office=\"urn:o\" xmlns:text=\"urn:t\" xmlns:style=\"urn:s\"><office:master-styles><style:header><text:p>PROTECTED</text:p></style:header></office:master-styles></office:document-styles>";
        const string content = "<office:document-content xmlns:office=\"urn:o\" xmlns:text=\"urn:t\"><text:p>Brief</text:p></office:document-content>";

        Assert.Equal(PspfLevels.Protected, Classify(Zip(Part("content.xml", content), Part("styles.xml", styles)), "brief.odt").Pspf.HighestLevel);
    }

    [Theory]
    [InlineData("PROTECTED\n\nBrief for the Minister.\n\nPROTECTED\n", PspfLevels.Protected)]
    [InlineData("                    PROTECTED                    \n\nBrief\n", PspfLevels.Protected)]
    [InlineData("Brief\nPage 2 of 9          PROTECTED\n", PspfLevels.Protected)]
    [InlineData("Brief\nPROTECTED          2\n", PspfLevels.Protected)]
    [InlineData("PROTECTED CABINET\n\nBrief\n", PspfLevels.Protected)]
    [InlineData("PROTECTED//CABINET\n\nBrief\n", PspfLevels.Protected)]
    [InlineData("PROTECTED: Personal Privacy\n\nBrief\n", PspfLevels.Protected)]
    [InlineData("Classification: PROTECTED\n", PspfLevels.Protected)]
    [InlineData("Subject: Roster [SEC=PROTECTED]\n", PspfLevels.Protected)]
    [InlineData("SECRET AUSTEO\n\nBrief\n", PspfLevels.Secret)]
    [InlineData("TOP SECRET\n\nBrief\n\nTOP SECRET\n", PspfLevels.TopSecret)]
    [InlineData("OFFICIAL: Sensitive\n\nBrief\n", PspfLevels.OfficialSensitive)]
    [InlineData("OFFICIAL:Sensitive\r\n\r\nBrief\r\n", PspfLevels.OfficialSensitive)]
    [InlineData("OFFICIAL\n\nBrief\n", PspfLevels.Official)]
    public void ProtectiveMarking_IsRecognisedInItsUsualLayouts(string text, string level) =>
        Assert.Equal(level, AustralianClassifierEngine.ClassifyText(text, "brief.txt").Pspf.HighestLevel);

    [Theory]
    [InlineData("Your information is protected by law and kept secret.\n")]
    [InlineData("PROTECTED SPECIES LIST\n\nKoala, bilby\n")]
    [InlineData("This area contains PROTECTED wetlands.\n")]
    [InlineData("enum Access\n{\n    PUBLIC,\n    PRIVATE,\n    PROTECTED\n}\n")]
    [InlineData("    protected\n    string Name;\n")]
    [InlineData("SECRET=changeme\n")]
    [InlineData("export SECRET\n")]
    [InlineData("SECRET SANTA\n\nDraw names on Friday.\n")]
    [InlineData("OFFICIAL OPENING HOURS\n")]
    [InlineData("Page 3 of the PROTECTED\n")]
    public void OrdinaryText_IsNotMistakenForAMarking(string text) =>
        Assert.Null(AustralianClassifierEngine.ClassifyText(text, "notes.txt").Pspf.HighestLevel);

    private static readonly string Samples = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents"));

    private static ClassificationResult ClassifySample(string name) => Classify(File.ReadAllBytes(Path.Combine(Samples, name)), name);

    [Theory]
    [InlineData("doc.doc")]
    [InlineData("doc.docx")]
    [InlineData("doc.odt")]
    [InlineData("doc.pdf")]
    [InlineData("doc.rtf")]
    [InlineData("browser.pdf")]
    [InlineData("restricted.pdf")]
    public void DocumentSavedByARealApplication_GivesUpItsContents(string name)
    {
        var result = ClassifySample(name);

        Assert.Equal(PspfLevels.Protected, result.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuMedicare, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);

        // The bank details are labelled only by the column headings of a table.
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, result.UniqueRuleIds);
    }

    [Theory]
    [InlineData("deck.ppt")]
    [InlineData("deck.pptx")]
    [InlineData("deck.odp")]
    public void Presentation_GivesUpItsContents(string name)
    {
        var result = ClassifySample(name);

        Assert.Equal(PspfLevels.Protected, result.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
    }

    [Theory]
    [InlineData("staff.xls")]
    [InlineData("staff.xlsx")]
    [InlineData("staff.ods")]
    public void Workbook_GivesUpEveryColumn(string name)
    {
        var counts = ClassifySample(name).CountsByRule;

        Assert.Equal(2, counts[ClassifierRuleIds.AuTfn]);
        Assert.Equal(2, counts[ClassifierRuleIds.AuBsbAccount]);
        Assert.Equal(2, counts[ClassifierRuleIds.PaymentCardLuhn]);
    }

    [Fact]
    public void PdfThatNeedsAPassword_IsReportedAsNotInspected()
    {
        var result = ClassifySample("locked.pdf");

        Assert.Equal("pdf:password-protected", result.FormatInspected);
        Assert.Contains(result.Warnings, static w => w.Contains("password", StringComparison.Ordinal));
    }

    [Fact]
    public void ExcelPageHeader_IsReadAsAMarking()
    {
        const string sheet = $"<worksheet {S}><sheetData><row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData><headerFooter><oddHeader>&amp;C&amp;\"Arial,Bold\"&amp;14PROTECTED</oddHeader></headerFooter></worksheet>";

        Assert.Equal(PspfLevels.Protected, Classify(Zip(Part("xl/worksheets/sheet1.xml", sheet)), "staff.xlsx").Pspf.HighestLevel);
    }

    [Fact]
    public void Email_IsReadWithEveryBodyAndAttachment()
    {
        var result = ClassifySample("attached.eml");

        Assert.Equal(PspfLevels.Protected, result.Pspf.HighestLevel);
        Assert.False(result.Truncated); // The logo in the signature is not something that was sent.
        Assert.Contains(result.Hits, static h => h.RuleId == ClassifierRuleIds.AuMedicare); // The plain body, in Base64.
        Assert.Contains(result.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // The formatted body, two levels down.
        Assert.Equal(2, result.CountsByRule[ClassifierRuleIds.PaymentCardLuhn]); // The spreadsheet.

        // Names and subjects in other alphabets, and a file name long enough to be split into pieces.
        var text = DocumentExtractor.Extract(File.ReadAllBytes(Path.Combine(Samples, "attached.eml")), "attached.eml");
        Assert.Contains("Subject: Lương nhân viên: staff details for the café payroll run", text.Segments[0].Text, StringComparison.Ordinal);
        Assert.Contains("Casey Nguyễn", text.Segments[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void ForwardedEmail_IsReadAndItsLockedAttachmentIsNotCalledClean()
    {
        var result = ClassifySample("forwarded.eml");

        Assert.Contains(ClassifierRuleIds.AuPassport, result.UniqueRuleIds);
        Assert.True(result.Truncated);
        Assert.Contains(result.Warnings, static w => w.StartsWith("locked.pdf: ", StringComparison.Ordinal));
        var text = DocumentExtractor.Extract(File.ReadAllBytes(Path.Combine(Samples, "forwarded.eml")), "forwarded.eml");
        Assert.Contains(text.Segments, static s => s.Text.Contains("Renée", StringComparison.Ordinal));
        Assert.Contains("Subject: Card details", text.Segments[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Mailbox_IsReadToItsLastMessage()
    {
        var result = ClassifySample("archive.mbox");

        Assert.False(result.Truncated);
        Assert.Equal(2, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.All(result.Hits, static h => Assert.StartsWith("mbox:msg[70]:", h.SourceSegment, StringComparison.Ordinal));
        Assert.DoesNotContain(DocumentExtractor.Extract(File.ReadAllBytes(Path.Combine(Samples, "archive.mbox")), "archive.mbox").Segments, static s => s.Text.Contains(">From the desk", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Content-Type: text/plain\n\nTFN: 123 456 782")]
    [InlineData("TFN: 123 456 782")] // Only the text of a message.
    [InlineData("Subject: x\nContent-Type: multipart/mixed; boundary=\"b\"\n\n--b\nContent-Transfer-Encoding: base64\n\nVEZOOiAxMjMgNDU2IDc4Mg")] // Cut off before its end.
    [InlineData("Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nTFN: 123 456 782\n--b--\nfooter")]
    [InlineData("Subject: x\nContent-Type: text/plain; charset=made-up\n\nTFN: 123 456 782")]
    [InlineData("Subject: =?utf-8?B?VEZOOiAxMjMg?=\n =?utf-8?B?NDU2IDc4Mg==?=\n\nHello")]
    [InlineData("Subject: x\r\nContent-Type: text/plain;\r\n\tcharset=\"utf-16le\"\r\nContent-Transfer-Encoding: base64\r\n\r\nVABGAE4AOgAgADEAMgAzACAANAA1ADYAIAA3ADgAMgA=")]
    public void UnusualEmail_StillGivesUpItsText(string mail) =>
        Assert.Contains(ClassifierRuleIds.AuTfn, Classify(Encoding.UTF8.GetBytes(mail), "mail.eml").UniqueRuleIds);

    [Fact]
    public void WebPage_IsReadAsABrowserWould()
    {
        static IReadOnlyList<ExtractedSegment> Read(string html) => DocumentExtractor.Extract(Encoding.UTF8.GetBytes(html), "page.html").Segments;
        static string Rows(string html) => Assert.Single(Read(html), static s => s.Source == "csv:rows").Text.Trim().Split('\n')[^1]; // After the headings.

        // Rows and cells can be left open, and a table can sit in another that is only there for the layout.
        Assert.Equal("Order: 865414088 ; TFN: 123 456 782", Rows("<TABLE><TR><TH>Order<TH>TFN<TR><TD>865414088<TD>123 <b>456</b> 782</TABLE>"));
        Assert.Equal("Name: Casey ; TFN: 123456782", Rows("<table><tr><td>Hello,<br>see below.<table><tr><th>Name</th><th>TFN</th></tr><tr><td>Casey</td><td>123456782</td></tr></table>Regards</td></tr></table>"));
        Assert.Equal("Name: Casey ; TFN: 123456782", Rows("<table><tr><th>Name</th><th>TFN</th></tr><tr><td>Casey</td><td>&#49;&#50;3456782</td></tr>")); // Cut off.

        var text = Read("<p>If a < b, say so.</p><script>if (a < b) {}</script><table><tr><td>Tax file number:</td></tr></table> 123&nbsp;456&nbsp;782<style>p{}")[0].Text;
        Assert.Contains("If a < b, say so.", text, StringComparison.Ordinal);
        Assert.Contains("123 456 782", text, StringComparison.Ordinal);
        Assert.DoesNotContain("{}", text.Replace("p{}", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("page.html", "</")]
    [InlineData("page.html", "<table>")]
    [InlineData("page.html", "<script>")]
    [InlineData("data.xml", "<tr>")]
    [InlineData("data.xml", "<!--")]
    [InlineData("app.ini", "123 456 782 ")]
    [InlineData("people.jsonl", "a\n")]
    [InlineData("notes.txt", "OFFICIAL ")]
    public void FileMadeToTakeForEver_TakesSeconds(string name, string unit)
    {
        var content = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(unit, 600_000 / unit.Length)));

        var timer = System.Diagnostics.Stopwatch.StartNew();
        Classify(content, name);

        // Each of these took minutes, because the work grew with the square of the size.
        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(25), $"Took {timer.Elapsed}.");
    }

    [Fact]
    public void Archive_ThatWasNotReadInFullIsNeverCalledClean()
    {
        var locked = ("locked.pdf", File.ReadAllBytes(Path.Combine(Samples, "locked.pdf")));
        var plain = Part("notes.txt", "Nothing here.");
        Assert.False(Classify(Zip(plain), "a.zip").Truncated);
        Assert.True(Classify(Zip(plain, locked), "a.zip").Truncated);
        Assert.True(Classify(Zip(plain, Photo(5_000)), "a.zip").Truncated);

        // A damaged archive that gives up nothing was not inspected at all.
        var damaged = "PK\u0003\u0004"u8.ToArray().Concat(RandomNumberGenerator.GetBytes(300)).ToArray();
        Assert.False(DocumentExtractor.CouldInspect(Classify(damaged, "a.zip").FormatInspected));
        byte[] gzip = [0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0, 0, 3, .. RandomNumberGenerator.GetBytes(300)];
        Assert.False(DocumentExtractor.CouldInspect(Classify(gzip, "a.gz").FormatInspected));
        Assert.False(DocumentExtractor.CouldInspect("gzip:pdf:no-text"));
        Assert.True(DocumentExtractor.CouldInspect("gzip:csv"));
    }

    [Fact]
    public void OutlookMessage_IsReadWithItsMarkingAndAttachment()
    {
        var message = CompoundFileBuilder.Build(new Dictionary<string, byte[]>
        {
            ["__properties_version1.0"] = new byte[32],
            ["__substg1.0_0037001F"] = Encoding.Unicode.GetBytes("Payroll exceptions"),
            ["__substg1.0_007D001F"] = Encoding.Unicode.GetBytes("From: casey@agency.gov.au\r\nX-Protective-Marking: VER=2018.4, NS=gov.au,\r\n SEC=PROTECTED\r\n"),
            ["__substg1.0_1000001F"] = Encoding.Unicode.GetBytes("Medicare card number: 2428 77910 1"),
            ["__attach_version1.0_#00000000/__substg1.0_3707001F"] = Encoding.Unicode.GetBytes("staff.docx"),
            ["__attach_version1.0_#00000000/__substg1.0_37010102"] = Zip(Part("word/document.xml", Document(Paragraph(TfnLine))), Photo(20_000)),
        });

        var result = Classify(message, "exceptions.msg");

        Assert.Equal("msg", result.FormatInspected);
        Assert.Equal(PspfLevels.Protected, result.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuMedicare, result.UniqueRuleIds);
        Assert.Contains(result.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn && h.SourceSegment.Contains("staff.docx", StringComparison.Ordinal));
    }

    [Fact]
    public void PasswordProtectedOfficeFile_IsReportedAsNotInspected() =>
        Assert.Equal("ooxml:password-protected", Classify(CompoundFileBuilder.Build(new() { ["EncryptedPackage"] = new byte[64] }), "brief.docx").FormatInspected);

    /// <summary>
    /// The list of sectors in an Office 97 file can point back at itself. Followed without a limit, one small
    /// file used 16 GB and ended the scan of everything else.
    /// </summary>
    [Fact]
    public void OfficeFileThatPointsBackAtItself_UsesNoMoreMemoryThanItsSize()
    {
        var file = File.ReadAllBytes(Path.Combine(Samples, "doc.doc"));
        BitConverter.TryWriteBytes(file.AsSpan(30), (ushort)16); // The largest sectors.
        BitConverter.TryWriteBytes(file.AsSpan(68), 0); // The list goes on in the first sector...
        var padded = new byte[4 * 65536];
        file.AsSpan(0, Math.Min(file.Length, padded.Length)).CopyTo(padded);
        BitConverter.TryWriteBytes(padded.AsSpan((2 * 65536) - 4), 0); // ...and that sector says so too.

        var before = GC.GetAllocatedBytesForCurrentThread();
        DocumentExtractor.Extract(padded, "doc.doc");

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 100 * 1024 * 1024);
    }

    /// <summary>Damage must be survived by the readers themselves, not only by the catch-all around them.</summary>
    [Fact]
    public void DamagedDocuments_NeverFailOrHang()
    {
        var random = new Random(20261226);
        var samples = Directory.GetFiles(Samples).Where(static f => !f.EndsWith(".md", StringComparison.Ordinal)).Select(static f => (Name: Path.GetFileName(f), Data: File.ReadAllBytes(f))).ToList();
        for (var i = 0; i < 1_500; i++)
        {
            var (name, original) = samples[i % samples.Count];
            var data = (byte[])original.Clone();
            if (i % 3 == 0) data = data[..random.Next(1, data.Length)];
            else for (var n = random.Next(1, 30); n > 0; n--) data[random.Next(i % 3 == 1 ? Math.Min(2048, data.Length) : data.Length)] = (byte)random.Next(256);

            var error = Record.Exception(() => DocumentExtractor.ExtractContent(data, name, null, DocumentExtractor.DefaultMaxBytes, new ReadingAllowance()));
            Assert.True(error is null, $"{name}, round {i}: {error}");
        }
    }
}
