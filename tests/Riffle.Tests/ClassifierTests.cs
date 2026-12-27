using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

public sealed class ClassifierTests
{
    [Fact]
    public void ACustomRuleThatCannotFinishIsNeverMistakenForNoMatch()
    {
        var slow = new CustomClassifierRule("slow", "Case numbers", "^(a+)+$", Severities.High);
        var result = AustralianClassifierEngine.ClassifyText(new string('a', 5_000) + "!", "notes.txt", options: new ClassifyOptions(CustomRules: [slow]));

        Assert.True(result.Truncated);
        Assert.Equal("Your rule 'Case numbers' took too long, so not all of the text was checked against it", Assert.Single(result.Warnings));
        Assert.False(AustralianClassifierEngine.ClassifyText("nothing", "notes.txt", options: new ClassifyOptions(CustomRules: [slow])).Truncated);
    }

    [Fact]
    public void AustralianChecksums_ValidateTruePositivesAndRejectInvalidDigits()
    {
        // TFN (ATO mod-11)
        Assert.True(AustralianChecksums.ValidateAuTfn("123 456 782"));
        Assert.True(AustralianChecksums.ValidateAuTfn("865414088"));
        Assert.False(AustralianChecksums.ValidateAuTfn("123 456 789"));
        Assert.False(AustralianChecksums.ValidateAuTfn("000 000 000"));

        // Medicare (mod-10 + optional IRN)
        Assert.True(AustralianChecksums.ValidateAuMedicare("2428 77910 1"));
        Assert.True(AustralianChecksums.ValidateAuMedicare("2428 77910 1/2"));
        Assert.True(AustralianChecksums.ValidateAuMedicare("6000 00006 1"));
        Assert.False(AustralianChecksums.ValidateAuMedicare("6000 00002 1"));
        Assert.False(AustralianChecksums.ValidateAuMedicare("1428 77910 1")); // first digit must be 2-6

        // ABN (ATO mod-89)
        Assert.True(AustralianChecksums.ValidateAuAbn("51 824 753 556"));
        Assert.True(AustralianChecksums.ValidateAuAbn("53 004 085 616"));
        Assert.False(AustralianChecksums.ValidateAuAbn("51 824 753 557"));

        // ACN (ASIC mod-10)
        Assert.True(AustralianChecksums.ValidateAuAcn("004 085 616"));
        Assert.False(AustralianChecksums.ValidateAuAcn("004 085 619"));

        // Luhn & BSB
        Assert.True(AustralianChecksums.ValidateLuhn("4532 0151 1283 0366"));
        Assert.False(AustralianChecksums.ValidateLuhn("4532 0151 1283 0367"));
        Assert.True(AustralianChecksums.ValidateAuBsb("062-000"));
        Assert.False(AustralianChecksums.ValidateAuBsb("999-999"));
    }

    [Fact]
    public void ClassifierEngine_DetectsAustralianIdentifiersSecretsAndMasksValues()
    {
        var fakeJwtHeader = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"alg":"HS256","typ":"JWT"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var fakeJwtPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"sub":"usr-42","role":"admin"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var syntheticJwt = $"{fakeJwtHeader}.{fakeJwtPayload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        var syntheticAwsKey = "AKIA" + "Q7X9M2P4R8T6V3W5";
        var syntheticGhPat = "ghp_" + "9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hJ";

        var sample = $"""
            PROTECTED // CABINET // LEGAL PRIVILEGE
            Employee TFN: 123 456 782
            Medicare Card: 2428 77910 1/2
            Supplier ABN: 51 824 753 556
            Company ACN: 004 085 616
            NSW Driver Licence: 12345678
            VIC Driver Licence: 987654321
            Australian Passport: PA1234567
            Payroll BSB: 062-000 Account Number: 10482931
            Corporate Visa Card: 4532 0151 1283 0366
            AWS_ACCESS_KEY_ID={syntheticAwsKey}
            GITHUB_TOKEN={syntheticGhPat}
            Authorization: Bearer {syntheticJwt}
            -----BEGIN RSA PRIVATE KEY-----
            MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhgw
            -----END RSA PRIVATE KEY-----
            """;

        var result = AustralianClassifierEngine.ClassifyText(sample, "payroll-briefing.txt");

        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuAbn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuAcn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuDriverLicence, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuPassport, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.PaymentCardLuhn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretGithubToken, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretJwt, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretPemPrivateKey, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.PspfMarking, result.UniqueRuleIds);

        Assert.Equal(PspfLevels.Protected, result.Pspf.HighestLevel);
        Assert.Contains("CABINET", result.Pspf.Caveats);
        Assert.Contains("LEGAL PRIVILEGE", result.Pspf.Caveats);

        // Both NSW and VIC licences resolved cleanly with nearest-state jurisdiction (no cross-line bleed!)
        var licences = result.Hits.Where(h => h.RuleId == ClassifierRuleIds.AuDriverLicence).ToList();
        Assert.Contains(licences, l => l.Jurisdiction == "AU-NSW");
        Assert.Contains(licences, l => l.Jurisdiction == "AU-VIC");

        // Strict masking invariant: NO raw sensitive value appears anywhere in hits
        var forbiddenRawValues = new[]
        {
            "123456782", "2428779101", "51824753556", "004085616",
            "12345678", "987654321", "PA1234567", "10482931",
            "4532015112830366", syntheticAwsKey, syntheticGhPat, syntheticJwt,
            "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn",
        };

        foreach (var hit in result.Hits)
        {
            foreach (var secret in forbiddenRawValues)
            {
                Assert.DoesNotContain(secret, hit.MaskedValue, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void ClassifierEngine_SuppressesCommonFalsePositives()
    {
        var benignDoc = """
            Welcome to the official website for our protected route middleware.
            const SECRET_KEY = process.env.API_KEY;
            protected override void ConfigureServices() {}
            AWS documentation example key: AKIAIOSFODNN7EXAMPLE
            AWS example secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
            Order ID: 865414088
            Invoice Reference: 123 456 782
            Table of numeric telemetry counters: 123456782 865414088 998877665 443322110
            Pi constant: 3.14159265358979323846
            Fake JWT shape: eyJub3RfanNvbg.eyJub3RfanNvbg.abcdefghijklmnopqr
            """;

        var result = AustralianClassifierEngine.ClassifyText(benignDoc, "readme.md");

        Assert.DoesNotContain(ClassifierRuleIds.PspfMarking, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.SecretAwsAccessKey, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.SecretAwsSecretKey, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.PaymentCardLuhn, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.SecretJwt, result.UniqueRuleIds);
        Assert.Empty(result.Hits);
    }

    [Fact]
    public void CsvExtractor_IsolatesCellContextAcrossColumnsAndPreservesPspfPreamble()
    {
        var sb = new StringBuilder();
        sb.AppendLine("OFFICIAL: Sensitive // PERSONAL PRIVACY");
        sb.AppendLine("order_id,customer_name,tfn,bsb,account_number");
        for (var i = 0; i < 25; i++)
        {
            // order_id holds a valid mod-11 number (865414088) right next to a TFN column!
            // Cell-scoped context must prevent 'tfn:' from bleeding onto 'order id:'.
            sb.AppendLine($"865414088,Person {i},123 456 782,062-000,10482931");
        }

        var result = AustralianClassifierEngine.ClassifyText(sb.ToString(), "payroll.csv", "text/csv");

        Assert.Equal("csv", result.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, result.Pspf.HighestLevel);
        Assert.Contains("PERSONAL PRIVACY", result.Pspf.Caveats);

        // One number on 25 rows is one value, and the order number beside it is not another.
        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.True(Assert.Single(result.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn).ContextMatched);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, result.UniqueRuleIds);
    }

    [Fact]
    public void DocumentExtractor_HandlesUnicodeObfuscationUtf16AndBinaryFastSkip()
    {
        // Zero-width space + Unicode non-breaking hyphen inside TFN
        var obfuscated = "Employee TFN: 123\u200B\u2011456\u200B\u2011782";
        var utf16WithBom = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(obfuscated)).ToArray();

        var textResult = AustralianClassifierEngine.ClassifyBuffer(utf16WithBom, "hr-note.txt");
        Assert.Contains(ClassifierRuleIds.AuTfn, textResult.UniqueRuleIds);

        // PNG magic bytes -> instant binary fast-skip
        var pngHeader = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D };
        var pngResult = AustralianClassifierEngine.ClassifyBuffer(pngHeader, "diagram.png", "image/png");
        Assert.Equal("binary-skipped:png", pngResult.FormatInspected);
        Assert.Empty(pngResult.Hits);
    }

    [Fact]
    public void DocumentExtractor_ExtractsOoxmlDocxWithPurviewMipAndFlateDecodePdf()
    {
        // Build an in-memory .docx archive with word/document.xml + docProps/custom.xml (Purview MIP PROTECTED)
        byte[] docxBytes;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var docEntry = zip.CreateEntry("word/document.xml");
                using (var writer = new StreamWriter(docEntry.Open(), Encoding.UTF8))
                {
                    writer.Write("""
                        <?xml version="1.0" encoding="UTF-8"?>
                        <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                          <w:body>
                            <w:p><w:r><w:t>Cabinet Payroll Submission - TFN: 865 414 088</w:t></w:r></w:p>
                          </w:body>
                        </w:document>
                        """);
                }

                var mipEntry = zip.CreateEntry("docProps/custom.xml");
                using (var writer = new StreamWriter(mipEntry.Open(), Encoding.UTF8))
                {
                    writer.Write("""
                        <?xml version="1.0" encoding="UTF-8"?>
                        <Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
                                    xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
                          <property name="MSIP_Label_11111111-2222-3333-4444-555555555555_Enabled"><vt:lpwstr>true</vt:lpwstr></property>
                          <property name="MSIP_Label_11111111-2222-3333-4444-555555555555_Name"><vt:lpwstr>PROTECTED</vt:lpwstr></property>
                        </Properties>
                        """);
                }
            }

            docxBytes = ms.ToArray();
        }

        var docxResult = AustralianClassifierEngine.ClassifyBuffer(docxBytes, "cabinet-payroll.docx");
        Assert.Equal("ooxml:docx", docxResult.FormatInspected);
        Assert.Equal(PspfLevels.Protected, docxResult.Pspf.HighestLevel);
        Assert.Single(docxResult.Pspf.MipLabels);
        Assert.Contains(ClassifierRuleIds.AuTfn, docxResult.UniqueRuleIds);

        // Build a minimal PDF containing a FlateDecode-compressed text stream
        byte[] compressedStream;
        using (var cms = new MemoryStream())
        {
            using (var zlib = new ZLibStream(cms, CompressionLevel.Optimal, leaveOpen: true))
            {
                var payload = Encoding.Latin1.GetBytes("BT (SEC=SECRET, CAVEAT=SH:AUSTEO) Tj (Medicare: 6000 00006 1) Tj ET");
                zlib.Write(payload, 0, payload.Length);
            }

            compressedStream = cms.ToArray();
        }

        var pdfPrefix = Encoding.Latin1.GetBytes("%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
        var pdfSuffix = Encoding.Latin1.GetBytes("\nendstream\nendobj\n%%EOF");
        var pdfBytes = pdfPrefix.Concat(compressedStream).Concat(pdfSuffix).ToArray();

        var pdfResult = AustralianClassifierEngine.ClassifyBuffer(pdfBytes, "defence-brief.pdf", "application/pdf");
        Assert.Equal("pdf", pdfResult.FormatInspected);
        Assert.Equal(PspfLevels.Secret, pdfResult.Pspf.HighestLevel);
        Assert.Contains("AUSTEO", pdfResult.Pspf.Caveats);
        Assert.Contains(ClassifierRuleIds.AuMedicare, pdfResult.UniqueRuleIds);
    }

    [Fact]
    public async Task StreamClassifier_DetectsMatchesAcrossChunkBoundariesAndPreservesCsvHeaders()
    {
        var sb = new StringBuilder();
        sb.AppendLine("employee_id,tfn,notes");
        // Pad rows so the target TFN lands past the first 4 KiB chunk boundary
        for (var i = 0; i < 120; i++)
        {
            sb.AppendLine($"EMP-{i:0000},NONE,Routine non-sensitive workforce rostering record line number {i}");
        }

        sb.AppendLine("EMP-9999,123 456 782,Final boundary payroll record");

        await using var ms = new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString()));
        var result = await StreamClassifier.ClassifyStreamAsync(
            ms,
            "large-roster.csv",
            "text/csv",
            new StreamClassifyOptions(ChunkBytes: 4096, OverlapBytes: 512));

        Assert.Contains(ClassifierRuleIds.AuTfn, result.UniqueRuleIds);
        Assert.Single(result.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
    }

    [Fact]
    public void ClassifierEngine_SupportsCustomOrganisationalRules()
    {
        var customRules = new[]
        {
            new CustomClassifierRule("PROJ-CODENAME", "Defence Project Codename", @"PROJ-AU-\d{4}", Severities.High, CaseInsensitive: true),
        };

        var result = AustralianClassifierEngine.ClassifyText(
            "Internal brief for project proj-au-2048 milestone review.",
            "brief.txt",
            options: new ClassifyOptions(CustomRules: customRules));

        Assert.Contains(ClassifierRuleIds.CustomRule, result.UniqueRuleIds);
        var hit = Assert.Single(result.Hits);
        Assert.Equal("Defence Project Codename", hit.RuleName);
        Assert.DoesNotContain("proj-au-2048", hit.MaskedValue, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DemoTenancyFixtures_ClassifyCleanlyWithZeroFalsePositivesOnPublicGuide()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "fixtures", "demo-tenancy"));
        Assert.True(Directory.Exists(root), $"Expected fixtures directory at {root}");

        var publicRes = AustralianClassifierEngine.ClassifyBuffer(
            File.ReadAllBytes(Path.Combine(root, "public", "office-directory.txt")),
            "office-directory.txt");
        Assert.Empty(publicRes.Hits);

        var briefingRes = AustralianClassifierEngine.ClassifyBuffer(
            File.ReadAllBytes(Path.Combine(root, "briefings", "PROTECTED-Cabinet-Readiness-Note.txt")),
            "PROTECTED-Cabinet-Readiness-Note.txt");
        Assert.Equal(PspfLevels.Protected, briefingRes.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuMedicare, briefingRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuDriverLicence, briefingRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuAbn, briefingRes.UniqueRuleIds);

        var payrollRes = AustralianClassifierEngine.ClassifyBuffer(
            File.ReadAllBytes(Path.Combine(root, "exports", "FY26-Payroll-TFN-Export.csv")),
            "FY26-Payroll-TFN-Export.csv",
            "text/csv");
        Assert.Contains(ClassifierRuleIds.AuTfn, payrollRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, payrollRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuAbn, payrollRes.UniqueRuleIds);

        var secretsRes = AustralianClassifierEngine.ClassifyBuffer(
            File.ReadAllBytes(Path.Combine(root, "temp-backups", "build-agent-env.txt")),
            "build-agent-env.txt");
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, secretsRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretAwsSecretKey, secretsRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretGithubToken, secretsRes.UniqueRuleIds);
    }

    [Fact]
    public void ClassifierEngine_DetectsAuIhiAuCrnAndDatabaseConnectionStringsWithPlaceholderGuards()
    {
        // Valid 16-digit Australian IHI (800360 prefix + Luhn verified) vs invalid check digit
        Assert.True(AustralianChecksums.ValidateAuIhi("8003 6012 3456 7894"));
        Assert.False(AustralianChecksums.ValidateAuIhi("8003 6012 3456 7895"));
        Assert.False(AustralianChecksums.ValidateAuIhi("4532 0151 1283 0366")); // Visa, not IHI

        var sample = """
            My Health Record IHI: 8003 6012 3456 7894
            Services Australia Centrelink CRN: 412 890 331K
            DATABASE_URL=postgres://payroll_svc:S0vereignP@ss94!@db.internal.gov.au:5432/payroll
            SqlConn=Server=sql.internal.gov.au;Database=HR;User Id=sa;Password=Pr0dS3cret!8821;
            """;

        var result = AustralianClassifierEngine.ClassifyText(sample, "app.env");
        Assert.Contains(ClassifierRuleIds.AuIhi, result.UniqueRuleIds);
        Assert.DoesNotContain(ClassifierRuleIds.PaymentCardLuhn, result.UniqueRuleIds); // IHI wins overlap over Luhn card!
        Assert.Contains(ClassifierRuleIds.AuCrn, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, result.UniqueRuleIds);

        // Strict masking invariant on new detectors
        Assert.All(result.Hits, h =>
        {
            Assert.DoesNotContain("8003601234567894", h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("412890331K", h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("S0vereignP", h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("Pr0dS3cret", h.MaskedValue, StringComparison.Ordinal);
        });

        // Placeholder DB strings and bare 9-digit+letter codes without CRN context must be suppressed
        var benign = """
            DATABASE_URL=postgres://user:changeme@localhost:5432/dev
            SqlConn=Server=localhost;Database=Demo;Password=your_password;
            Warehouse Batch Code: 412 890 331K
            """;
        var benignRes = AustralianClassifierEngine.ClassifyText(benign, "example.env");
        Assert.Empty(benignRes.Hits);
    }

    [Fact]
    public void PspfDetector_ParsesMultiCaveatAgsvaHeadersAndUppercaseFilenamesOnly()
    {
        var email = """
            Subject: Inter-agency Briefing
            X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=SH:NATIONAL-CABINET, CAVEAT=RI:REL-FVEY, ACCESS=LEGAL-PRIVILEGE

            Please review attached readiness notes.
            """;

        var res = AustralianClassifierEngine.ClassifyText(email, "briefing.eml", "message/rfc822");
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Contains("NATIONAL CABINET", res.Pspf.Caveats);
        Assert.Contains("REL FVEY", res.Pspf.Caveats);
        Assert.Contains("LEGAL PRIVILEGE", res.Pspf.Caveats);

        // Uppercase PSPF filename prefix fires; lowercase code filename must NOT fire
        var fnHit = AustralianClassifierEngine.ClassifyText("Summary table only.", "SECRET-AUSTEO-Budget-Plan.txt");
        Assert.Equal(PspfLevels.Secret, fnHit.Pspf.HighestLevel);
        Assert.Contains("AUSTEO", fnHit.Pspf.Caveats);

        var fnBenign = AustralianClassifierEngine.ClassifyText("export function guard() {}", "protected-routes.ts");
        Assert.Null(fnBenign.Pspf.HighestLevel);
        Assert.Empty(fnBenign.Hits);
    }

    [Fact]
    public void DocumentExtractor_InspectsGenericZipBundlesMultiLineCsvAndXlsxSharedStrings()
    {
        // 1. Multi-line quoted CSV cell (RFC 4180)
        var multilineCsv = "employee_id,notes,tfn\nEMP-1,\"Line one\nLine two with comma, still notes\",123 456 782\n";
        var csvRes = AustralianClassifierEngine.ClassifyText(multilineCsv, "multiline.csv", "text/csv");
        Assert.Single(csvRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);

        // 2. .xlsx workbook using sharedStrings.xml
        byte[] xlsxBytes;
        using (var xms = new MemoryStream())
        {
            using (var zip = new ZipArchive(xms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "xl/sharedStrings.xml", """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <si><t>tfn</t></si>
                      <si><t>medicare</t></si>
                      <si><t>865 414 088</t></si>
                      <si><t>2428 77910 1</t></si>
                    </sst>
                    """);
                WriteEntry(zip, "xl/worksheets/sheet1.xml", """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>
                        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
                        <row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2" t="s"><v>3</v></c></row>
                      </sheetData>
                    </worksheet>
                    """);
            }

            xlsxBytes = xms.ToArray();
        }

        var xlsxRes = AustralianClassifierEngine.ClassifyBuffer(xlsxBytes, "payroll.xlsx");
        Assert.Equal("ooxml:xlsx", xlsxRes.FormatInspected);
        Assert.Contains(ClassifierRuleIds.AuTfn, xlsxRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, xlsxRes.UniqueRuleIds);

        // 3. Generic .zip archive containing a hidden CSV + nested ZIP
        byte[] outerZipBytes;
        using (var zms = new MemoryStream())
        {
            using (var zip = new ZipArchive(zms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "exports/hidden-payroll.csv", "order_id,tfn\n865414088,123 456 782\n");
                var nestedEntry = zip.CreateEntry("nested.zip");
                using (var ns = nestedEntry.Open())
                {
                    ns.Write(xlsxBytes, 0, xlsxBytes.Length);
                }
            }

            outerZipBytes = zms.ToArray();
        }

        var zipRes = AustralianClassifierEngine.ClassifyBuffer(outerZipBytes, "FY26-Export-Bundle.zip", "application/zip");
        Assert.Equal("zip", zipRes.FormatInspected);
        // Only the TFN column fires (cell isolation preserved inside zipped CSV!)
        Assert.Single(zipRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn && h.SourceSegment == "zip:exports/hidden-payroll.csv:csv:rows");
        Assert.False(zipRes.Truncated);
    }

    [Fact]
    public void ClassifierEngine_DetectsSaasTokensGcpServiceAccountJsonAndPptxSpeakerNotes()
    {
        var slackTok = "xoxb-" + "123456789012-987654321098-AbCdEfGhIjKlMnOpQrStUvWx";
        var stripeLive = "sk_live_" + "51H9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE";
        var stripeTest = "sk_test_" + "51H9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE";
        var gcpJson = """
            {
              "type": "service_account",
              "project_id": "au-sovereign-demo",
              "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END PRIVATE KEY-----\n",
              "client_email": "scanner@au-sovereign-demo.iam.gserviceaccount.com"
            }
            """;

        var saasRes = AustralianClassifierEngine.ClassifyText(
            $"SLACK={slackTok}\nSTRIPE_LIVE={stripeLive}\nSTRIPE_TEST={stripeTest}\n",
            "integrations.env");
        Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, saasRes.UniqueRuleIds);
        Assert.Equal(2, saasRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken)); // sk_test_ ignored!
        Assert.All(saasRes.Hits, h =>
        {
            Assert.DoesNotContain(slackTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(stripeLive, h.MaskedValue, StringComparison.Ordinal);
        });

        var gcpRes = AustralianClassifierEngine.ClassifyText(gcpJson, "gcp-sa.json", "application/json");
        Assert.Contains(ClassifierRuleIds.SecretPemPrivateKey, gcpRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.SecretGcpServiceAccount, gcpRes.UniqueRuleIds);
        Assert.All(gcpRes.Hits, h => Assert.True(
            h.MaskedValue is "[REDACTED PRIVATE KEY]" or "[REDACTED GCP SERVICE ACCOUNT KEY]",
            $"Unexpected masked value: {h.MaskedValue}"));

        // .pptx slide + speaker notes extraction
        byte[] pptxBytes;
        using (var pms = new MemoryStream())
        {
            using (var zip = new ZipArchive(pms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "ppt/slides/slide1.xml", """
                    <p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                           xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
                      <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>PROTECTED // CABINET</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
                    </p:sld>
                    """);
                WriteEntry(zip, "ppt/notesSlides/notesSlide1.xml", """
                    <p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                             xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
                      <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Speaker note: TFN 123 456 782</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
                    </p:notes>
                    """);
            }

            pptxBytes = pms.ToArray();
        }

        var pptxRes = AustralianClassifierEngine.ClassifyBuffer(pptxBytes, "executive-deck.pptx");
        Assert.Equal("ooxml:pptx", pptxRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, pptxRes.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuTfn, pptxRes.UniqueRuleIds);
    }

    [Fact]
    public void DocumentExtractor_HandlesCorruptArchivesTruncatedPdfEmptyAndHugeSingleLineWithoutThrowing()
    {
        // Corrupt ZIP / DOCX magic header with garbage body
        var corruptZip = new byte[] { 0x50, 0x4B, 0x03, 0x04, 0xFF, 0x00, 0xAA, 0xBB, 0xCC, 0xDD };
        var r1 = AustralianClassifierEngine.ClassifyBuffer(corruptZip, "corrupt.docx");
        Assert.NotEmpty(r1.Warnings);
        var r2 = AustralianClassifierEngine.ClassifyBuffer(corruptZip, "corrupt.zip", "application/zip");
        Assert.NotEmpty(r2.Warnings);

        // Corrupt FlateDecode PDF
        var corruptPdf = Encoding.Latin1.GetBytes("%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\nNOT_VALID_ZLIB_BYTES\nendstream\nendobj");
        var r3 = AustralianClassifierEngine.ClassifyBuffer(corruptPdf, "corrupt.pdf", "application/pdf");
        Assert.Equal("pdf", r3.FormatInspected);

        // Empty payload & NUL-filled opaque binary
        var r4 = AustralianClassifierEngine.ClassifyBuffer(Array.Empty<byte>(), "empty.txt");
        Assert.Empty(r4.Hits);

        var nulBinary = new byte[4096];
        var r5 = AustralianClassifierEngine.ClassifyBuffer(nulBinary, "opaque.dat");
        Assert.StartsWith("binary-skipped:", r5.FormatInspected, StringComparison.Ordinal);

        // 100 KiB single-line repetitive string (ReDoS safety verification)
        var hugeLine = new string('A', 100 * 1024);
        var r6 = AustralianClassifierEngine.ClassifyText(hugeLine, "huge.txt");
        Assert.Empty(r6.Hits);
    }

    [Fact]
    public void DocumentExtractor_InspectsTarGzGzipBackupsJsonKeyIsolationAndBlocksGzipBombs()
    {
        // 1. Structured JSON key-context isolation: order_id holds valid mod-11 digits right next to employee.tfn
        var jsonPayload = """
            {
              "order_id": "865414088",
              "employee": {
                "name": "Morgan Reid",
                "tfn": "123 456 782"
              }
            }
            """;
        var jsonRes = AustralianClassifierEngine.ClassifyText(jsonPayload, "payroll-api.json", "application/json");
        Assert.Equal("json", jsonRes.FormatInspected);
        Assert.Single(jsonRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);

        // 2. Plain .csv.gz backup file
        byte[] csvGzBytes;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            {
                var rawCsv = Encoding.UTF8.GetBytes("order_id,tfn,medicare\n865414088,123 456 782,2428 77910 1\n");
                gz.Write(rawCsv, 0, rawCsv.Length);
            }

            csvGzBytes = ms.ToArray();
        }

        var gzRes = AustralianClassifierEngine.ClassifyBuffer(csvGzBytes, "nightly-payroll.csv.gz");
        Assert.Equal("gzip:csv", gzRes.FormatInspected);
        Assert.Single(gzRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(ClassifierRuleIds.AuMedicare, gzRes.UniqueRuleIds);

        // 3. .tar.gz bundle containing sensitive CSV + nested .gz
        byte[] tarGzBytes;
        using (var outerMs = new MemoryStream())
        {
            using (var gz = new GZipStream(outerMs, CompressionLevel.Optimal, leaveOpen: true))
            using (var tarWriter = new TarWriter(gz, TarEntryFormat.Pax, leaveOpen: true))
            {
                var csvEntry = new PaxTarEntry(TarEntryType.RegularFile, "exports/tfn-backup.csv")
                {
                    DataStream = new MemoryStream(Encoding.UTF8.GetBytes("tfn\n865 414 088\n")),
                };
                tarWriter.WriteEntry(csvEntry);

                var nestedEntry = new PaxTarEntry(TarEntryType.RegularFile, "exports/nested.csv.gz")
                {
                    DataStream = new MemoryStream(csvGzBytes),
                };
                tarWriter.WriteEntry(nestedEntry);
            }

            tarGzBytes = outerMs.ToArray();
        }

        var tarGzRes = AustralianClassifierEngine.ClassifyBuffer(tarGzBytes, "s3-backup-2026.tar.gz");
        Assert.Equal("tar.gz", tarGzRes.FormatInspected);
        Assert.Equal(2, tarGzRes.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.False(tarGzRes.Truncated);

        // 4. Gzip bomb guard: 8 MiB of repetitive spaces compresses to ~8 KiB -> must truncate cleanly without OOM
        byte[] bombBytes;
        using (var bombMs = new MemoryStream())
        {
            using (var gz = new GZipStream(bombMs, CompressionLevel.Fastest, leaveOpen: true))
            {
                var chunk = new byte[64 * 1024];
                Array.Fill(chunk, (byte)' ');
                for (var i = 0; i < 128; i++) gz.Write(chunk, 0, chunk.Length);
            }

            bombBytes = bombMs.ToArray();
        }

        var bombRes = AustralianClassifierEngine.ClassifyBuffer(bombBytes, "decompression-bomb.txt.gz");
        Assert.True(bombRes.Truncated);
        Assert.Contains(bombRes.Warnings, w => w.Contains("only the start was read", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ClassifierEngine_DetectsAustralianDvaFileNumbersWithContextGuard()
    {
        var sample = """
            Department of Veterans' Affairs Intake
            DVA File Number: NX123456
            Veteran Gold Card Ref: QSM12345A
            """;

        var res = AustralianClassifierEngine.ClassifyText(sample, "veteran-support.txt");
        var dvaHits = res.Hits.Where(h => h.RuleId == ClassifierRuleIds.AuDva).ToList();
        Assert.Equal(2, dvaHits.Count);
        Assert.All(dvaHits, h =>
        {
            Assert.DoesNotContain("NX123456", h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("QSM12345A", h.MaskedValue, StringComparison.Ordinal);
        });

        // Bare alphanumeric codes without DVA / veteran context must NOT trigger false positives
        var benign = "Warehouse container code: NX123456 and pallet ref QSM12345A dispatched.";
        var benignRes = AustralianClassifierEngine.ClassifyText(benign, "shipping.txt");
        Assert.Empty(benignRes.Hits);
    }

    [Fact]
    public void ClassifierEngine_IsolatesYamlEnvKeysDetectsMultiLineBsbPgpAndDevOpsTokens()
    {
        // 1. YAML key-context isolation + multi-line BSB/Account detection
        var yaml = """
            payroll_record:
              order_id: 865414088
              tfn: 123 456 782
              bsb: 062-000
              account_number: 10482931
            """;
        var yamlRes = AustralianClassifierEngine.ClassifyText(yaml, "values.yaml");
        Assert.Equal("yaml", yamlRes.FormatInspected);
        Assert.Single(yamlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id MUST NOT bleed from tfn
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, yamlRes.UniqueRuleIds);

        // 2. JSON multi-line BSB + Account pair
        var jsonBank = """
            {
              "vendor": {
                "bsb": "032-001",
                "account_number": "90817263"
              }
            }
            """;
        var jsonBankRes = AustralianClassifierEngine.ClassifyText(jsonBank, "vendor-bank.json");
        Assert.Contains(ClassifierRuleIds.AuBsbAccount, jsonBankRes.UniqueRuleIds);

        // 3. PGP private key + GitLab/OpenAI/Vault tokens in .env
        var glPat = "glpat-" + "aBcDeFgHiJkLmNoPqRsT1234";
        var vaultTok = "hvs." + "CAESIJ9kL2mN4pQ6rS8tU0vW2xY4zA";
        var openaiTok = "sk-proj-" + "9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hJ4kL6";
        var envSecrets = $"""
            ORDER_ID=865414088
            PAYROLL_TFN=123 456 782
            GITLAB_TOKEN={glPat}
            VAULT_TOKEN={vaultTok}
            OPENAI_API_KEY={openaiTok}
            -----BEGIN PGP PRIVATE KEY BLOCK-----
            lQOYBGZ1234BCADsomesyntheticbase64keyblockdata1234567890
            -----END PGP PRIVATE KEY BLOCK-----
            """;
        var envRes = AustralianClassifierEngine.ClassifyText(envSecrets, "deploy.env");
        Assert.Equal("env", envRes.FormatInspected);
        Assert.Single(envRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Equal(3, envRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Contains(ClassifierRuleIds.SecretPemPrivateKey, envRes.UniqueRuleIds);
        Assert.All(envRes.Hits, h =>
        {
            Assert.DoesNotContain(glPat, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(vaultTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(openaiTok, h.MaskedValue, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void DocumentExtractor_ExtractsOpenDocumentOdtOdsAndRtfWithAuHpiAndVisaGrant()
    {
        // 1. Validate Australian HPI-I (800361 + Luhn) and HPI-O (800362 + Luhn)
        Assert.True(AustralianChecksums.ValidateAuHpi("8003 6112 3456 7893"));
        Assert.True(AustralianChecksums.ValidateAuHpi("8003 6212 3456 7892"));
        Assert.False(AustralianChecksums.ValidateAuHpi("8003 6112 3456 7899"));

        // 2. .odt OpenDocument text archive
        byte[] odtBytes;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "content.xml", """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                                             xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
                      <office:body><office:text>
                        <text:p>PROTECTED // PERSONAL PRIVACY</text:p>
                        <text:p>Clinician HPI-I: 8003 6112 3456 7893</text:p>
                        <text:p>Practice HPI-O: 8003 6212 3456 7892</text:p>
                        <text:p>Home Affairs Visa Grant Number (VEVO): 2019483716254</text:p>
                      </office:text></office:body>
                    </office:document-content>
                    """);
            }

            odtBytes = ms.ToArray();
        }

        var odtRes = AustralianClassifierEngine.ClassifyBuffer(odtBytes, "clinician-onboarding.odt");
        Assert.Equal("odf:odt", odtRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, odtRes.Pspf.HighestLevel);
        Assert.Equal(2, odtRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuHpi));
        Assert.DoesNotContain(ClassifierRuleIds.PaymentCardLuhn, odtRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuVisaGrant, odtRes.UniqueRuleIds);

        // 3. .ods OpenDocument spreadsheet with cell-scoped column isolation
        byte[] odsBytes;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "content.xml", """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                                             xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
                                             xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
                      <office:body><office:spreadsheet><table:table table:name="Staff">
                        <table:table-row>
                          <table:table-cell><text:p>order_id</text:p></table:table-cell>
                          <table:table-cell><text:p>tfn</text:p></table:table-cell>
                        </table:table-row>
                        <table:table-row>
                          <table:table-cell><text:p>865414088</text:p></table:table-cell>
                          <table:table-cell><text:p>123 456 782</text:p></table:table-cell>
                        </table:table-row>
                      </table:table></office:spreadsheet></office:body>
                    </office:document-content>
                    """);
            }

            odsBytes = ms.ToArray();
        }

        var odsRes = AustralianClassifierEngine.ClassifyBuffer(odsBytes, "payroll-register.ods");
        Assert.Equal("odf:ods", odsRes.FormatInspected);
        Assert.Single(odsRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);

        // 4. Legacy .rtf document with control words & font tables
        var rtfDoc = @"{\rtf1\ansi{\fonttbl\f0 Arial;}{\colortbl;\red0\green0\blue0;}\pard\b OFFICIAL: Sensitive\b0\par Employee TFN:\tab 123 456 782\par Medicare Card:\tab 2428 77910 1\par}";
        var rtfRes = AustralianClassifierEngine.ClassifyText(rtfDoc, "legacy-hr-letter.rtf", "application/rtf");
        Assert.Equal("rtf", rtfRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, rtfRes.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.AuTfn, rtfRes.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuMedicare, rtfRes.UniqueRuleIds);

        // 5. Bare 13-digit epoch timestamp MUST NOT trigger AU-VISA-GRANT
        var epochDoc = "Event epoch_ms=1766649600123 logged cleanly.";
        var epochRes = AustralianClassifierEngine.ClassifyText(epochDoc, "telemetry.log");
        Assert.Empty(epochRes.Hits);
    }

    [Fact]
    public void ClassifierEngine_ParsesSqlDumpsDetectsAuSuperUsiAndGcpPypiTokens()
    {
        // 1. SQL dump with header PSPF comment + multi-row INSERT INTO (column-scoped, no false positive on order_id!)
        var sqlDump = """
            -- PROTECTED // CABINET
            INSERT INTO hr_payroll (order_id, employee_name, tfn, medicare_no) VALUES
              (865414088, 'O''Brien, Alex', '123 456 782', '2428 77910 1'),
              (865414088, 'Patel, Priya', '865 414 088', '6000 00006 1');
            """;
        var sqlRes = AustralianClassifierEngine.ClassifyText(sqlDump, "payroll-backup.sql", "application/sql");
        Assert.Equal("sql", sqlRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, sqlRes.Pspf.HighestLevel);
        Assert.Equal(2, sqlRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuTfn));
        Assert.Equal(2, sqlRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuMedicare));

        // 2. Australian Superannuation USI (14-digit ABN+3 checksum validated & 9-char APRA alphanumeric)
        Assert.True(AustralianChecksums.ValidateAuSuperUsi("51824753556001"));
        Assert.False(AustralianChecksums.ValidateAuSuperUsi("51824753557001")); // invalid ABN checksum
        Assert.True(AustralianChecksums.ValidateAuSuperUsi("STA0100AU"));

        var superDoc = """
            Superannuation Choice Form
            AustralianSuper USI: STA0100AU
            Corporate Fund SuperStream USI: 51 824 753 556 001
            """;
        var superRes = AustralianClassifierEngine.ClassifyText(superDoc, "super-choice.txt");
        Assert.Equal(2, superRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuSuperUsi));
        Assert.DoesNotContain(ClassifierRuleIds.AuAbn, superRes.UniqueRuleIds); // USI wins overlap over ABN!

        // Bare STA0100AU without superannuation context must NOT fire
        Assert.Empty(AustralianClassifierEngine.ClassifyText("Warehouse bin STA0100AU", "stock.txt").Hits);

        // 3. Google Cloud API key + PyPI upload token
        var gcpKey = "AIza" + "SyD9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0f";
        var pypiTok = "pypi-AgEI" + "cHlwaS5vcmcCJDM4N2Y5OGExLTBhYjItNGMxMS05YjM1LTk4NzY1NDMyMTAwMAA";
        var cloudRes = AustralianClassifierEngine.ClassifyText($"MAPS_KEY={gcpKey}\nTWINE_PASSWORD={pypiTok}\n", "ci.env");
        Assert.Equal(2, cloudRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(cloudRes.Hits, h =>
        {
            Assert.DoesNotContain(gcpKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(pypiTok, h.MaskedValue, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void PspfDetector_MapsCustomAgencyPurviewMipLabelGuidsToCanonicalPspfLevels()
    {
        const string agencyGuid = "d9a4c1e2-5555-4444-8888-111122223333";
        byte[] docxBytes;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "word/document.xml", """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                      <w:body><w:p><w:r><w:t>Quarterly Defence Logistics Summary.</w:t></w:r></w:p></w:body>
                    </w:document>
                    """);
                WriteEntry(zip, "docProps/custom.xml", $$"""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
                                xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
                      <property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="MSIP_Label_{{agencyGuid}}_Enabled"><vt:lpwstr>true</vt:lpwstr></property>
                      <property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="3" name="MSIP_Label_{{agencyGuid}}_Name"><vt:lpwstr>Agency Tier-3 Restricted</vt:lpwstr></property>
                    </Properties>
                    """);
            }

            docxBytes = ms.ToArray();
        }

        // Without custom tenant Purview mapping, opaque agency label name does not guess a PSPF tier
        var unmapped = AustralianClassifierEngine.ClassifyBuffer(docxBytes, "logistics.docx");
        Assert.Null(unmapped.Pspf.HighestLevel);
        Assert.Single(unmapped.Pspf.MipLabels);
        Assert.Null(unmapped.Pspf.MipLabels[0].MappedLevel);

        // With tenant Purview GUID-to-PSPF mapping, the exact GUID maps cleanly to PROTECTED
        var customMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [agencyGuid] = PspfLevels.Protected,
        };
        var mapped = AustralianClassifierEngine.ClassifyBuffer(
            docxBytes,
            "logistics.docx",
            options: new ClassifyOptions(PurviewLabelPspfMap: customMap));
        Assert.Equal(PspfLevels.Protected, mapped.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.PspfMarking, mapped.UniqueRuleIds);
        Assert.Single(mapped.Pspf.MipLabels);
        Assert.Equal(PspfLevels.Protected, mapped.Pspf.MipLabels[0].MappedLevel);
    }

    [Fact]
    public void ClassifierEngine_AlignsSparseXlsxColumnsParsesTomlAndDetectsBase64KubeconfigPrivateKeys()
    {
        // 1. Sparse .xlsx where cell A2 is omitted (blank), B2 holds the TFN, C2 holds an order_id
        byte[] sparseXlsx;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(zip, "xl/worksheets/sheet1.xml", """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>
                        <row r="1">
                          <c r="A1" t="inlineStr"><is><t>notes</t></is></c>
                          <c r="B1" t="inlineStr"><is><t>tfn</t></is></c>
                          <c r="C1" t="inlineStr"><is><t>order_id</t></is></c>
                        </row>
                        <row r="2">
                          <c r="B2" t="inlineStr"><is><t>123 456 782</t></is></c>
                          <c r="C2" t="inlineStr"><is><t>865414088</t></is></c>
                        </row>
                      </sheetData>
                    </worksheet>
                    """);
            }

            sparseXlsx = ms.ToArray();
        }

        var xlsxRes = AustralianClassifierEngine.ClassifyBuffer(sparseXlsx, "sparse-payroll.xlsx");
        Assert.Single(xlsxRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);

        // 2. TOML configuration isolates key context cleanly
        var toml = """
            [payroll]
            order_id = "865414088"
            tfn = "123 456 782"
            """;
        var tomlRes = AustralianClassifierEngine.ClassifyText(toml, "payroll.toml");
        Assert.Equal("toml", tomlRes.FormatInspected);
        Assert.Single(tomlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);

        // 3. Base64-encoded RSA private key in kubeconfig.yaml triggers SECRET-PEM-PRIVATE-KEY;
        //    Base64-encoded public X.509 certificate MUST NOT false-positive!
        var b64PrivateKey = Convert.ToBase64String(Encoding.ASCII.GetBytes(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeymaterial1234567890\n-----END RSA PRIVATE KEY-----\n"));
        var b64PublicCert = Convert.ToBase64String(Encoding.ASCII.GetBytes(
            "-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJALtestpubliccert12345\n-----END CERTIFICATE-----\n"));

        var kubeYaml = $"""
            apiVersion: v1
            clusters:
              - cluster:
                  certificate-authority-data: {b64PublicCert}
            users:
              - user:
                  client-key-data: {b64PrivateKey}
            """;
        var kubeRes = AustralianClassifierEngine.ClassifyText(kubeYaml, "kubeconfig.yaml");
        var pemHit = Assert.Single(kubeRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey);
        Assert.Equal("[REDACTED PRIVATE KEY]", pemHit.MaskedValue);
    }

    [Fact]
    public void ClassifierEngine_DecodesMimeEmailsDetectsAuDinAndSlackDatabricksSecrets()
    {
        // 1. Multipart .eml with AGSVA header, quoted-printable soft-wrapped TFN, and base64 CSV attachment
        var b64Csv = Convert.ToBase64String(Encoding.UTF8.GetBytes("order_id,medicare_no\n865414088,2428 77910 1\n"));
        var eml = $"""
            From: payroll@agency.gov.au
            To: finance@agency.gov.au
            X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=SH:PERSONAL-PRIVACY
            MIME-Version: 1.0
            Content-Type: multipart/mixed; boundary="riffle-boundary-42"

            --riffle-boundary-42
            Content-Type: text/plain; charset="utf-8"
            Content-Transfer-Encoding: quoted-printable

            Hi team, please verify employee Tax File Number=3A 123 456=
             782 before Friday.

            --riffle-boundary-42
            Content-Type: text/csv; name="intake.csv"
            Content-Transfer-Encoding: base64

            {b64Csv}
            --riffle-boundary-42--
            """;

        var emlRes = AustralianClassifierEngine.ClassifyText(eml, "forward.eml", "message/rfc822");
        Assert.Equal("eml", emlRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, emlRes.Pspf.HighestLevel);
        Assert.Single(emlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Single(emlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuMedicare);

        // 2. Australian Director ID (ABRS 036 + 12 digits) requires explicit Director ID / ABRS context
        var dinRes = AustralianClassifierEngine.ClassifyText("ABRS Director Identification Number: 036 4829 1057 3829", "board.txt");
        Assert.Single(dinRes.Hits, h => h.RuleId == ClassifierRuleIds.AuDin);
        Assert.Empty(AustralianClassifierEngine.ClassifyText("Serial batch 036482910573829 logged", "factory.log").Hits);

        // 3. Slack Incoming Webhook URL + Databricks PAT
        var slackHook = "https://hooks.slack.com/services/" + "T012345678/B987654321/AbCdEfGhIjKlMnOpQrStUvWx";
        var dbxPat = "dapi" + "1a2b3c4d5e6f7a8b" + "9c0d1e2f3a4b5c6d";
        var secretRes = AustralianClassifierEngine.ClassifyText($"SLACK_WEBHOOK={slackHook}\nDATABRICKS_TOKEN={dbxPat}\n", "ci.env");
        Assert.Equal(2, secretRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(secretRes.Hits, h =>
        {
            Assert.DoesNotContain(slackHook, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(dbxPat, h.MaskedValue, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void ClassifierEngine_ExtractsXmlCdataDetectsBitbucketDigitalOceanR2AndIgnoresPublicSshCertsAndCsr()
    {
        // 1. SOAP / ATO XML <![CDATA[...]]> preserves line-start PSPF & isolates adjacent Order ID cleanly
        var soapXml = """
            <?xml version="1.0" encoding="utf-8"?>
            <Envelope>
              <Body>
                <LodgementPayload><![CDATA[
            PROTECTED // CABINET
            Order ID: 865 414 088
            Employee Tax File Number: 123 456 782
            ]]></LodgementPayload>
              </Body>
            </Envelope>
            """;
        var xmlRes = AustralianClassifierEngine.ClassifyText(soapXml, "ato-lodgement.xml", "application/xml");
        Assert.Equal("xml", xmlRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, xmlRes.Pspf.HighestLevel);
        Assert.Single(xmlRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated cleanly!

        // 2. Bitbucket App Password (ATBB), DigitalOcean OAuth/Refresh (doo_v1_/dor_v1_), Figma PAT, Cloudflare R2 secret key
        var bbApp = "ATBB" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        var doOauth = "doo_v1_" + "a1b2c3d4e5f60718" + "293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f809";
        var doRefresh = "dor_v1_" + "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";
        var figma = "figd_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2";
        var cfR2 = "9a4f8c2e1b7d30658f1c4a9e2b7d50318a6f4c9e2b1d70538c4a6f2e9b1d3075";
        var tokensEnv =
            $"BITBUCKET_APP_PASSWORD={bbApp}\n" +
            $"DO_OAUTH_TOKEN={doOauth}\n" +
            $"DO_REFRESH_TOKEN={doRefresh}\n" +
            $"FIGMA_TOKEN={figma}\n" +
            $"R2_SECRET_ACCESS_KEY={cfR2}\n";

        var tokRes = AustralianClassifierEngine.ClassifyText(tokensEnv, "ci-secrets.env");
        Assert.Equal(5, tokRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(tokRes.Hits, h =>
        {
            Assert.DoesNotContain(bbApp, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(doOauth, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cfR2, h.MaskedValue, StringComparison.Ordinal);
        });

        // 3. Zero false positives on public OpenSSH certs/keys, X.509 CSRs, and public X.509 certificates
        var benignPublicCrypto = """
            ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl secops@agency.gov.au
            ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgTestPublicCertPayloadOnly1234567890 host@agency.gov.au
            -----BEGIN CERTIFICATE REQUEST-----
            MIICvDCCAaQCAQAwdzELMAkGA1UEBhMCQVUxDDAKBgNVBAgMA0FDVDERMA8GA1UE
            -----END CERTIFICATE REQUEST-----
            -----BEGIN CERTIFICATE-----
            MIIDXTCCAkWgAwIBAgIJALPublicRootCertificateOnly1234567890
            -----END CERTIFICATE-----
            """;
        var benignRes = AustralianClassifierEngine.ClassifyText(benignPublicCrypto, "authorized_certs.pub");
        Assert.Empty(benignRes.Hits);
    }

    [Fact]
    public void ClassifierEngine_ValidatesAuMedicareProviderNumbersDetectsDopplerAirtableSplunkHtpasswdAndIgnoresBenignDevFiles()
    {
        // 1. Official Services Australia Medicare Provider Number mod-11 check-letter validation
        Assert.True(AustralianChecksums.ValidateAuMedicareProviderNumber("2426621B"));
        Assert.True(AustralianChecksums.ValidateAuMedicareProviderNumber("0354211K"));
        Assert.False(AustralianChecksums.ValidateAuMedicareProviderNumber("2426621X")); // wrong check letter
        Assert.False(AustralianChecksums.ValidateAuMedicareProviderNumber("1111111B")); // all-same-digit stem

        var clinicRes = AustralianClassifierEngine.ClassifyText(
            "Referring Clinician Medicare Provider Number: 2426621B\nBackup Prescriber Number: 0354211K\nInvalid Check: 2426621X\n",
            "referral.txt");
        Assert.Equal(2, clinicRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.AuHpi && h.ChecksumVerified));
        // Without healthcare provider context, must NOT false-positive!
        Assert.Empty(AustralianClassifierEngine.ClassifyText("Warehouse SKU code: 2426621B", "stock.txt").Hits);

        // 2. Doppler, Airtable PAT, Splunk HEC token, and Apache .htpasswd credentials
        var doppler = "dp.pt." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefgh";
        var airtable = "pat" + "AbCdEfGhIjKlMn" + "." + "a1b2c3d4e5f60718" + "293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f809";
        var splunkUuid = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var htLine = "deployadmin:$apr1$ab12cd34$xYz9AbCdEfGhIjKlMnOpQr";
        var opsText =
            $"DOPPLER_TOKEN={doppler}\n" +
            $"AIRTABLE_PAT={airtable}\n" +
            $"Authorization: Splunk {splunkUuid}\n" +
            $"{htLine}\n";

        var opsRes = AustralianClassifierEngine.ClassifyText(opsText, ".htpasswd");
        Assert.Equal(4, opsRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Contains(opsRes.Hits, h => h.MaskedValue == "[REDACTED SPLUNK HEC TOKEN]");
        Assert.Contains(opsRes.Hits, h => h.MaskedValue == "[REDACTED HTPASSWD CREDENTIAL]");
        Assert.All(opsRes.Hits, h =>
        {
            Assert.DoesNotContain(doppler, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(airtable, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(splunkUuid, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("xYz9AbCdEfGhIjKlMnOpQr", h.MaskedValue, StringComparison.Ordinal);
        });

        // 3. Zero false positives on .gitignore, .editorconfig, and GraphQL schema with generic UUIDs
        Assert.Empty(AustralianClassifierEngine.ClassifyText("bin/\nobj/\nnode_modules/\n*.user\n.env.local\n", ".gitignore").Hits);
        Assert.Empty(AustralianClassifierEngine.ClassifyText("root = true\n[*]\nindent_style = space\nindent_size = 2\n", ".editorconfig").Hits);
        Assert.Empty(AustralianClassifierEngine.ClassifyText("type Query { record(id: ID! = \"8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031\"): String }\n", "schema.graphql").Hits);
    }

    [Fact]
    public void ClassifierEngine_DecodesAccessLogUrlQueryStringsAndDetectsSlackEnterpriseAndAzureDevOpsPats()
    {
        // 1. NGINX / API gateway access log with percent-encoded & +-encoded query params
        var accessLog =
            "2026-12-25T10:20:00Z 10.2.1.4 GET /api/v1/payroll?order_id=865%20414%20088&employee_tfn=123%20456%20782&medicare_number=2428+77910+1 HTTP/1.1 200\n";
        var logRes = AustralianClassifierEngine.ClassifyText(accessLog, "nginx-access.log");
        Assert.Single(logRes.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly!
        Assert.Single(logRes.Hits, h => h.RuleId == ClassifierRuleIds.AuMedicare);

        // 2. Slack Enterprise refresh token (xoxe.xoxp-), modern Azure DevOps AZDO PAT, and classic 52-char base32 ADO PAT
        var slackEnt = "xoxe.xoxp-1-" + "Mi0yLTEyMzQ1Njc4OTAxMi05ODc2NTQzMjEwOTgtQWJDZEVmR2hJaktMTW5PcFFyU3RVdld4WVo";
        var modernAzdo = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghijklmNOPQ" + "AAAA" + "9x8y" + "AZDO" + "7z6w";
        var classicAzdo = "ab2cd3ef4gh5ij6kl7mn2op3qr4st5uv6wx7yz2ab3cd4ef5gh6i";
        var ciEnv =
            $"SLACK_ENTERPRISE_TOKEN={slackEnt}\n" +
            $"NEW_AZDO_PAT={modernAzdo}\n" +
            $"AZURE_DEVOPS_PAT={classicAzdo}\n";

        var tokRes = AustralianClassifierEngine.ClassifyText(ciEnv, "pipeline.env");
        Assert.Equal(3, tokRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(tokRes.Hits, h =>
        {
            Assert.DoesNotContain(slackEnt, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(modernAzdo, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(classicAzdo, h.MaskedValue, StringComparison.Ordinal);
        });

        // Unrelated 52-char base32 string without Azure DevOps context MUST NOT false-positive!
        Assert.Empty(AustralianClassifierEngine.ClassifyText($"BUILD_DIGEST={classicAzdo}\n", "build.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsPowerShellSecureStringGoogleOAuthTailscaleGroqPerplexityCloudflareOriginAndTwilioAuth()
    {
        // 1. PowerShell ConvertTo-SecureString plaintext credentials (with zero-FP on $Var and placeholders)
        var rawPsPwd = "K9!mX#2vR7@qL4zW";
        var psScript =
            "# Exchange Online Automation Script\n" +
            $"$Sec = ConvertTo-SecureString -String '{rawPsPwd}' -AsPlainText -Force\n" +
            "$Safe = ConvertTo-SecureString -String $env:SVC_PASS -AsPlainText -Force\n" +
            "$Placeholder = ConvertTo-SecureString '<ENTER_PASSWORD>' -AsPlainText -Force\n";
        var psRes = AustralianClassifierEngine.ClassifyText(psScript, "Sync-ExchangeMailboxes.ps1");
        var psHit = Assert.Single(psRes.Hits, h => h.RuleId == ClassifierRuleIds.SecretAzureCredential);
        Assert.Equal("[REDACTED POWERSHELL PLAINTEXT CREDENTIAL]", psHit.MaskedValue);
        Assert.DoesNotContain(rawPsPwd, psHit.MaskedValue, StringComparison.Ordinal);

        // 2. Google OAuth (GOCSPX-), Groq (gsk_), Perplexity (pplx-), Tailscale (tskey-auth-), Cloudflare Origin CA, Twilio Auth Token
        var googleOauth = "GOCSPX-" + "8kM2nP5qR9tV3wX7yZ1aB4cD6eF0";
        var groqKey = "gsk_" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF0gH2jK4l";
        var pplxKey = "pplx-" + "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34ef567890";
        var tsKey = "tskey-auth-" + "k9M2nP5qR8tV" + "-" + "7xY9zA1bC3dE5fG7hJ9kL1mN3pQ5rS";
        var cfOrigin = "v1.0-" + "a1b2c3d4e5f60718293a4b5c" + "-" + "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef12";
        var twilioAuth = "7f8e9a0b1c2d3e4f" + "5a6b7c8d9e0f1a2b";
        var cloudEnv =
            $"GOOGLE_CLIENT_SECRET={googleOauth}\n" +
            $"GROQ_API_KEY={groqKey}\n" +
            $"PERPLEXITY_API_KEY={pplxKey}\n" +
            $"TS_AUTHKEY={tsKey}\n" +
            $"CF_ORIGIN_CA_KEY={cfOrigin}\n" +
            $"TWILIO_AUTH_TOKEN={twilioAuth}\n";

        var cloudRes = AustralianClassifierEngine.ClassifyText(cloudEnv, "platform-secrets.env");
        Assert.Equal(6, cloudRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(cloudRes.Hits, h =>
        {
            Assert.DoesNotContain(googleOauth, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(groqKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(pplxKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(tsKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cfOrigin, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(twilioAuth, h.MaskedValue, StringComparison.Ordinal);
        });

        // 3. Zero false positives on unrelated 32-hex MD5 digest and SSH authorized_keys public keys
        Assert.Empty(AustralianClassifierEngine.ClassifyText($"ARCHIVE_MD5={twilioAuth}\n", "checksums.txt").Hits);
        Assert.Empty(AustralianClassifierEngine.ClassifyText(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockPublicKeyMaterialOnlyForAuthorizedKeys0123456789 ops@agency.gov.au\n",
            "authorized_keys").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsAnsiblePlaintextPasswordsNuGetGitLabRunnerDockerHubOpenRouterXaiAndLaunchDarkly()
    {
        // 1. Ansible inventory/group_vars plaintext passwords (zero-FP on Jinja2 templates and Ansible Vault headers)
        var rawSshPwd = "R9!tY#5vB2@kP8wN";
        var ansibleInv =
            "[sovereign_rhel]\n" +
            $"app01.canberra.internal ansible_user=deploy ansible_ssh_pass='{rawSshPwd}'\n" +
            "app02.canberra.internal ansible_user=deploy ansible_ssh_pass='{{ vault_rhel_ssh_pass }}'\n" +
            "app03.canberra.internal ansible_become_pass='$ANSIBLE_VAULT;1.1;AES256'\n";
        var ansRes = AustralianClassifierEngine.ClassifyText(ansibleInv, "hosts.ini");
        var ansHit = Assert.Single(ansRes.Hits, h => h.MaskedValue == "[REDACTED ANSIBLE CREDENTIAL]");
        Assert.DoesNotContain(rawSshPwd, ansHit.MaskedValue, StringComparison.Ordinal);

        // Also verify single-attribute .ini and YAML group_vars.yml where DocumentExtractor normalises '_' -> ' '
        var ansSingleIni = AustralianClassifierEngine.ClassifyBuffer(
            Encoding.UTF8.GetBytes($"app01 ansible_ssh_pass='{rawSshPwd}'\n"),
            "hosts.ini");
        Assert.Single(ansSingleIni.Hits, h => h.MaskedValue == "[REDACTED ANSIBLE CREDENTIAL]");
        var ansYmlBytes = AustralianClassifierEngine.ClassifyBuffer(
            Encoding.UTF8.GetBytes($"all:\n  vars:\n    ansible_winrm_password: '{rawSshPwd}'\n    ansible_become_pass: '{{{{ vault_sudo_pass }}}}'\n"),
            "group_vars.yml");
        Assert.Single(ansYmlBytes.Hits, h => h.MaskedValue == "[REDACTED ANSIBLE CREDENTIAL]");

        // 2. NuGet API key, GitLab Runner/Deploy tokens, Docker Hub PAT, OpenRouter, xAI, and LaunchDarkly SDK key
        var nugetKey = "oy2" + "a3b4c5d6e7f8g9h0j1k2m3n4p5q6r7s8t9u0v1w2x3y";
        var glRunner = "glrt-" + "9xK2mN5pQ8rS1tV4wX7yZ0aB";
        var glDeploy = "gldt-" + "7cD9eF1gH3jK5lM7nP9qR1sT";
        var dockerPat = "dckr_pat_" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0w";
        var openRouter = "sk-or-v1-" + "9f8e7d6c5b4a3210fedcba9876543210" + "ab12cd34ef5678901234567890abcdef";
        var xaiKey = "xai-" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4";
        var ldKey = "sdk-" + "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var ciVars =
            $"NUGET_API_KEY={nugetKey}\n" +
            $"GITLAB_RUNNER_TOKEN={glRunner}\n" +
            $"GITLAB_DEPLOY_TOKEN={glDeploy}\n" +
            $"DOCKER_HUB_PAT={dockerPat}\n" +
            $"OPENROUTER_API_KEY={openRouter}\n" +
            $"XAI_API_KEY={xaiKey}\n" +
            $"LAUNCHDARKLY_SDK_KEY={ldKey}\n";

        var ciRes = AustralianClassifierEngine.ClassifyText(ciVars, "ci-secrets.env");
        Assert.Equal(7, ciRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(ciRes.Hits, h =>
        {
            Assert.DoesNotContain(nugetKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(glRunner, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(glDeploy, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(dockerPat, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(openRouter, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(xaiKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(ldKey, h.MaskedValue, StringComparison.Ordinal);
        });

        // 3. Zero false positives on encrypted Ansible Vault file body
        var vaultFile = "$ANSIBLE_VAULT;1.1;AES256\n36356134623363326431653066393837363534333231\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(vaultFile, "vault.yml").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsPulumiBuildkiteHubSpotSentryAuthRubyGemsCratesIoAndMailchimpWithZeroFp()
    {
        var pulumi = "pul-" + "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var buildkite = "bkua_" + "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e";
        var hubspot = "pat-ap1-" + "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var sentryOrg = "sntrys_" + "eyJpYXQiOjE3NjY2MjA4MDAsInVybCI6Imh0dHBzOi8vc2VudHJ5LmlvIn0_9kM2nP5qR8tV";
        var rubyGems = "rubygems_" + "1a2b3c4d5e6f7a8b" + "9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f";
        var cratesIo = "cio" + "9xK2mN5pQ8rS1tV4" + "wX7yZ0aB3cD5eF7g";
        var mailchimp = "7f8e9a0b1c2d3e4f5a" + "6b7c8d9e0f1a2b-us14";

        var env =
            $"PULUMI_ACCESS_TOKEN={pulumi}\n" +
            $"BUILDKITE_API_TOKEN={buildkite}\n" +
            $"HUBSPOT_PRIVATE_APP_TOKEN={hubspot}\n" +
            $"SENTRY_AUTH_TOKEN={sentryOrg}\n" +
            $"RUBYGEMS_API_KEY={rubyGems}\n" +
            $"CARGO_REGISTRY_TOKEN={cratesIo}\n" +
            $"MAILCHIMP_API_KEY={mailchimp}\n";

        var res = AustralianClassifierEngine.ClassifyText(env, "release.env");
        Assert.Equal(7, res.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(pulumi, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(buildkite, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(hubspot, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(sentryOrg, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(rubyGems, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cratesIo, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(mailchimp, h.MaskedValue, StringComparison.Ordinal);
        });

        // Mailchimp pattern without mailchimp context must NOT false-positive!
        Assert.Empty(AustralianClassifierEngine.ClassifyText($"BUILD_SHARD={mailchimp}\n", "shard.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsPgpassMySqlCnfMapboxSecretShopifySharedResendAndFastlyWithZeroFp()
    {
        // 1. PostgreSQL .pgpass plaintext credentials (skips localhost and comment lines)
        var pgPwd = "S3cur3PgP4ss99!x";
        var pgpass =
            "# host:port:db:user:password\n" +
            $"pg-syd.agency.gov.au:5432:payroll:svc_payroll:{pgPwd}\n" +
            "localhost:5432:devdb:devuser:DevLocalPass123!\n";
        var pgRes = AustralianClassifierEngine.ClassifyText(pgpass, ".pgpass");
        var pgHit = Assert.Single(pgRes.Hits, h => h.MaskedValue == "[REDACTED PGPASS CREDENTIAL]");
        Assert.Equal(ClassifierRuleIds.SecretDbConnectionString, pgHit.RuleId);
        Assert.DoesNotContain(pgPwd, pgHit.MaskedValue, StringComparison.Ordinal);

        // 2. MySQL .my.cnf client credentials
        var myPwd = "M9!ySqL#4vB7@kP2";
        var myCnf =
            "[client]\n" +
            "user=grants_ro\n" +
            $"password={myPwd}\n" +
            "host=mysql-canberra.internal\n";
        var myRes = AustralianClassifierEngine.ClassifyText(myCnf, ".my.cnf");
        var myHit = Assert.Single(myRes.Hits, h => h.MaskedValue == "[REDACTED MYSQL CLIENT CREDENTIAL]");
        Assert.Equal(ClassifierRuleIds.SecretDbConnectionString, myHit.RuleId);
        Assert.DoesNotContain(myPwd, myHit.MaskedValue, StringComparison.Ordinal);

        // 3. Mapbox secret token (ignoring public pk.eyJ...), Shopify Shared Secret, Resend & Fastly API tokens
        var mapboxSecret = "sk.eyJ1Ijoi" + "YWdlbmN5LWF1IiwiYSI6ImNrOTB4eXoifQ" + "." + "9kM2nP5qR8tV1wX4yZ7aB0cD";
        var mapboxPublic = "pk.eyJ1Ijoi" + "YWdlbmN5LWF1IiwiYSI6ImNrOTB4eXoifQ" + "." + "9kM2nP5qR8tV1wX4yZ7aB0cD";
        var shopifySecret = "shpss_" + "a1b2c3d4e5f60718293a4b5c6d7e8f9a";
        var resendKey = "re_" + "9xK2mN5pQ8rS1tV4" + "wX7yZ0aB3cD5eF7gH9jK";
        var fastlyTok = "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX";

        var env =
            $"MAPBOX_SECRET_TOKEN={mapboxSecret}\n" +
            $"MAPBOX_PUBLIC_TOKEN={mapboxPublic}\n" +
            $"SHOPIFY_SHARED_SECRET={shopifySecret}\n" +
            $"RESEND_API_KEY={resendKey}\n" +
            $"FASTLY_API_TOKEN={fastlyTok}\n";

        var tokRes = AustralianClassifierEngine.ClassifyText(env, "edge.env");
        Assert.Equal(4, tokRes.Hits.Count(h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(tokRes.Hits, h =>
        {
            Assert.DoesNotContain(mapboxSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(shopifySecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(resendKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(fastlyTok, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: public Mapbox pk.eyJ token, unrelated re_ token without resend context, and non-pgpass colon text
        Assert.Empty(AustralianClassifierEngine.ClassifyText($"MAPBOX_PK={mapboxPublic}\nREF_CODE={resendKey}\n", "public.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsElasticApiKeyOnePasswordGrafanaCloudLinearOAuthLinodeAndSkipsSopsEnc()
    {
        var elasticB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("esKeyId99:K9!mX#2vR7@qL4zW8nP3"));
        var opPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"d\":\"v1\",\"s\":\"sovereign-agency\",\"v\":1}"));
        var onePassToken = "ops_" + opPayload;
        var grafanaCloud = "glc_" + "eyJvIjoiMTIzNDU2IiwibiI6ImFnZW5jeS1hdSIsImsiOiJROXRYNVZCMmtQOHdOIn0=";
        var linearOAuth = "lin_oauth_" + "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e";
        var linodePat = "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34ef567890a1b2c3d4e5f60718";

        var sample =
            $"Authorization: ApiKey {elasticB64}\n" +
            $"OP_SERVICE_ACCOUNT_TOKEN={onePassToken}\n" +
            $"GRAFANA_CLOUD_TOKEN={grafanaCloud}\n" +
            $"LINEAR_OAUTH_TOKEN={linearOAuth}\n" +
            $"LINODE_API_TOKEN={linodePat}\n";

        var res = AustralianClassifierEngine.ClassifyText(sample, "soc-secrets.env");
        Assert.Equal(5, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED ELASTIC API KEY]");
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED 1PASSWORD SERVICE ACCOUNT]");
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(elasticB64, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(onePassToken, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(grafanaCloud, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(linearOAuth, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(linodePat, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: non-JSON ops_eyJ, invalid non-colon Elastic ApiKey, and SOPS-encrypted ENC[AES256_GCM,...] values
        var cleanSops =
            "database_password: ENC[AES256_GCM,data:aBcDeFgHiJkLmNoPqRsTuVwXyZ123456==,iv:9kM2nP5qR8tV1wX4,tag:7yZ0aB3cD5eF7gH9,type:str]\n" +
            "Authorization: ApiKey bm90LWEtY29sb24ta2V5LXZhbHVl\n" +
            "BAD_OPS=ops_eyJub3R2YWxpZGpzb25hdGFsbCEhISEhISEh\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(cleanSops, "secrets.sops.yaml").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsCockroachSnowflakeNotionFlyLinearWhKafkaSaslAlgoliaWithZeroFp()
    {
        var notionSecret = "ntn_" + "1234567890AbCdEfGhIjKlMnOpQrStUvWxYz9876543210";
        var flyToken = "fo1_" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF";
        var linWh = "lin_wh_" + "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var saslPass = "K9!fKa#2vR7@qL4zW8nP3";
        var algoliaAdmin = "7f8e9a0b1c2d3e4f" + "5a6b7c8d9e0f1a2b";
        var algoliaSearch = "1a2b3c4d5e6f7a8b" + "9c0d1e2f3a4b5c6d";

        var sample =
            "COCKROACH_URL=cockroachdb://svc_au:S3cur3CrDb99!@crdb-syd.internal:26257/grants\n" +
            "SNOWFLAKE_URL=snowflake://etl_ro:S3cur3Sn0w99!@au-agency.ap-southeast-2.snowflakecomputing.com/CITIZEN\n" +
            $"NOTION_TOKEN={notionSecret}\n" +
            $"FLY_API_TOKEN={flyToken}\n" +
            $"LINEAR_WEBHOOK_SECRET={linWh}\n" +
            $"sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username=\"svc\" password=\"{saslPass}\";\n" +
            $"ALGOLIA_ADMIN_API_KEY={algoliaAdmin}\n" +
            $"ALGOLIA_SEARCH_ONLY_KEY={algoliaSearch}\n";

        var res = AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(sample), "kafka-client.properties", "text/plain");
        Assert.Equal(2, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString));
        Assert.Equal(5, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED KAFKA SASL CREDENTIAL]");
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(notionSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(flyToken, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(linWh, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(saslPass, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(algoliaAdmin, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Algolia search-only key & ${VAR} placeholder in Kafka SASL
        var clean =
            $"ALGOLIA_SEARCH_ONLY_KEY={algoliaSearch}\n" +
            "sasl.password=${KAFKA_SASL_PASSWORD}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "client.properties").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsTeamsWorkflowDiscordWebhooksPagerDutyRenderAndAuPbsPrescriberWithZeroFp()
    {
        var teamsWh = "https://agencyau.webhook.office.com/webhookb2/11111111-2222-3333-4444-555555555555@66666666-7777-8888-9999-aaaaaaaaaaaa/IncomingWebhook/9f8e7d6c5b4a3210" + "fedcba9876543210/bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
        var flowWh = "https://prod-14.australiaeast.logic.azure.com:443/workflows/9f8e7d6c5b4a3210" + "fedcba9876543210/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6cD8e";
        var discordWh = "https://discord.com/api/webhooks/1234567890123456789/aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4wX";
        var pdKey = "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var renderKey = "rnd_" + "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX2yZ4";

        var sample =
            "PBS Prescriber Number: 4829103\n" +
            $"TEAMS_WEBHOOK={teamsWh}\n" +
            $"WORKFLOW_WEBHOOK={flowWh}\n" +
            $"DISCORD_WEBHOOK={discordWh}\n" +
            $"PAGERDUTY_ROUTING_KEY={pdKey}\n" +
            $"RENDER_API_KEY={renderKey}\n";

        var res = AustralianClassifierEngine.ClassifyText(sample, "alertmanager.yml");
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuHpi && h.RuleName == "Australian PBS Prescriber Number");
        Assert.Equal(5, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Equal(2, res.Hits.Count(static h => h.MaskedValue == "[REDACTED TEAMS/WORKFLOW WEBHOOK]"));
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED DISCORD WEBHOOK]");
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain("4829103", h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(pdKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(renderKey, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: bare 7-digit order number without prescriber context & non-pagerduty 32-hex commit hash
        var clean = "Order Number: 4829103\nGIT_COMMIT_HASH=9f8e7d6c5b4a3210" + "fedcba9876543210\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "build.log").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsLaravelAppKeyDjangoSecretAuth0MongoAtlasSonarQubeNeonAndAzureAppConfigWithZeroFp()
    {
        // 32-byte AES-256 Base64 Laravel APP_KEY (44 chars)
        var laravelB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("R9!kP2mX7vQ4nT8wZ1bC5dF0gH3jL6yN"));
        var djangoProd = "9xK2!mN5@pQ8#rS1$tV4%wX7^yZ0&aB3*cD5(eF7)gH9+jK1-mN3";
        var djangoDev = "django-insecure-8k2m5p9q1r4s7t0v3w6x9y2z5a8b1c4d7e0f";
        var auth0Secret = "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u";
        var atlasPrivate = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var sonarUser = "squ_" + "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var neonKey = "napi_" + "a3b4c5d6e7f8g9h0j1k2m3n4p5q6r7s8t9u0v1w2x3y4z5a6b7c8d9e0f1g2";
        var appConfigSecret = "R9kP2mX7vQ4nT8wZ1bC5dF" + "0gH3jL6yN2aB4cD6eF8gH=";
        var signalRKey = "7xK2mN5pQ8rS1tV4wX7yZ0" + "aB3cD5eF7gH9jK1mN3pQ5=";

        var sample =
            $"APP_KEY=base64:{laravelB64}\n" +
            $"SECRET_KEY = '{djangoProd}'\n" +
            $"DJANGO_SECRET_KEY='{djangoDev}'\n" +
            $"AUTH0_CLIENT_SECRET={auth0Secret}\n" +
            $"MONGODBATLAS_PRIVATE_KEY={atlasPrivate}\n" +
            $"SONAR_TOKEN={sonarUser}\n" +
            $"NEON_API_KEY={neonKey}\n" +
            $"AZURE_APPCONFIG=\"Endpoint=https://sovereign-syd.azconfig.io;Id=8kLm-l0-s0:XyZ9;Secret={appConfigSecret}\"\n" +
            $"AZURE_SIGNALR=\"Endpoint=https://sovereign-syd.service.signalr.net;AccessKey={signalRKey};Version=1.0;\"\n";

        var res = AustralianClassifierEngine.ClassifyText(sample, "app.env");
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED LARAVEL APP KEY]");
        Assert.Equal(2, res.Hits.Count(static h => h.MaskedValue == "[REDACTED DJANGO SECRET KEY]"));
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED DJANGO SECRET KEY]" && h.Severity == Severities.Critical);
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED DJANGO SECRET KEY]" && h.Severity == Severities.Medium);
        Assert.Equal(2, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretAzureCredential && h.MaskedValue == "[REDACTED AZURE APPCONFIG/SIGNALR CREDENTIAL]"));
        Assert.Equal(7, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));

        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(laravelB64, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(djangoProd, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(auth0Secret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(atlasPrivate, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(sonarUser, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(neonKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(appConfigSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(signalRKey, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: all-zero Laravel key, wrong byte length base64, Django env ref, MongoDB Atlas PUBLIC key, placeholder AppConfig secret
        var clean =
            "APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            "APP_KEY=base64:SGVsbG8gd29ybGQ=\n" +
            "SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY')\n" +
            $"MONGODBATLAS_PUBLIC_KEY={atlasPrivate}\n" +
            "AZURE_APPCONFIG=\"Endpoint=https://sovereign-syd.azconfig.io;Id=8kLm;Secret=placeholder_example_secret_value_0000000000\"\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "settings.py").Hits);
    }

    [Fact]
    public void DocumentExtractor_ExtractsRfc4155MboxMultiMessageArchivesAndDockerComposeEnvironmentListsCleanly()
    {
        // 1. RFC 4155 .mbox multi-message mailbox with folded PSPF header, Base64 CSV attachment & zero cross-message bleed
        var csvAttachment = Convert.ToBase64String(Encoding.UTF8.GetBytes("Order ID,Applicant TFN\n865 414 088,123 456 782\n"));
        var mbox =
            "From grants@agency.gov.au Fri Dec 25 09:00:00 2026\n" +
            "Subject: Weekly Grants Intake\n" +
            "X-Protective-Marking: VER=2018.4, NS=gov.au,\n" +
            "  SEC=PROTECTED, CAVEAT=SH:PERSONAL-PRIVACY\n" +
            "MIME-Version: 1.0\n" +
            "Content-Type: multipart/mixed; boundary=\"RIFFLE_BOUND\"\n\n" +
            "--RIFFLE_BOUND\n" +
            "Content-Type: text/plain; charset=utf-8\n\n" +
            "Attached is the regional grants CSV.\n" +
            "--RIFFLE_BOUND\n" +
            "Content-Type: text/csv; name=\"grants.csv\"\n" +
            "Content-Transfer-Encoding: base64\n\n" +
            csvAttachment + "\n" +
            "--RIFFLE_BOUND--\n" +
            "From ops@agency.gov.au Fri Dec 25 09:30:00 2026\n" +
            "Subject: Routine Reference List\n\n" +
            "Order Reference: 865 414 088\n" +
            "Staging AWS Key: AKIA5RFL9K" + "2M4P7W8X3Q\n";

        var mboxRes = AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(mbox), "foi-export.mbox", "application/mbox");
        Assert.Equal(PspfLevels.Protected, mboxRes.Pspf.HighestLevel);
        Assert.Single(mboxRes.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID in CSV & msg 2 isolated cleanly!
        Assert.Contains(mboxRes.Hits, static h => h.RuleId == ClassifierRuleIds.SecretAwsAccessKey && h.SourceSegment.StartsWith("mbox:msg[2]:", StringComparison.Ordinal));
        Assert.Contains(mboxRes.Hits, static h => h.RuleId == ClassifierRuleIds.PspfMarking && h.SourceSegment.StartsWith("mbox:msg[1]:", StringComparison.Ordinal));

        // 2. Docker Compose YAML list-style environment items (- KEY=VALUE) with key normalisation & URL/base64 preservation
        var laravelB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("R9!kP2mX7vQ4nT8wZ1bC5dF0gH3jL6yN"));
        var composeYml =
            "services:\n" +
            "  api:\n" +
            "    image: registry.internal.gov.au/grants:1.4\n" +
            "    environment:\n" +
            "      - ORDER_ID=865 414 088\n" +
            "      - EMPLOYEE_TFN=123 456 782\n" +
            $"      - APP_KEY=base64:{laravelB64}\n" +
            "      - DATABASE_URL=postgresql://svc_api:S3cur3Comp99!@pg-syd.internal:5432/grants\n";

        var composeRes = AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(composeYml), "docker-compose.yml", "application/x-yaml");
        Assert.Single(composeRes.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID suppressed cleanly!
        Assert.Contains(composeRes.Hits, static h => h.MaskedValue == "[REDACTED LARAVEL APP KEY]");
        Assert.Contains(composeRes.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString);
    }

    [Fact]
    public void ClassifierEngine_DetectsAnthropicOpenAiAdminFcmDropboxBraintreePostmarkMetabaseAndClickHouseWithZeroFp()
    {
        var antAdmin = "sk-ant-admin01-" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF";
        var oaiAdmin = "sk-admin-" + "9xK2mN5pQ8rS1tV4wX7yZ" + "0aB3cD5eF7gH9jK1mN3pQ5rS7tV";
        var fcmKey = "AAAA9xK2mN5:APA91b" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4wX6yZ8aB0cD2eF4gH6jK8lM0nP2qR4sT6uV8wX0yZ2aB4cD6eF8gH0jK2lM4nP6qR8sT";
        var dropboxSl = "sl." + "B2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4wX6yZ8aB0cD2eF4gH6jK8lM0nP2qR4sT6uV8wX0yZ2aB4cD6eF8gH0jK2lM4nP6qR8sT0uV2";
        var braintreeProd = "access_token$production$9a8b7c6d5e4f3a2b$1f2e3d4c5b6a7980fedcba9876543210";
        var postmarkTok = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var metabaseKey = "mb_" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6cD8e";
        var clickhouseKey = "chK9mN5pQ8rS1tV4wX7y" + "Z0aB3cD5eF7gH9jK1mN3";

        var env =
            $"ANTHROPIC_ADMIN_KEY={antAdmin}\n" +
            $"OPENAI_ADMIN_KEY={oaiAdmin}\n" +
            $"FCM_SERVER_KEY={fcmKey}\n" +
            $"DROPBOX_ACCESS_TOKEN={dropboxSl}\n" +
            $"BRAINTREE_TOKEN={braintreeProd}\n" +
            $"POSTMARK_SERVER_TOKEN={postmarkTok}\n" +
            $"METABASE_API_KEY={metabaseKey}\n" +
            $"CLICKHOUSE_API_SECRET={clickhouseKey}\n";

        var res = AustralianClassifierEngine.ClassifyText(env, "integrations.env");
        Assert.Equal(8, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(antAdmin, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(oaiAdmin, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(fcmKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(dropboxSl, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(braintreeProd, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(postmarkTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(metabaseKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(clickhouseKey, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: sandbox Braintree token, unrelated UUID without postmark context, placeholder ClickHouse secret
        var clean =
            "BRAINTREE_SANDBOX=access_token$sandbox$9a8b7c6d5e4f3a2b$1f2e3d4c5b6a7980fedcba9876543210\n" +
            $"CORRELATION_ID={postmarkTok}\n" +
            "CLICKHOUSE_API_SECRET=changeme_example_secret_placeholder_0000\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "sandbox.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsDockerSwarmNatsNKeySeedCohereMistralConsulNomadAndJenkinsWithZeroFp()
    {
        var swarmTok = "SWMTKN-1-" + "49nj1cmql0jkz5s954yi3oex3nedyz0fb0xx14ie39trti4wxv-" + "7vxv8maRTp6gf4ucojz9b1234";
        var natsSeed = "SU" + "ACSSL3R43G74J3A47B5K2M7N6P3Q5R7T2V4W6X5Y2Z3A4B5C6D7E5F";
        var natsPublic = "UA" + "ACSSL3R43G74J3A47B5K2M7N6P3Q5R7T2V4W6X5Y2Z3A4B5C6D7E5F";
        var cohereKey = "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c";
        var mistralKey = "9xK2mN5pQ8rS1tV4" + "wX7yZ0aB3cD5eF7g";
        var consulTok = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var nomadTok = "4d2e9a7c-1b5f-4c8e-9a2d-3f6e8b1c7a45";
        var jenkinsTok = "11" + "9f8e7d6c5b4a3210" + "fedcba9876543210";

        var env =
            $"SWARM_JOIN_TOKEN={swarmTok}\n" +
            $"NATS_NKEY_SEED={natsSeed}\n" +
            $"NATS_NKEY_PUBLIC={natsPublic}\n" +
            $"COHERE_API_KEY={cohereKey}\n" +
            $"MISTRAL_API_KEY={mistralKey}\n" +
            $"CONSUL_HTTP_TOKEN={consulTok}\n" +
            $"NOMAD_TOKEN={nomadTok}\n" +
            $"JENKINS_API_TOKEN={jenkinsTok}\n";

        var res = AustralianClassifierEngine.ClassifyText(env, "infra.env");
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.SecretPemPrivateKey && h.MaskedValue == "[REDACTED NATS NKEY SEED]");
        Assert.Equal(6, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(swarmTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(natsSeed, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cohereKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(mistralKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(consulTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(nomadTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(jenkinsTok, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: NATS public key, bare 34-hex digest without jenkins context, placeholder Consul UUID
        var clean =
            $"NATS_PUBLIC_KEY={natsPublic}\n" +
            $"BUILD_HASH={jenkinsTok}\n" +
            "CONSUL_HTTP_TOKEN=00000000-0000-0000" + "-0000-000000000000\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "public.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsAirflowFernetBitbucketCloudTailscaleOAuthAdyenBackblazeZendeskRedmineGiteaWithZeroFp()
    {
        var fernetKey = Convert.ToBase64String(Encoding.UTF8.GetBytes("Q8!mN2xK5vP9rT4wZ7bC1dF6gH0jL3yS")).Replace('+', '-').Replace('/', '_');
        var bbAccess = "ATCTT3xFfGN0" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF0gH2";
        var tsClient = "tskey-client-" + "k9M2nP5qR8sT1uV" + "-" + "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX";
        var adyenKey = "AQE" + "yhmfxK49xK2mN5pQ8rS1tV4wX7yZ" + "0aB3cD5eF7gH9jK1mN3pQ5rS7tV9wX2";
        var b2Key = "K005" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0w";
        var zendeskTok = "9xK2mN5pQ8rS1tV4wX7y" + "Z0aB3cD5eF7gH9jK1mN3";
        var redmineKey = "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var giteaTok = "1a2b3c4d5e6f7a8b" + "9c0d1e2f3a4b5c6d7e8f9a0b";

        var env =
            $"AIRFLOW__CORE__FERNET_KEY={fernetKey}\n" +
            $"BITBUCKET_REPO_TOKEN={bbAccess}\n" +
            $"TS_OAUTH_CLIENT_SECRET={tsClient}\n" +
            $"ADYEN_LIVE_API_KEY={adyenKey}\n" +
            $"B2_APPLICATION_KEY={b2Key}\n" +
            $"ZENDESK_API_TOKEN={zendeskTok}\n" +
            $"REDMINE_API_KEY={redmineKey}\n" +
            $"GITEA_TOKEN={giteaTok}\n";

        var res = AustralianClassifierEngine.ClassifyText(env, "ops.env");
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED AIRFLOW FERNET KEY]");
        Assert.Equal(8, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(fernetKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(bbAccess, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(tsClient, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(adyenKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(b2Key, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(zendeskTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(redmineKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(giteaTok, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: all-zero Airflow Fernet key & bare 40-hex Git commit SHA
        var clean =
            "AIRFLOW__CORE__FERNET_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            $"GIT_COMMIT_SHA={redmineKey}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "deploy.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsJfrogCircleCiMailerSendKafkaBasicAuthHetznerScalewayVultrSnowflakeWithZeroFp()
    {
        var jfrogTok = "AKCp" + "8kLm2nP5qR8sT1uV4wX7yZ0aB3cD5eF7gH9jK1mN3pQ5rS7tV9wX2yZ4aB6cD8eF0gH2";
        var circleTok = "CCIPAT_" + "9xK2mN5pQ8rS1tV4wX7yZ" + "0aB3cD5eF7gH9jK1mN3pQ";
        var mailerTok = "mlsn." + "9f8e7d6c5b4a3210fedcba9876543210" + "ab12cd34ef5678901234567890abcdef";
        var kafkaBasic = "SRKEY9X2M5P8Q:k9P3mX7qR2vT8wZ4bN6c" + "F1hJ5dL0yS9uA3eG7iK2";
        var hcloudTok = "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u";
        var scwSecret = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var vultrKey = "A9B8C7D6E5F4G3H2J1" + "K0L9M8N7P6Q5R4S3T2";
        var snowPwd = "S3cur3Sn0w#99!AuSyd";

        var env =
            $"JFROG_TOKEN={jfrogTok}\n" +
            $"CIRCLE_TOKEN={circleTok}\n" +
            $"MAILERSEND_API_KEY={mailerTok}\n" +
            $"basic.auth.user.info={kafkaBasic}\n" +
            $"HCLOUD_TOKEN={hcloudTok}\n" +
            $"SCW_SECRET_KEY={scwSecret}\n" +
            $"VULTR_API_KEY={vultrKey}\n" +
            $"SNOWSQL_PWD={snowPwd}\n";

        var res = AustralianClassifierEngine.ClassifyText(env, "platform.env");
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED KAFKA BASIC AUTH]");
        Assert.Contains(res.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString && h.MaskedValue == "[REDACTED SNOWFLAKE CREDENTIAL]");
        Assert.Equal(7, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(jfrogTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(circleTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(mailerTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(kafkaBasic, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(hcloudTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(scwSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(vultrKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(snowPwd, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Vault ConfigProvider placeholders, zero UUID, Scaleway public access key
        var clean =
            "basic.auth.user.info=SRKEY9X2M5P8Q:${vault:secret/data/kafka:sr_secret}\n" +
            "SCW_SECRET_KEY=00000000-0000-0000" + "-0000-000000000000\n" +
            "SCW_ACCESS_KEY=SCW1234567" + "890ABCDEFG\n" +
            "SNOWSQL_PWD=${ENV_SNOWFLAKE_PASS}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "safe.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_DetectsAppSyncPlanetScaleSentryInternalHarnessRazorpayCfTunnelSnykSlackSigningOktaWithZeroFp()
    {
        var appSyncKey = "da2-" + "ab2cdefg3hijk4lmno5pqrs6tu";
        var pscalePw = "pscale_pw_" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c";
        var sentryInt = "sntryi_" + "9xK2mN5pQ8rS1tV4wX7yZ" + "0aB3cD5eF7gH9jK1mN3pQ5rS7tV9wX2";
        var harnessPat = "pat." + "aB2cD4eF6gH8jK0lM2nP4q" + "." + "9f8e7d6c5b" + "4a3210fedcba98" + "." + "k9M2nP5qR8sT1uV4wX7y";
        var rzpLive = "rzp_live_" + "9xK2mN5pQ8rS1tV4";
        var cfTunnelB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("T9!kL2mN5pQ8rS1tV4wX7yZ0aB3cD5eF"));
        var snykTok = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var slackSign = "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var oktaSecret = "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF";

        var json =
            $$"""
            {
              "AccountTag": "a1b2c3d4e5f60718{{""}}293a4b5c6d7e8f90",
              "TunnelSecret": "{{cfTunnelB64}}",
              "APPSYNC_API_KEY": "{{appSyncKey}}",
              "PSCALE_PASSWORD": "{{pscalePw}}",
              "SENTRY_INTERNAL_TOKEN": "{{sentryInt}}",
              "HARNESS_PAT": "{{harnessPat}}",
              "RAZORPAY_KEY": "{{rzpLive}}",
              "SNYK_TOKEN": "{{snykTok}}",
              "SLACK_SIGNING_SECRET": "{{slackSign}}",
              "OKTA_CLIENT_SECRET": "{{oktaSecret}}"
            }
            """;

        var res = AustralianClassifierEngine.ClassifyText(json, "cloudflared-ops.json");
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED CLOUDFLARE TUNNEL SECRET]");
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(appSyncKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(pscalePw, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(sentryInt, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(harnessPat, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(rzpLive, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cfTunnelB64, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(snykTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(slackSign, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(oktaSecret, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Razorpay test key, all-zero TunnelSecret, zero Snyk UUID
        var clean =
            "RAZORPAY_KEY=rzp_test_9xK" + "2mN5pQ8rS1tV4\n" +
            "TunnelSecret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            "SNYK_TOKEN=00000000-0000-0000" + "-0000-000000000000\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "sandbox.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsApplePlistWithCellIsolationAndDetectsWave25SecretsWithZeroFp()
    {
        var infisicalTok = "st." + "9f8e7d6c5b" + "4a3210fedcba98" + "." + "1a2b3c4d5e6f7a8b" + "9c0d1e2f3a4b5c6d" + "." + "a1b2c3d4e5f60718" + "293a4b5c6d7e8f90";
        var vercelBlob = "vercel_blob_rw_" + "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX";
        var discordIdB64 = Convert.ToBase64String(Encoding.ASCII.GetBytes("104829314829314829")).TrimEnd('=');
        var discordBot = $"{discordIdB64}.G9kM2n.aB2cD4eF6gH8jK0l" + $"M2nP4qR6sT8uV0wX2yZ4";
        var cfAccess = "9f8e7d6c5b4a3210fedcba9876543210" + "ab12cd34ef5678901234567890abcdef";
        var upstashTok = "AXk2AAIncDE5ZjhlN2Q2YzViNGEzMjEwZmVkY2JhOTg3NjU0MzIxMA";
        var hcpSecret = "k9P3mX7qR2vT8wZ4bN6cF1hJ" + "5dL0yS9uA3eG7iK2mN5pQ8rS";
        var railwayTok = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";

        var plist =
            $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <!-- PROTECTED // PERSONAL PRIVACY -->
            <plist version="1.0">
              <dict>
                <key>OrderId</key>
                <string>865 414 088</string>
                <key>EmployeeTfn</key>
                <string>123 456 782</string>
                <key>InfisicalToken</key>
                <string>{infisicalTok}</string>
                <key>VercelBlobToken</key>
                <string>{vercelBlob}</string>
                <key>DiscordBotToken</key>
                <string>{discordBot}</string>
                <key>CfAccessClientSecret</key>
                <string>{cfAccess}</string>
                <key>UpstashRedisRestToken</key>
                <string>{upstashTok}</string>
                <key>HcpClientSecret</key>
                <string>{hcpSecret}</string>
                <key>RailwayApiToken</key>
                <string>{railwayTok}</string>
              </dict>
            </plist>
            """;

        var res = AustralianClassifierEngine.ClassifyText(plist, "agency-mdm.mobileconfig");
        Assert.Equal("plist", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // OrderId isolated cleanly!
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED DISCORD BOT TOKEN]");
        Assert.Equal(7, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(infisicalTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(vercelBlob, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(discordBot, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cfAccess, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(upstashTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(hcpSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(railwayTok, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: non-snowflake 3-part base64 string & zero Railway UUID
        var clean =
            "TOKEN=TW9ja05vbk51bWVyaWNTdHJpbmc=.G9kM2n." + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4\n" +
            "RAILWAY_API_TOKEN=00000000-0000-0000" + "-0000-000000000000\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "clean.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsWindowsRegistryWithHex2DecodingAndDetectsWave26SecretsWithZeroFp()
    {
        var supaSecret = "sb_secret_" + "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX2y";
        var repTok = "r8_" + "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX2yZ4a";
        var fwKey = "fw_" + "9xK2mN5pQ8rS1tV4" + "wX7yZ0aB3cD5eF7g";
        var elevenKey = "sk_" + "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34ef567890";
        var gcLive = "live_" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c";
        var ghSecret = "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var boxSecret = "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX";
        var segWrite = "9xK2mN5pQ8rS1tV4" + "wX7yZ0aB3cD5eF7g";
        var mpSecret = "1a2b3c4d5e6f7a8b" + "9c0d1e2f3a4b5c6d";

        var dsnRaw = "postgresql://reg_svc:S3cur3Reg99!@pg-syd.internal:5432/payroll\0";
        var dsnHex = string.Join(',', Encoding.Unicode.GetBytes(dsnRaw).Select(static b => b.ToString("x2")));

        var reg =
            "Windows Registry Editor Version 5.00\r\n\r\n" +
            "; PROTECTED // PERSONAL PRIVACY\r\n" +
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\AgencyAU\\Integrations]\r\n" +
            "\"OrderId\"=\"865 414 088\"\r\n" +
            "\"EmployeeTfn\"=\"123 456 782\"\r\n" +
            $"\"PayrollDsn\"=hex(2):{dsnHex}\r\n" +
            $"\"SupabaseSecret\"=\"{supaSecret}\"\r\n" +
            $"\"ReplicateToken\"=\"{repTok}\"\r\n" +
            $"\"FireworksApiKey\"=\"{fwKey}\"\r\n" +
            $"\"ElevenLabsApiKey\"=\"{elevenKey}\"\r\n" +
            $"\"GoCardlessLiveToken\"=\"{gcLive}\"\r\n" +
            $"\"GitHubClientSecret\"=\"{ghSecret}\"\r\n" +
            $"\"BoxClientSecret\"=\"{boxSecret}\"\r\n" +
            $"\"SegmentWriteKey\"=\"{segWrite}\"\r\n" +
            $"\"MixpanelApiSecret\"=\"{mpSecret}\"\r\n";

        var res = AustralianClassifierEngine.ClassifyText(reg, "agency-server-backup.reg");
        Assert.Equal("reg", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // OrderId cell-isolated!
        Assert.Contains(res.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString); // hex(2): UTF-16LE decoded!
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(supaSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(repTok, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(fwKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(elevenKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(gcLive, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(ghSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(boxSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(segWrite, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(mpSecret, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Supabase publishable key, GoCardless sandbox token, bare 40-hex commit SHA, placeholder Mixpanel secret
        var clean =
            "SUPABASE_KEY=sb_publishable_aB2cD4eF6" + "gH8jK0lM2nP4qR6sT8uV0wX2y\n" +
            "GOCARDLESS_TOKEN=sandbox_aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c\n" +
            $"GIT_COMMIT_SHA={ghSecret}\n" +
            "MIXPANEL_API_SECRET=00000000000000000000000000000000\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "public.env").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsLdifWithFoldedBase64AndDetectsWave27SecretsWithZeroFp()
    {
        var octoKey = "API-" + "9K2M5P8Q3R7T1V4W6X0Z8B2C4D6F";
        var bkAgent = "bkag_" + "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var bwToken = "0.8f4c2e1b" + "-7d30-4a9e-b1c5-6f2e9a4d8031.aB2cD4eF6gH8jK0lM2nP4q:k9P3mX7q" + "R2vT8wZ4bN6cF1hJ==";
        var typeform = "tfp_" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF" + "_k9M2nP5qR8sT1u";
        var contentful = "CFPAT-" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6cD8e";
        var wandbKey = "9f8e7d6c5b4a3210fedc" + "ba9876543210ab12cd34";
        var deepseekKey = "sk-" + "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var plaidSec = "1a2b3c4d5e6f7a8" + "b9c0d1e2f3a4b5c";
        var sshaPwdB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("{SSHA}k9P3mX7qR2vT8wZ4bN6c" + "F1hJ5dL0yS9uA3eG7iK2"));
        var tfnB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("123 456 782"));

        var ldif =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "version: 1\n" +
            "dn: uid=jcitizen,ou=staff,dc=agency,dc=gov,dc=au\n" +
            "objectClass: inetOrgPerson\n" +
            "orderId: 865 414 088\n" +
            $"employeeTfn:: {tfnB64[..8]}\n" +
            $" {tfnB64[8..]}\n" +
            $"userPassword:: {sshaPwdB64}\n" +
            $"octopusApiKey: {octoKey}\n" +
            $"buildkiteAgentToken: {bkAgent}\n" +
            $"bitwardenAccessToken: {bwToken}\n" +
            $"typeformPat: {typeform}\n" +
            $"contentfulPat: {contentful}\n" +
            $"wandbApiKey: {wandbKey}\n" +
            $"deepSeekApiKey: {deepseekKey}\n" +
            $"plaidClientSecret: {plaidSec}\n";

        var res = AustralianClassifierEngine.ClassifyText(ldif, "directory-export.ldif");
        Assert.Equal("ldif", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // orderId isolated; folded base64 TFN decoded!
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED LDAP PASSWORD]");
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(octoKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(bkAgent, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(bwToken, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(typeform, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(contentful, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(wandbKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(deepseekKey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(plaidSec, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: all-letter API- string, bare 40-hex commit SHA, placeholder userPassword
        var clean =
            "HEADER=API-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZAB\n" +
            $"GIT_COMMIT_SHA={wandbKey}\n" +
            "userPassword: changeme_example_placeholder\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "clean.ldif").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsHttpRequestFileAndDetectsWave28SecretsWithZeroFp()
    {
        var hasuraSecret = "S3cur3HasuraAdm99!AuSyd";
        var dynatrace = "dt0c01." + "A2B3C4D5E6F7G2H3J4K5M6N7" + "." + "P2Q3R4S5T6U7V2W3X4Y5Z6A7B2C3D4E5F6G7H2J3K4M5N6P7Q2R3S4T5U6V7W2X3";
        var pinecone = "pcsk_" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u";
        var langsmith = "lsv2_pt_" + "9f8e7d6c5b4a3210" + "fedcba9876543210" + "_ab12cd34ef";
        var langfuse = "sk-lf-" + "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var posthog = "phx_" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6cD8e";
        var tavily = "tvly-prod-" + "aB2cD4eF6gH8jK0l" + "M2nP4qR6sT8uV0wX";
        var easypost = "EZAK" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF0gH2jK4lM6n";
        var assemblyAi = "9f8e7d6c5b4a3210" + "fedcba9876543210";

        var httpFile =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "@orderId = 865 414 088\n" +
            "@employeeTfn = 123 456 782\n\n" +
            "### Grants GraphQL Query\n" +
            "POST https://graphql.agency.internal/v1/graphql HTTP/1.1\n" +
            $"X-Hasura-Admin-Secret: {hasuraSecret}\n" +
            $"X-Dynatrace-Token: {dynatrace}\n" +
            $"X-Pinecone-Key: {pinecone}\n" +
            $"X-LangSmith-Key: {langsmith}\n" +
            $"X-Langfuse-Secret: {langfuse}\n" +
            $"X-PostHog-Key: {posthog}\n" +
            $"X-Tavily-Key: {tavily}\n" +
            $"X-EasyPost-Key: {easypost}\n" +
            $"X-AssemblyAI-Key: {assemblyAi}\n\n" +
            "{\"order_id\": \"865 414 088\", \"medicare_number\": \"2428 77910 1\"}\n";

        var res = AustralianClassifierEngine.ClassifyText(httpFile, "grants-api-tests.http");
        Assert.Equal("http", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // @orderId and JSON order_id both isolated!
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuMedicare);
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED HASURA ADMIN SECRET]");
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(hasuraSecret, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(dynatrace, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(pinecone, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(langsmith, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(langfuse, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(posthog, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(tavily, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(easypost, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(assemblyAi, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Langfuse public pk-lf-, PostHog public phc_, EasyPost test EZTK, placeholder Hasura secret, bare 32-hex commit hash
        var clean =
            "LANGFUSE_PUBLIC_KEY=pk-lf-8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031\n" +
            "POSTHOG_PUBLIC_KEY=phc_aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6cD8e\n" +
            "EASYPOST_TEST_KEY=EZTKaB2cD4eF6gH8jK0lM2nP4qR6s" + "T8uV0wX2yZ4aB6cD8eF0gH2jK4lM6n\n" +
            "X-Hasura-Admin-Secret: {{HASURA_ADMIN_SECRET}}\n" +
            $"MD5_CHECKSUM={assemblyAi}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "public.http").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsSystemdServiceUnitAndDetectsWave29SecretsWithZeroFp()
    {
        var netlify = "nfp_" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c";
        var clickup = "pk_48291045_" + "A1B2C3D4E5F6G7H8J9K0M1N2P3Q4R5S6";
        var honeycomb = "hcaik_" + "01h9k2m5p8q3r7t1v4w6x0z8b2c4d6f8g1j3k5m7n9p2q4r6s8t0v2w4x6";
        var readme = "rdme_" + "a1b2c3d4e5f6g7h8j9k0m1n2p3q4r5s6t7u8v9w0x1y2z3a4b5c6d7e8f9g0h1j2k3m4n5";
        var cerebras = "csk-" + "a1b2c3d4e5f6g7h8j9k0m1n2p3q4r5s6t7u8v9w0x1y2z3a4";
        var together = "tgp_v1_" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF";
        var cloudinary = "cloudinary://123456789012345:aB2cD4eF6gH8jK0lM2nP4qR6sT8@agencyau-media";
        var xero = "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF0gH2";
        var myob = "k9P3mX7qR2vT8wZ4" + "bN6cF1hJ5dL0yS9u";

        var unit =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "[Unit]\n" +
            "Description=Agency Sovereign Payroll Sync Daemon\n\n" +
            "[Service]\n" +
            "Environment=\"ORDER_ID=865 414 088\" \"EMPLOYEE_TFN=123 456 782\"\n" +
            $"Environment=NETLIFY_AUTH_TOKEN={netlify}\n" +
            $"Environment=CLICKUP_API_TOKEN={clickup}\n" +
            $"Environment=HONEYCOMB_API_KEY={honeycomb}\n" +
            $"Environment=README_API_KEY={readme}\n" +
            $"Environment=CEREBRAS_API_KEY={cerebras}\n" +
            $"Environment=TOGETHER_API_KEY={together}\n" +
            $"Environment=CLOUDINARY_URL={cloudinary}\n" +
            $"Environment=XERO_CLIENT_SECRET={xero}\n" +
            $"Environment=MYOB_CLIENT_SECRET={myob}\n" +
            "ExecStart=/usr/local/bin/payroll-sync \\\n" +
            "  --dsn=postgresql://svc_unit:S3cur3Unit99!@pg-syd.internal:5432/payroll\n";

        var res = AustralianClassifierEngine.ClassifyText(unit, "agency-payroll-sync.service");
        Assert.Equal("systemd", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated from EMPLOYEE_TFN!
        Assert.Contains(res.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString);
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED CLOUDINARY URI]");
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(netlify, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(clickup, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(honeycomb, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(readme, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(cerebras, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(together, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain("aB2cD4eF6gH8jK0lM2nP4qR6sT8", h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(xero, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(myob, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: placeholder secrets & unrelated 48-char string without xero/myob context
        var clean =
            "[Service]\n" +
            "Environment=XERO_CLIENT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" +
            "Environment=MYOB_CLIENT_SECRET=example_placeholder_secret_123456\n" +
            $"Environment=RANDOM_BUILD_ID={xero}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "clean.service").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsDockerfileAndDetectsWave30SecretsWithZeroFp()
    {
        var gitlabAgent = "glagent-" + "aB2cD4eF6gH8jK0lM2nP4qR6sT";
        var databricksOauth = "dose" + "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var flutterwave = "FLWS" + "ECK-" + "9f8e7d6c5b4a3210" + "fedcba9876543210" + "-X";
        var asana = "2/12048291045123/12048291045999:9f8e7d6c5b4a3210" + "fedcba9876543210";
        var voyage = "pa-" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6cD8e";
        var intercom = Convert.ToBase64String(Encoding.UTF8.GetBytes("tok:9f8e7d6c5b4a3210_au_prod_intercom_token_48291045"));
        var statsig = "secret-" + "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c";
        var airwallex = "9f8e7d6c5b4a3210" + "fedcba9876543210a1b2c3d4e5f60718" + "293a4b5c6d7e8f90123456789abcdef0123456789abcdef0";
        var deepgram = "9f8e7d6c5b4a3210" + "fedcba9876543210a1b2c3d4";

        var dockerfile =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "FROM mcr.microsoft.com/dotnet/aspnet:11.0-noble-chiseled\n" +
            "ARG GITLAB_AGENT_TOKEN=" + gitlabAgent + "\n" +
            "ENV ORDER_ID=\"865 414 088\" EMPLOYEE_TFN=\"123 456 782\" \\\n" +
            $"    DATABRICKS_OAUTH_SECRET={databricksOauth} \\\n" +
            $"    FLUTTERWAVE_SECRET_KEY={flutterwave}\n" +
            $"ENV ASANA_PAT {asana}\n" +
            $"ENV VOYAGE_API_KEY={voyage}\n" +
            $"ENV INTERCOM_ACCESS_TOKEN={intercom}\n" +
            $"ENV STATSIG_SERVER_SECRET_KEY={statsig}\n" +
            $"ENV AIRWALLEX_API_KEY={airwallex}\n" +
            $"ENV DEEPGRAM_API_KEY={deepgram}\n" +
            "RUN /usr/local/bin/migrate \\\n" +
            "    --dsn=postgresql://svc_docker:S3cur3Docker99!@pg-syd.internal:5432/grants\n";

        var res = AustralianClassifierEngine.ClassifyText(dockerfile, "Dockerfile.prod");
        Assert.Equal("dockerfile", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID cleanly isolated from EMPLOYEE_TFN!
        Assert.Contains(res.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString);
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED INTERCOM ACCESS TOKEN]");
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(gitlabAgent, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(databricksOauth, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(flutterwave, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(asana, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(voyage, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(intercom, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(statsig, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(airwallex, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(deepgram, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Flutterwave test key, Statsig client key, bare SHA-1 / SHA-384 hashes without vendor context
        var clean =
            "FROM scratch\n" +
            "ENV FLUTTERWAVE_TEST_KEY=FLWS" + "ECK_TEST-9f8e7d6c5b4a3210" + "fedcba9876543210-X\n" +
            "ENV STATSIG_CLIENT_KEY=client-aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c\n" +
            $"ENV GIT_COMMIT_SHA={deepgram}\n" +
            $"ENV ARTIFACT_SHA384={airwallex}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "Containerfile").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsGitAndSshConfigAndDetectsWave31AustralianSaasSecretsWithZeroFp()
    {
        var telnyx = "KEY01" + "8F4C2E1B7D304A9EB1C56F" + "_" + "aB2cD4eF6gH8jK0lM2nP4q";
        var retool = "retool_01_" + "9f8e7d6c5b4a3210" + "fedcba9876543210a1b2c3d4e5f60718" + "293a4b5c6d7e8f90";
        var wandbV1 = "wandb_v1_" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u";
        var calLive = "cal_live_" + "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var convex = "prod:au-grants-syd|" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u==";
        var msgMedia = "k9P3mX7qR2vT8wZ4" + "bN6cF1hJ5dL0yS9u";
        var campMon = "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2uV4wX6yZ8aB0cD2eF4gH6jK8l==";
        var clickSend = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var pinPay = "9xK2mN5pQ8rS1t" + "V4wX7yZ0aB3cD5";

        var gitConfig =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "[url \"https://deploy_bot:S3cur3GitCfg99!@git.internal.gov.au/\"]\n" +
            "    insteadOf = https://git.internal.gov.au/\n" +
            "[riffle]\n" +
            "    orderId = 865 414 088\n" +
            "    employeeTfn = 123 456 782\n";

        var gitRes = AustralianClassifierEngine.ClassifyText(gitConfig, ".gitconfig");
        Assert.Equal("gitconfig", gitRes.FormatInspected);
        Assert.Equal(PspfLevels.Protected, gitRes.Pspf.HighestLevel);
        Assert.Single(gitRes.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // orderId isolated cleanly!
        Assert.Contains(gitRes.Hits, static h => h.MaskedValue == "[REDACTED CREDENTIAL URL]");

        var sshConfig =
            "# OFFICIAL: Sensitive\n" +
            "Host grants-bastion-syd\n" +
            "    HostName bastion.syd.internal\n" +
            "    SetEnv \"ORDER_ID=865 414 088\" \"EMPLOYEE_TFN=123 456 782\"\n" +
            $"    SetEnv TELNYX_API_KEY={telnyx} RETOOL_API_TOKEN={retool}\n" +
            $"    SetEnv WANDB_KEY={wandbV1} CAL_API_KEY={calLive}\n" +
            $"    SetEnv CONVEX_DEPLOY_KEY={convex}\n" +
            $"    SetEnv MESSAGEMEDIA_API_SECRET={msgMedia}\n" +
            $"    SetEnv CAMPAIGN_MONITOR_API_KEY={campMon}\n" +
            $"    SetEnv CLICKSEND_API_KEY={clickSend}\n" +
            $"    SetEnv PIN_PAYMENTS_SECRET_KEY={pinPay}\n" +
            "    ProxyCommand ssh -W %h:%p postgresql://ssh_jump:S3cur3SshJump99!@pg-syd.internal:5432/audit\n";

        var sshRes = AustralianClassifierEngine.ClassifyText(sshConfig, "/home/ops/.ssh/config");
        Assert.Equal("sshconfig", sshRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, sshRes.Pspf.HighestLevel);
        Assert.Single(sshRes.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(sshRes.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString);
        Assert.Contains(sshRes.Hits, static h => h.MaskedValue == "[REDACTED CONVEX DEPLOY KEY]");
        Assert.Equal(9, sshRes.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Equal(4, sshRes.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken && h.Jurisdiction == "AU"));
        Assert.All(sshRes.Hits, h =>
        {
            Assert.DoesNotContain(telnyx, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(retool, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(wandbV1, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(calLive, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(convex, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(msgMedia, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(campMon, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(clickSend, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(pinPay, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: Cal.com test key, Convex dev key, unrelated UUID without ClickSend context
        var clean =
            "Host clean-bastion\n" +
            "    SetEnv CAL_TEST_KEY=cal_test_9f8e7d6c5b4" + "a3210fedcba9876543210\n" +
            "    SetEnv CONVEX_DEV_KEY=dev:au-grants-dev|aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u==\n" +
            $"    SetEnv CORRELATION_ID={clickSend}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "ssh_config").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsCrontabAndDetectsWave32AustralianEnterpriseSecretsWithZeroFp()
    {
        var checkly = "cu_" + "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var fastmail = "fmu1-8f4c2e1b-" + "9f8e7d6c5b4a3210" + "fedcba9876543210" + "-0-" + "a1b2c3d4e5f60718" + "293a4b5c6d7e8f90";
        var safetyCulture = "scapi_" + "9f8e7d6c5b4a3210" + "fedcba9876543210a1b2c3d4e5f60718" + "293a4b5c6d7e8f90";
        var klaviyo = "pk_" + "9f8e7d6c5b4a3210" + "fedcba9876543210ab";
        var runpod = "rpa_" + "A1B2C3D4E5F6G7H8J9K0M1N2P3Q4R5S6T7U8V9W0";
        var opsgenie = "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var rollbar = "9f8e7d6c5b4a3210" + "fedcba9876543210";
        var deputy = "a1b2c3d4e5f60718" + "293a4b5c6d7e8f90";
        var empHero = "aB2cD4eF6gH8jK0lM2nP" + "4qR6sT8uV0wX2yZ4aB6c";

        var cron =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "ORDER_ID=865 414 088\n" +
            "EMPLOYEE_TFN=123 456 782\n" +
            $"CHECKLY_API_KEY={checkly}\n" +
            $"FASTMAIL_API_TOKEN={fastmail}\n" +
            $"SAFETYCULTURE_TOKEN={safetyCulture}\n" +
            $"KLAVIYO_PRIVATE_KEY={klaviyo}\n" +
            $"RUNPOD_API_KEY={runpod}\n" +
            $"ROLLBAR_SERVER_TOKEN={rollbar}\n" +
            $"DEPUTY_PERMANENT_TOKEN={deputy}\n" +
            $"EMPLOYMENT_HERO_API_KEY={empHero}\n" +
            $"0 2 * * * curl -H \"Authorization: GenieKey {opsgenie}\" https://api.opsgenie.com/v2/alerts\n" +
            "@daily /usr/local/bin/backup --dsn postgresql://cron_ro:S3cur3Cron99!@pg-syd.internal:5432/payroll\n";

        var res = AustralianClassifierEngine.ClassifyText(cron, "/etc/cron.d/agency-payroll.cron");
        Assert.Equal("crontab", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated cleanly!
        Assert.Contains(res.Hits, static h => h.RuleId == ClassifierRuleIds.SecretDbConnectionString);
        Assert.Equal(9, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken));
        Assert.Equal(2, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken && h.Jurisdiction == "AU"));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(checkly, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(fastmail, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(safetyCulture, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(klaviyo, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(runpod, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(opsgenie, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(rollbar, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(deputy, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(empHero, h.MaskedValue, StringComparison.Ordinal);
        });

        // Zero false positives: bare UUID & bare 32-hex without vendor context
        var clean =
            $"TRACE_ID={opsgenie}\n" +
            $"MD5_HASH={rollbar}\n" +
            "@hourly /usr/local/bin/healthcheck --quiet\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "crontab").Hits);
    }

    [Fact]
    public void ClassifierEngine_ExtractsNginxAndApacheConfigsAndDetectsWave33AustralianSecretsWithZeroFp()
    {
        var paddle = "pdl_live_apikey_" + "aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF";
        var trigger = "tr_prod_" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8u";
        var unkey = "unkey_" + "aB2cD4eF6gH8jK0lM2nP4qR6sT8u";
        var inngest = "signkey-prod-" + "9f8e7d6c5b4a3210" + "fedcba9876543210a1b2c3d4e5f60718" + "293a4b5c6d7e8f90";
        var axiom = "xaat-" + "8f4c2e1b-7d30-4a9e" + "-b1c5-6f2e9a4d8031";
        var eway = "S3cur3Ew4yR4p1d!99";
        var basiq = "aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX" + "2yZ4aB6cD8eF0gH2jK4lM6nP8qR0sT2u==";
        var ausPost = "4d2e9a7c-1b5f-4c8e-9a2d-3f6e8b1c7a45";
        var keyPay = "9xK2mN5pQ8rS1tV4wX7yZ" + "0aB3cD5eF7gH9jK1mN3pQ";

        var nginx =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "server {\n" +
            "    set $order_id \"865 414 088\";\n" +
            "    set $employee_tfn \"123 456 782\";\n" +
            $"    proxy_set_header X-Paddle-Key \"{paddle}\";\n" +
            $"    proxy_set_header X-Trigger-Key \"{trigger}\";\n" +
            $"    proxy_set_header X-Unkey-Root \"{unkey}\";\n" +
            $"    proxy_set_header X-Inngest-Key \"{inngest}\";\n" +
            $"    proxy_set_header X-Axiom-Token \"{axiom}\";\n" +
            $"    fastcgi_param EWAY_API_PASSWORD \"{eway}\";\n" +
            $"    fastcgi_param BASIQ_API_KEY \"{basiq}\";\n" +
            $"    fastcgi_param AUSPOST_API_KEY \"{ausPost}\";\n" +
            $"    fastcgi_param KEYPAY_API_KEY \"{keyPay}\";\n" +
            "    proxy_pass https://nginx_svc:S3cur3Nginx99!@upstream-syd.internal:8443/api;\n" +
            "}\n";

        var res = AustralianClassifierEngine.ClassifyText(nginx, "/etc/nginx/nginx.conf");
        Assert.Equal("nginx", res.FormatInspected);
        Assert.Equal(PspfLevels.Protected, res.Pspf.HighestLevel);
        Assert.Single(res.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn); // $order_id isolated cleanly!
        Assert.Contains(res.Hits, static h => h.MaskedValue == "[REDACTED CREDENTIAL URL]");
        Assert.Equal(10, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken)); // 9 Wave 33 + 1 upstream URL credential
        Assert.Equal(4, res.Hits.Count(static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken && h.Jurisdiction == "AU"));
        Assert.All(res.Hits, h =>
        {
            Assert.DoesNotContain(paddle, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(trigger, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(unkey, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(inngest, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(axiom, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(eway, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(basiq, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(ausPost, h.MaskedValue, StringComparison.Ordinal);
            Assert.DoesNotContain(keyPay, h.MaskedValue, StringComparison.Ordinal);
        });

        // Apache .htaccess test: isolates SetEnv ORDER_ID & catches RequestHeader + ProxyPass credentials
        var htaccess =
            "# OFFICIAL: Sensitive\n" +
            "SetEnv ORDER_ID \"865 414 088\"\n" +
            "SetEnv EMPLOYEE_TFN \"123 456 782\"\n" +
            $"RequestHeader set X-Basiq-Api-Key \"{basiq}\"\n" +
            "ProxyPass /grants https://apache_svc:S3cur3Apache99!@api-syd.internal/grants\n";
        var apacheRes = AustralianClassifierEngine.ClassifyText(htaccess, ".htaccess");
        Assert.Equal("apache", apacheRes.FormatInspected);
        Assert.Equal(PspfLevels.OfficialSensitive, apacheRes.Pspf.HighestLevel);
        Assert.Single(apacheRes.Hits, static h => h.RuleId == ClassifierRuleIds.AuTfn);
        Assert.Contains(apacheRes.Hits, static h => h.MaskedValue == "[REDACTED CREDENTIAL URL]");
        Assert.Contains(apacheRes.Hits, static h => h.RuleId == ClassifierRuleIds.SecretSaasApiToken && h.Jurisdiction == "AU");

        // Zero false positives: Paddle sandbox, Trigger.dev dev, Inngest test key, bare UUID without AusPost context
        var clean =
            "server {\n" +
            "    proxy_set_header X-Paddle-Sdbx \"pdl_sdbx_apikey_aB2cD4eF6gH8jK0lM2nP4q" + "R6sT8uV0wX2yZ4aB6cD8eF\";\n" +
            "    proxy_set_header X-Trigger-Dev \"tr_dev_aB2cD4eF6gH8jK0lM2nP4qR6sT8u\";\n" +
            "    proxy_set_header X-Inngest-Test \"signkey-test-9f8e7d6c5b4a3210" + "fedcba9876543210a1b2c3d4e5f60718" + "293a4b5c6d7e8f90\";\n" +
            $"    fastcgi_param REQUEST_UUID \"{ausPost}\";\n" +
            "}\n";
        Assert.Empty(AustralianClassifierEngine.ClassifyText(clean, "nginx.conf").Hits);
    }

    private static void WriteEntry(ZipArchive zip, string path, string content)
    {
        var entry = zip.CreateEntry(path);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        writer.Write(content);
    }
}
