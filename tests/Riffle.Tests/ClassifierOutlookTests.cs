using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;
using static Riffle.Tests.OutlookFileBuilder;

namespace Riffle.Tests;

/// <summary>
/// Outlook data files. These are written by the test from the published format, and the reader was also checked by
/// hand against files that Outlook wrote, which hold real people's mail and so are not kept here.
/// </summary>
public sealed class ClassifierOutlookTests
{
    private static readonly DateTime Day = new(2025, 7, 1, 4, 5, 0, DateTimeKind.Utc);

    private static ClassificationResult Classify(byte[] file, string name = "archive.pst") => AustralianClassifierEngine.ClassifyBuffer(file, name);

    /// <summary>A tax file number for each number given.</summary>
    private static string TaxFileNumber(int i)
    {
        int[] weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
        for (var n = 100_000_000 + (i * 1_000); ; n++)
        {
            var digits = n.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (digits.Select((d, at) => (d - '0') * weights[at]).Sum() % 11 == 0) return $"{digits[..3]} {digits[3..6]} {digits[6..]}";
        }
    }

    private static OutlookItem Note(string subject, string body, params (string, object)[] attachments) =>
        new([(Subject, subject), (Received, Day), (Body, body)], attachments);

    private static OutlookFileBuilder Mailbox(OutlookVersion version, int encoding)
    {
        var mailbox = new OutlookFileBuilder(version, encoding);
        var top = mailbox.AddFolder("Top of Outlook data file");
        var inbox = mailbox.AddFolder("Inbox", top);
        var payroll = mailbox.AddFolder("Payroll", inbox);
        var contacts = mailbox.AddFolder("Contacts", top);

        // A line for each of 1,500 people is long enough for a list of lists of blocks.
        var staff = "Employee,TFN\n" + string.Concat(Enumerable.Range(0, 1_500).Select(static i => $"Person {i} {new string('x', 40)},{TaxFileNumber(i)}\n"));
        mailbox.AddMessage(payroll, new OutlookItem(
            [
                (Subject, "\u0001\u0005RE: Staff list"), (Sender, "Casey Lee"), (To, "Payroll"), (Received, Day), (0x0E03, new string('c', 900)), (0x5D01, "casey@agency.gov.au"), (0x3FDE, "x"),
                (Headers, $"X-Protective-Marking: VER=2018.4, NS=gov.au,\r\n SEC=PROTECTED\r\nX-Other: {new string('h', 1_500)}\r\n"), (Html, "<p>Card <b>4111 1111 1111 1111</b></p>"u8.ToArray()),
            ],
            ("staff.csv", Encoding.UTF8.GetBytes(staff)),
            ("Fwd", new OutlookItem([(Subject, "Fwd"), (Body, "Medicare card number: 2428 77910 1")], ("inner.txt", "Tax file number: 865 414 088"u8.ToArray()))),
            ("a.txt", "One"u8.ToArray()), ("b.txt", "Two"u8.ToArray()), ("c.txt", "Three"u8.ToArray())));

        byte[] rich = [.. new byte[8], .. "MELA"u8, .. new byte[4], .. @"{\rtf1\ansi Passport number: PA1234567\par}"u8];
        mailbox.AddMessage(inbox, new OutlookItem([(Subject, "Rich"), (Rtf, rich)]));
        for (var i = 0; i < 60; i++) mailbox.AddMessage(inbox, Note($"Meeting {i}", "See you there."));
        for (var i = 0; i < 12; i++) mailbox.AddMessage(contacts, new OutlookItem([(FirstName, "Robin"), (LastName, $"Example{(char)('a' + i)}"), (Mobile, $"0412 345 {600 + i}"), (HomeAddress, $"{i + 1} Example Street, Dubbo NSW 2830")]));
        return mailbox;
    }

    public static TheoryData<OutlookVersion, int> Versions
    {
        get
        {
            var all = new TheoryData<OutlookVersion, int>();
            foreach (var version in Enum.GetValues<OutlookVersion>())
            {
                for (var encoding = 0; encoding <= 2; encoding++) all.Add(version, encoding);
            }

            return all;
        }
    }

    [Theory]
    [MemberData(nameof(Versions))]
    public void EveryMessage_IsReadWithWhatIsAttached(OutlookVersion version, int encoding)
    {
        var file = Mailbox(version, encoding).Build();

        var result = Classify(file);

        Assert.Equal("pst", result.FormatInspected);
        Assert.Empty(result.Warnings);
        Assert.False(result.Truncated);
        Assert.Equal(1_501, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal(PspfLevels.Protected, result.Pspf.HighestLevel);
        Assert.Contains(ClassifierRuleIds.ContactDetails, result.UniqueRuleIds);
        string Place(string rule) => result.Hits.First(h => h.RuleId == rule).SourceSegment;
        Assert.StartsWith("pst:Inbox/Payroll, 2025-07-01 04.05:", Place(ClassifierRuleIds.AuTfn), StringComparison.Ordinal);
        Assert.StartsWith("pst:Inbox/Payroll, 2025-07-01 04.05:body", Place(ClassifierRuleIds.AuMedicare), StringComparison.Ordinal);
        Assert.StartsWith("pst:Inbox/Payroll, 2025-07-01 04.05:html", Place(ClassifierRuleIds.PaymentCardLuhn), StringComparison.Ordinal);
        Assert.StartsWith("pst:Inbox:body", Place(ClassifierRuleIds.AuPassport), StringComparison.Ordinal);

        var segments = DocumentExtractor.Extract(file, "archive.pst").Segments;
        Assert.Equal(74, segments.Count(static s => s.Source.EndsWith(":headers", StringComparison.Ordinal)));
        Assert.Contains(segments, static s => s.Text.StartsWith("Subject: RE: Staff list\nFrom: Casey Lee casey@agency.gov.au\nTo: Payroll\n", StringComparison.Ordinal));

        // The same, a piece at a time.
        var ranged = DocumentExtractor.Extract(RangedFile.Whole(file));
        Assert.Equal(segments, ranged.Segments);
    }

    [Fact]
    public void Archive_ThatIsNotReadInFullSaysWhatWasMissed()
    {
        var mailbox = Mailbox(OutlookVersion.Outlook2003, 1);
        var folder = mailbox.AddFolder("Old");
        var damaged = mailbox.AddMessage(folder, Note("Damaged", "Tax file number: 123 456 782"));
        var picture = Note("Photos", "Here they are.", ("a.jpg", (byte[])[0xFF, 0xD8, 0xFF, 0xE0, .. new byte[500]]), ("b.jpg", "name,tfn\nCasey,123 456 782\n"u8.ToArray()), ("notes.dat", (byte[])[0xFF, 0xD8, 0xFF, 0xE0, .. new byte[500]]));
        mailbox.AddMessage(folder, picture);
        var file = mailbox.Build();
        file.AsSpan(mailbox.PlaceOf(damaged), 12).Clear();

        var result = Classify(file);

        Assert.Equal(1_502, result.CountsByRule[ClassifierRuleIds.AuTfn]); // The one that was given the name of a photo.
        Assert.True(result.Truncated);
        Assert.Equal(
            [
                "One message is damaged and was not read",
                "Riffle does not open pictures, sound or programs, and one was attached, such as 'a.jpg'",
                "notes.dat: Riffle does not open files of this kind (jpeg)",
            ],
            result.Warnings);
    }

    [Fact]
    public void Archive_ThatCannotBeReadIsNeverCalledClean()
    {
        var file = Mailbox(OutlookVersion.Outlook2003, 1).Build();
        void Check(byte[] content, string why)
        {
            var result = Classify(content);
            Assert.False(DocumentExtractor.CouldInspect(result.FormatInspected));
            Assert.Equal([why], result.Warnings);
        }

        Check(file[..^1], "Only the start of the Outlook file could be read, and its messages cannot be found without the rest");
        Check(new OutlookFileBuilderWith(0x10).Build(), "Windows has encrypted the Outlook file, so its messages were not read");
        var noList = file.ToArray();
        noList[224] ^= 0xFF;
        Check(noList, "The Outlook file is damaged, so its messages were not read");

        // An archive with nothing in it is another matter.
        var empty = new OutlookFileBuilder(OutlookVersion.Outlook2003);
        empty.AddFolder("Inbox");
        Assert.True(DocumentExtractor.CouldInspect(Classify(empty.Build()).FormatInspected));
    }

    private sealed class OutlookFileBuilderWith(int encoding)
    {
        public byte[] Build() => Mailbox(OutlookVersion.Outlook2003, encoding).Build();
    }

    [Fact]
    public void LargeArchive_IsReadFromEveryPart()
    {
        const int count = 3_000;
        var mailbox = new OutlookFileBuilder(OutlookVersion.Outlook2003);
        var inbox = mailbox.AddFolder("Inbox");
        for (var i = 0; i < count; i++) mailbox.AddMessage(inbox, Note($"Number {i}", $"Tax file number: {TaxFileNumber(i)} {new string('.', 2_000)}"));
        var file = mailbox.Build();
        var asked = new List<int>();
        ReadOnlyMemory<byte> Read(long from, int length)
        {
            asked.Add(length);
            return file.AsMemory((int)from, length);
        }

        var result = DocumentExtractor.Extract(new RangedFile(file.Length, Read, mostRequests: 60));

        Assert.Equal(60, asked.Count);
        Assert.True(result.Truncated);
        var read = result.Segments.Where(static s => s.Source.EndsWith(":headers", StringComparison.Ordinal)).Select(static s => int.Parse(s.Text.Split('\n')[0]["Subject: Number ".Length..], System.Globalization.CultureInfo.InvariantCulture)).ToList();
        Assert.Equal([$"The archive holds 3,000 messages. Riffle read {read.Count:N0} of them, from every part of the archive"], result.Warnings);
        Assert.InRange(read.Count, 100, count / 2);
        Assert.Equal(read.Order(), read);
        for (var part = 0; part < 8; part++) Assert.Contains(read, i => i * 8 / count == part);

        // With enough room it is read in full, and a long attachment is fetched in large pieces.
        Assert.False(DocumentExtractor.Extract(new RangedFile(file.Length, Read)).Truncated);
        mailbox = new OutlookFileBuilder(OutlookVersion.Outlook2003);
        mailbox.AddMessage(mailbox.AddFolder("Inbox"), Note("Backup", "Attached.", ("backup.zip", new byte[6 * 1024 * 1024])));
        file = mailbox.Build();
        asked.Clear();
        DocumentExtractor.Extract(new RangedFile(file.Length, Read));
        Assert.InRange(asked.Count, 1, 25);
    }

    [Fact]
    public void SpreadOut_GivesEveryNumberOnce()
    {
        foreach (var count in new[] { 0, 1, 15, 16, 17, 1_000, 4_096, 4_097 }) Assert.Equal(Enumerable.Range(0, count), DocumentExtractor.SpreadOut(count).Order());
    }

    [Fact]
    public void ProblemAtTheSource_IsNotTakenForDamage()
    {
        var file = Mailbox(OutlookVersion.Outlook2003, 1).Build();
        var left = 1;
        var ranged = new RangedFile(file.Length, (from, length) => left-- > 0 ? file.AsMemory((int)from, length) : throw new HttpRequestException("gone"));

        var problem = Assert.Throws<RangedFile.FetchException>(() => DocumentExtractor.Extract(ranged));

        Assert.IsType<HttpRequestException>(problem.InnerException);
    }

    [Theory]
    [MemberData(nameof(Versions))]
    public void DamagedArchive_NeverFailsOrHangs(OutlookVersion version, int encoding)
    {
        var file = Mailbox(version, encoding).Build();
        var random = new Random(encoding);
        var lists = file.Length - (file.Length / 6);
        for (var round = 0; round < 60; round++)
        {
            // The lists at the end hold the file together, so damage there does the most.
            var damaged = file.ToArray();
            for (var i = 0; i < 1 + (round % 8); i++) damaged[round % 2 == 0 ? random.Next(lists, file.Length) : random.Next(512, file.Length)] = (byte)random.Next(256);
            var result = DocumentExtractor.Extract(damaged, "archive.pst");
            Assert.True(result.Format is "pst" or "unreadable");
        }
    }

    [Fact]
    public async Task LargeArchiveInAFolder_IsReadOnceUntilItChanges()
    {
        var root = Directory.CreateTempSubdirectory("riffle-outlook-");
        try
        {
            var path = Path.Combine(root.FullName, "archive.pst");
            var mailbox = Mailbox(OutlookVersion.Outlook2003, 1);
            await File.WriteAllBytesAsync(path, mailbox.Build(size: 17 * 1024 * 1024));
            var checks = 0;
            Exception? fails = null;
            var engine = new RiffleEngine(new InMemoryRiffleStore())
            {
                Classifier = (bytes, name, type, options) =>
                {
                    checks++;
                    Assert.Equal(RangedFile.Start, bytes.Length);
                    return fails is null ? AustralianClassifierEngine.ClassifyBuffer(bytes, name, type, options) : throw new RangedFile.FetchException(fails);
                },
            };
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));

            var asset = Assert.Single((await engine.RunScanAsync()).Assets);
            Assert.Equal(1_501, asset.Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
            Assert.Null(asset.InspectionStatus);

            Assert.Equal(1_501, Assert.Single((await engine.RunScanAsync()).Assets).Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
            Assert.Equal(1, checks);

            // More mail moves the lists, so the start of the file is not the same.
            mailbox.AddMessage(mailbox.AddFolder("New"), Note("New", $"Tax file number: {TaxFileNumber(5_000)}"));
            await File.WriteAllBytesAsync(path, mailbox.Build(size: 17 * 1024 * 1024));
            var third = await engine.RunScanAsync();
            Assert.Equal(2, checks);
            Assert.Equal([], Assert.Single(third.Assets).Classification.Warnings);
            Assert.Equal(1_502, Assert.Single(third.Assets).Classification.CountsByRule[ClassifierRuleIds.AuTfn]);

            mailbox.AddMessage(mailbox.AddFolder("Newer"), Note("Newer", "Nothing."));
            await File.WriteAllBytesAsync(path, mailbox.Build(size: 17 * 1024 * 1024));
            fails = new HttpRequestException("no", null, System.Net.HttpStatusCode.Forbidden);
            var last = await engine.RunScanAsync();
            Assert.Equal(InspectionStatuses.Unreadable, Assert.Single(last.Assets).InspectionStatus);
            Assert.Contains(last.Scan.Warnings, static w => w.EndsWith("The source does not let Riffle read it (HTTP 403)", StringComparison.Ordinal));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task CommandLine_ReadsALargeArchive()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory("riffle-outlook-").FullName, "archive.ost");
        await File.WriteAllBytesAsync(path, Mailbox(OutlookVersion.Outlook2013, 0).Build(size: 17 * 1024 * 1024));
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await Server.Cli.RunAsync(["classify", path, "--fail-on", "high"], output, error);

        Assert.Equal(3, code);
        Assert.Contains("\"AU-TFN\": 1501", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("not checked in full", error.ToString(), StringComparison.Ordinal);
    }
}
