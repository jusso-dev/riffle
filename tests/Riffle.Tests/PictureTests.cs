using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Reading the text in pictures, which Riffle does only when it is told to.</summary>
public sealed class PictureTests
{
    /// <summary>Gives the same text for every picture, and keeps what it was given.</summary>
    private sealed class FakeReader(string? text = "Tax file number 123 456 782") : IPictureReader
    {
        public List<byte[]> Given { get; } = [];

        public string? Read(ReadOnlyMemory<byte> picture)
        {
            lock (Given) Given.Add(picture.ToArray());
            return text;
        }
    }

    private static byte[] Png(int width, int height) => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, .. "IHDR"u8, .. BitConverter.GetBytes(width).Reverse(), .. BitConverter.GetBytes(height).Reverse(), 8, 2, 0, 0, 0, .. new byte[40_000]];

    private static byte[] Jpeg(int width, int height) => [0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 1, 2, 0xFF, 0xC0, 0, 17, 8, (byte)(height >> 8), (byte)height, (byte)(width >> 8), (byte)width, 3, .. new byte[40_000]];

    private static ClassificationResult Classify(byte[] content, string name, IPictureReader? reader) => AustralianClassifierEngine.ClassifyBuffer(content, name, null, new ClassifyOptions(Pictures: reader));

    [Fact]
    public void Picture_IsReadOnlyWhenRiffleIsToldTo()
    {
        Assert.False(DocumentExtractor.CouldInspect(Classify(Png(800, 600), "form.png", null).FormatInspected));

        var result = Classify(Png(800, 600), "form.png", new FakeReader());
        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal("Text in the picture", Assert.Single(result.FoundIn!).Name);
        Assert.False(result.Truncated);
    }

    [Fact]
    public void PictureWithoutText_IsNotCalledClean()
    {
        Assert.Equal(["No text could be made out in this picture"], Classify(Jpeg(800, 600), "a.jpg", new FakeReader(" \n")).Warnings);
        Assert.True(Classify(Jpeg(800, 600), "a.jpg", new FakeReader(string.Empty)).Truncated);
        Assert.False(DocumentExtractor.CouldInspect(Classify(Jpeg(800, 600), "a.jpg", new FakeReader(null)).FormatInspected));
    }

    /// <summary>A small file can say that it is enormous, to use up the memory of whatever opens it.</summary>
    [Theory]
    [InlineData(60_000, 60_000, false)]
    [InlineData(20_000, 20_000, false)]
    [InlineData(-1, 100, false)]
    [InlineData(7_016, 9_922, true)]
    public void PictureOfADangerousSize_IsNeverOpened(int width, int height, bool isOpened)
    {
        var reader = new FakeReader();
        Classify(Png(width, height), "a.png", reader);
        Assert.Equal(isOpened ? 1 : 0, reader.Given.Count);
    }

    [Fact]
    public void Icon_IsPassedOverWithoutANote()
    {
        var reader = new FakeReader();
        var result = Classify(Png(16, 16), "icon.png", reader);
        Assert.Empty(reader.Given);
        Assert.Empty(result.Warnings);
        Assert.False(result.Truncated);
    }

    [Fact]
    public void SizeOfAPicture_IsFoundInEveryKind()
    {
        Assert.Equal((640, 480), PictureFile.SizeOf(Png(640, 480)));
        Assert.Equal((640, 480), PictureFile.SizeOf(Jpeg(640, 480)));
        Assert.Equal((640, 480), PictureFile.SizeOf([.. "GIF89a"u8, 0x80, 2, 0xE0, 1, .. new byte[30]]));
        Assert.Equal((640, 480), PictureFile.SizeOf([.. "BM"u8, .. new byte[16], .. BitConverter.GetBytes(640), .. BitConverter.GetBytes(-480), .. new byte[30]]));
        Assert.Equal((640, 480), PictureFile.SizeOf("P5\n640 480\n255\n-----------------------"u8));
        Assert.Equal((0, 0), PictureFile.SizeOf("Just a line of text, and nothing else"u8));

        var random = new Random(2);
        foreach (var whole in new[] { Png(64, 64), Jpeg(64, 64), [.. "II*\0"u8, 8, 0, 0, 0, 2, 0, .. new byte[60]] })
        {
            for (var i = 0; i < 5_000; i++)
            {
                var data = whole[..random.Next(0, Math.Min(80, whole.Length))];
                for (var n = 0; n < 4 && data.Length > 4; n++) data[random.Next(4, data.Length)] = (byte)random.Next(256);
                Assert.Null(Record.Exception(() => { PictureFile.SizeOf(data); }));
            }
        }
    }

    // ─── Pictures in other files ─────────────────────────────────────────────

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

    [Fact]
    public void PicturesInDocumentsAndArchives_AreRead()
    {
        var document = "<w:document xmlns:w=\"w\"><w:p><w:r><w:t>See below.</w:t></w:r></w:p></w:document>"u8.ToArray();
        var pasted = Classify(Zip(("word/document.xml", document), ("word/media/image1.jpeg", Jpeg(800, 600))), "a.docx", new FakeReader());
        Assert.Equal("Picture image1.jpeg", Assert.Single(pasted.FoundIn!).Name);
        Assert.Empty(pasted.Warnings);

        var packed = Classify(Zip(("scans/form.jpg", Jpeg(800, 600))), "a.zip", new FakeReader());
        Assert.Equal(1, packed.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.False(packed.Truncated);
    }

    [Fact]
    public void OneFile_CannotKeepTheReaderBusyForEver()
    {
        var reader = new FakeReader();
        var result = Classify(Zip([.. Enumerable.Range(0, 100).Select(static i => ($"{i}.jpg", Jpeg(800, 600)))]), "a.zip", reader);
        Assert.Equal(40, reader.Given.Count);
        Assert.True(result.Truncated);
    }

    /// <summary>One page that is nothing but a picture of 80 by 50 dots.</summary>
    private static byte[] Scan(string details, byte[] data) =>
    [
        .. Encoding.Latin1.GetBytes("%PDF-1.4\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n2 0 obj\n<</Type/Pages/Count 1/Kids[3 0 R]>>\nendobj\n3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents 4 0 R/Resources<</XObject<</I 5 0 R>>>>>>\nendobj\n4 0 obj\n<</Length 30>>stream\nq 595 0 0 842 0 0 cm /I Do Q  \nendstream\nendobj\n"),
        .. Encoding.Latin1.GetBytes($"5 0 obj\n<</Type/XObject/Subtype/Image/Width 80/Height 50{details}/Length {data.Length}>>stream\n"), .. data, .. "\nendstream\nendobj\ntrailer<</Size 6/Root 1 0 R>>\n%%EOF"u8,
    ];

    private static byte[] Pack(byte[] data)
    {
        using var packed = new MemoryStream();
        using (var stream = new ZLibStream(packed, CompressionLevel.Optimal)) stream.Write(data);
        return packed.ToArray();
    }

    public static TheoryData<string, byte[], string> Scans => new()
    {
        { "/Filter/DCTDecode", Jpeg(80, 50), Convert.ToHexString([0xFF, 0xD8]) },
        { "/ColorSpace/DeviceGray/BitsPerComponent 8/Filter/FlateDecode", Pack([.. Enumerable.Repeat((byte)7, 4_000)]), Convert.ToHexString([.. "P5\n80 50\n255\n"u8, 7, 7]) },
        { "/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/FlateDecode", Pack([.. Enumerable.Repeat(new byte[] { 3, 6, 9 }, 4_000).SelectMany(static c => c)]), Convert.ToHexString([.. "P5\n80 50\n255\n"u8, 6, 6]) },
        { "/ColorSpace/DeviceCMYK/BitsPerComponent 8/Filter/FlateDecode", Pack([.. Enumerable.Repeat(new byte[] { 30, 30, 30, 20 }, 4_000).SelectMany(static c => c)]), Convert.ToHexString([.. "P5\n80 50\n255\n"u8, 205, 205]) },
        { "/ColorSpace[/Indexed/DeviceRGB 1<000000 5A5A5A>]/BitsPerComponent 8/Filter/FlateDecode", Pack([.. Enumerable.Repeat((byte)1, 4_000)]), Convert.ToHexString([.. "P5\n80 50\n255\n"u8, 90, 90]) },
        { "/ColorSpace/DeviceGray/BitsPerComponent 1/Filter/FlateDecode", Pack([.. Enumerable.Repeat((byte)0xF0, 500)]), Convert.ToHexString([.. "P4\n80 50\n"u8, 0x0F, 0x0F]) },
        { "/ImageMask true/BitsPerComponent 1/Decode[1 0]/Filter/FlateDecode", Pack([.. Enumerable.Repeat((byte)0xF0, 500)]), Convert.ToHexString([.. "P4\n80 50\n"u8, 0xF0, 0xF0]) },
        { "/ColorSpace/DeviceGray/BitsPerComponent 1/Filter/CCITTFaxDecode/DecodeParms<</K -1/Columns 80>>", [1, 2, 3, 4, 5, 6, 7, 8], Convert.ToHexString([.. "II*\0"u8, 8, 0, 0, 0]) },
    };

    [Theory]
    [MemberData(nameof(Scans))]
    public void ScannedPage_IsHandedOverAsAPictureFile(string details, byte[] data, string start)
    {
        Assert.Equal("pdf:no-text", Classify(Scan(details, data), "scan.pdf", null).FormatInspected);

        var reader = new FakeReader();
        var result = Classify(Scan(details, data), "scan.pdf", reader);
        Assert.StartsWith(start, Convert.ToHexString(Assert.Single(reader.Given)), StringComparison.Ordinal);
        Assert.Equal("Page 1, a picture", Assert.Single(result.FoundIn!).Name);
        Assert.Empty(result.Warnings);
        Assert.False(result.Truncated);

        Assert.True(Classify(Scan(details, data), "scan.pdf", new FakeReader(null)) is var unread && !DocumentExtractor.CouldInspect(unread.FormatInspected));
    }

    // ─── The program ─────────────────────────────────────────────────────────

    /// <summary>A program that stands in for Tesseract. It knows one language, and does what the test asks when it gets a picture.</summary>
    private static async Task WithProgramAsync(string whenGivenAPicture, Func<string, Task> test)
    {
        var folder = Directory.CreateTempSubdirectory("riffle-tesseract-");
        var path = Path.Combine(folder.FullName, "tesseract");
        await File.WriteAllTextAsync(path, $"#!/bin/sh\nif [ \"$1\" = --list-langs ]; then echo 'List of languages:'; echo eng; exit 0; fi\n{whenGivenAPicture}\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            await test(path);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task Program_GetsThePictureAndNothingOfRiffles()
    {
        if (OperatingSystem.IsWindows()) return;
        Environment.SetEnvironmentVariable("RIFFLE_TEST_PICTURE_SECRET", "k9P3mX7qR2vT8wZ4");
        await WithProgramAsync("wc -c; echo \"$@\"; env; pwd; echo mark > \"$(dirname \"$0\")/written\"; echo done", static path =>
        {
            using var reader = new TesseractReader(path);
            var text = reader.Read(new byte[300_000]);
            Assert.True(text is null || !text.Contains("done", StringComparison.Ordinal), "It could write a file.");
            Assert.False(File.Exists(Path.Combine(Path.GetDirectoryName(path)!, "written")) && new FileInfo(Path.Combine(Path.GetDirectoryName(path)!, "written")).Length > 0);
            return Task.CompletedTask;
        });
        await WithProgramAsync("wc -c; echo \"$@\"; env; pwd", static path =>
        {
            using var reader = new TesseractReader(path);
            var text = reader.Read(new byte[300_000])!;
            Assert.Contains("300000", text, StringComparison.Ordinal);
            Assert.Contains("stdin stdout -l eng --psm 3", text, StringComparison.Ordinal);
            Assert.DoesNotContain("RIFFLE", text, StringComparison.Ordinal);
            Assert.DoesNotContain("HOME=", text, StringComparison.Ordinal);
            return Task.CompletedTask;
        });
    }

    [Fact]
    public async Task ProgramThatHangsFailsOrTalksForEver_IsStopped()
    {
        if (OperatingSystem.IsWindows()) return;
        var clock = Stopwatch.StartNew();
        await WithProgramAsync("cat > /dev/null; sleep 60", static path =>
        {
            using var reader = new TesseractReader(path, patience: TimeSpan.FromSeconds(2));
            Assert.Null(reader.Read(new byte[100]));
            return Task.CompletedTask;
        });
        await WithProgramAsync("exec yes 'Tax file number'", static path =>
        {
            using var reader = new TesseractReader(path, patience: TimeSpan.FromSeconds(2));
            Assert.Null(reader.Read(new byte[100]));
            return Task.CompletedTask;
        });
        await WithProgramAsync("exit 1", static path =>
        {
            using var reader = new TesseractReader(path);
            Assert.Null(reader.Read(new byte[1_000_000])); // It never took the picture.
            return Task.CompletedTask;
        });
        Assert.InRange(clock.Elapsed.TotalSeconds, 0, 40);
    }

    [Fact]
    public async Task SettingThatCannotBeUsed_IsExplained()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.Contains("there is none at 'tesseract'", Assert.Throws<InvalidOperationException>(static () => new TesseractReader("tesseract")).Message, StringComparison.Ordinal);
        Assert.Contains("is not Tesseract", Assert.Throws<InvalidOperationException>(static () => new TesseractReader("/usr/bin/false")).Message, StringComparison.Ordinal);
        await WithProgramAsync("cat", static path =>
        {
            Assert.Contains("does not have the language 'vie'", Assert.Throws<InvalidOperationException>(() => new TesseractReader(path, "eng+vie")).Message, StringComparison.Ordinal);
            Assert.Contains("is not the name of a language", Assert.Throws<InvalidOperationException>(() => new TesseractReader(path, "eng; rm")).Message, StringComparison.Ordinal);
            return Task.CompletedTask;
        });
    }

    [Fact]
    public async Task Scan_ChecksPicturesAgainOnceItCanReadThem()
    {
        var folder = Directory.CreateTempSubdirectory("riffle-pictures-");
        try
        {
            await File.WriteAllBytesAsync(Path.Combine(folder.FullName, "licence.jpg"), Jpeg(800, 600));
            var store = new InMemoryRiffleStore();
            var without = new RiffleEngine(store);
            without.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: folder.FullName)));
            Assert.Equal(InspectionStatuses.NotInspected, Assert.Single((await without.RunScanAsync()).Assets).InspectionStatus);

            var with = new RiffleEngine(store) { Pictures = new FakeReader() };
            var asset = Assert.Single((await with.RunScanAsync()).Assets);
            Assert.Null(asset.InspectionStatus);
            Assert.Equal(1, asset.Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
}
