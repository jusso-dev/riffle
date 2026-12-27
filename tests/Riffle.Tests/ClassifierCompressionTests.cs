using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Archives other than ZIP. Each sample was packed by the usual tool for it, and not by Riffle.</summary>
public sealed class ClassifierCompressionTests
{
    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    private static readonly string Rows = "id,name,tax file number\n" + string.Concat(Enumerable.Range(0, 300).Select(static i => $"{i},Person {i * i % 997},{(i == 7 ? "123456782" : "none")}\n"));

    [Theory]
    [InlineData("rows.7z")]
    [InlineData("rows-lzma1.7z")]
    [InlineData("rows-bzip2.7z")]
    [InlineData("rows-deflate.7z")]
    public void SevenZip_GivesEveryFileAsItWas(string name)
    {
        var files = SevenZipReader.Read(Sample(name), 1_000_000, static p => Assert.Fail(p)).ToDictionary(static f => f.Name, static f => Encoding.UTF8.GetString(f.Content!));
        Assert.Equal(["folder/notes.txt", "rows.csv"], files.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(Rows, files["rows.csv"]);

        var result = AustralianClassifierEngine.ClassifyBuffer(Sample(name), name);
        Assert.Equal((1, 1), (result.CountsByRule[ClassifierRuleIds.AuTfn], result.CountsByRule[ClassifierRuleIds.AuMedicare]));
        Assert.Equal(["folder/notes.txt", "rows.csv"], result.FoundIn!.Select(static f => f.Name).Order(StringComparer.Ordinal));
        Assert.False(result.Truncated);
    }

    [Theory]
    [InlineData("rows.csv.xz")]
    [InlineData("rows.csv.bz2")]
    [InlineData("rows.csv.zst")]
    [InlineData("rows.tar.xz")]
    public void CompressedFile_IsReadAsTheFileInIt(string name)
    {
        var result = AustralianClassifierEngine.ClassifyBuffer(Sample(name), name);
        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.False(result.Truncated);
        Assert.Empty(result.Warnings);
    }

    [Fact]
    public void LimitOnWhatIsUnpacked_GivesTheStartAndSaysSo()
    {
        var whole = Encoding.UTF8.GetBytes(Rows);
        Assert.Equal(whole[..1_000], XzReader.Unpack(Sample("rows.csv.xz"), 1_000, out var isCut));
        Assert.True(isCut);
        Assert.Equal(whole[..1_000], Bzip2Reader.Unpack(Sample("rows.csv.bz2"), 1_000, out isCut));
        Assert.True(isCut);
        Assert.Equal(whole, XzReader.Unpack(Sample("rows.csv.xz"), 1_000_000, out isCut));
        Assert.False(isCut);
        Assert.Contains(SevenZipReader.Read(Sample("rows.7z"), 1_000, static _ => { }), static f => f is { Name: "rows.csv", Cut: true, Content.Length: < 1_001 });

        // A second file can be joined to the first.
        Assert.Equal([.. whole, .. whole], XzReader.Unpack((byte[])[.. Sample("rows.csv.xz"), .. Sample("rows.csv.xz")], 1_000_000, out _));
        Assert.Equal([.. whole, .. whole], Bzip2Reader.Unpack((byte[])[.. Sample("rows.csv.bz2"), .. Sample("rows.csv.bz2")], 1_000_000, out _));
    }

    [Fact]
    public void FileThatNeedsAPassword_IsNamedAsTheReason()
    {
        var result = AustralianClassifierEngine.ClassifyBuffer(Sample("locked.zip"), "locked.zip");
        Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuMedicare]);
        Assert.Equal(["One of its files needs a password, so it was not read"], result.Warnings);
        Assert.True(result.Truncated);
    }

    [Fact]
    public void ArchiveThatWasNeverFinished_IsNotCalledEmpty()
    {
        var data = Sample("rows.7z");
        data.AsSpan(8, 24).Clear(); // Where the list of files is, which is written last.
        var result = AustralianClassifierEngine.ClassifyBuffer(data, "rows.7z");
        Assert.True(result.Truncated);
        Assert.Equal(["The archive was not finished, so what is in it cannot be told"], result.Warnings);
        Assert.False(AustralianClassifierEngine.ClassifyBuffer(data[..32], "empty.7z").Truncated);
    }

    [Fact]
    public void DamagedArchives_AreNeverCalledClean()
    {
        var random = new Random(21);
        string[] names = ["rows.7z", "rows-lzma1.7z", "rows-bzip2.7z", "rows-deflate.7z", "rows.csv.xz", "rows.csv.bz2", "rows.tar.xz"];
        for (var i = 0; i < 3_000; i++)
        {
            var name = names[i % names.Length];
            var data = Sample(name);
            if (i % 2 == 0) data = data[..random.Next(16, data.Length - 60)]; // The end holds no contents.
            else for (var n = random.Next(1, 8); n > 0; n--) data[random.Next(data.Length)] = (byte)random.Next(256);

            ClassificationResult? result = null;
            var problem = Record.Exception(() => result = AustralianClassifierEngine.ClassifyBuffer(data, name));
            Assert.True(problem is null, $"{name}, round {i}: {problem}");

            // Cut short, some of it is missing, whatever could still be read.
            if (i % 2 == 0) Assert.True(result!.Truncated || !DocumentExtractor.CouldInspect(result.FormatInspected), $"{name} cut to {data.Length} was taken for whole");
        }
    }
}
