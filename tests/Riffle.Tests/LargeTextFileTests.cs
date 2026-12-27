using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Text files too large to read whole, which are read in pieces from start to end.</summary>
public sealed class LargeTextFileTests
{
    private const int Limit = 64 * 1024;

    private static async Task<(FileParts? Parts, ClassificationResult? Result)> ReadAsync(string name, byte[] file)
    {
        var parts = await LargeTextFile.ReadAsync((from, length) => Task.FromResult(file.AsSpan((int)from, (int)Math.Min(length, file.Length - from)).ToArray()), file.Length, Limit);
        return (parts, parts is null ? null : AustralianClassifierEngine.ClassifyBuffer(parts.Join(), name, null, new ClassifyOptions(MaxBytes: Limit, Parts: parts)));
    }

    /// <summary>The first half of the file has no numbers. After that, every row has one, in a column that only the first line names.</summary>
    private static string Table(string separator, Func<int, string> row, string heading) =>
        heading + string.Concat(Enumerable.Range(0, 20_000).Select(i => row(i).Replace("|", separator, StringComparison.Ordinal) + "\n"));

    private static string Number(int i) => i < 10_000 ? "none" : i % 2 == 0 ? "123456782" : "865414088";

    [Theory]
    [InlineData("staff.csv", ",")]
    [InlineData("staff.txt", "\t")]
    [InlineData("staff.dat.1", ";")]
    public async Task Table_KeepsItsHeadingsAllThrough(string name, string separator)
    {
        var file = Encoding.UTF8.GetBytes(Table(separator, static i => $"{i}|Person {i}|{Number(i)}|{100_000_000 + i}", $"id{separator}name{separator}tax_file_number{separator}order_no\n"));
        Assert.True(LargeTextFile.Needs(name, file.Length, Limit));
        var (parts, result) = await ReadAsync(name, file);

        Assert.InRange(parts!.Parts.Sum(static p => p.Data.Length), Limit * 9 / 10, Limit);
        Assert.Equal(file.Length, parts.Parts[^1].From + parts.Parts[^1].Data.Length);
        Assert.Equal(2, result!.CountsByRule[ClassifierRuleIds.AuTfn]); // The order numbers beside them are left alone.
        Assert.True(result.Truncated);
        Assert.Matches(@"^Riffle read 6\d KB of its \d+ KB: the start, and pieces from all through the rest$", Assert.Single(result.Warnings));
    }

    [Fact]
    public async Task SavedDatabase_KeepsTheNamesOfItsColumns()
    {
        var text = "-- MySQL dump\n\nCREATE TABLE `staff` (\n  `id` int,\n  `name` varchar(50),\n  `tfn` varchar(9)\n);\n" + string.Concat(Enumerable.Range(0, 20_000).Select(static i => $"INSERT INTO `staff` VALUES ({i},'Person {i}','{Number(i)}');\n"));
        Assert.Equal(2, (await ReadAsync("backup.sql", Encoding.UTF8.GetBytes(text))).Result!.CountsByRule[ClassifierRuleIds.AuTfn]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ListOfObjects_IsReadAllThrough(bool isSpacedOut)
    {
        var (gap, line) = isSpacedOut ? ("\n    ", "\n  ") : (string.Empty, string.Empty);
        var text = $"{{\"total\":20000,\"people\":[{string.Join($",{line}", Enumerable.Range(0, 20_000).Select(i => $"{{{gap}\"id\":{i},{gap}\"name\":\"Person }}{{ \\\"{i}\\\"\",{gap}\"pay\":{{\"taxFileNumber\":\"{Number(i)}\",\"orderNumber\":\"{(i % 2 == 0 ? "459599230" : "112474082")}\"}},{gap}\"past\":[{{\"year\":2024}},{{\"year\":2025}}]{line}}}"))}]}}";
        Assert.Equal(2, (await ReadAsync("export.json", Encoding.UTF8.GetBytes(text))).Result!.CountsByRule[ClassifierRuleIds.AuTfn]);
    }

    [Fact]
    public async Task ListOfElements_IsReadAllThrough()
    {
        var text = $"<?xml version=\"1.0\"?><p:people xmlns:p=\"urn:p\">{string.Concat(Enumerable.Range(0, 20_000).Select(static i => $"<p:person id=\"{i}\"><p:name>Zoë {i} &amp; Co</p:name><p:taxFileNumber type=\"a\">{Number(i)}</p:taxFileNumber><p:orderNumber>{(i % 2 == 0 ? "459599230" : "112474082")}</p:orderNumber></p:person>"))}</p:people>";
        Assert.Equal(2, (await ReadAsync("export.xml", Encoding.UTF8.GetBytes(text))).Result!.CountsByRule[ClassifierRuleIds.AuTfn]);
    }

    [Fact]
    public async Task OneEndlessLine_IsStillRead()
    {
        var text = "{\"log\":\"" + new string('x', 200_000) + " TFN 123 456 782 " + new string('x', 20) + "\"}";
        Assert.Equal(1, (await ReadAsync("one.log", Encoding.UTF8.GetBytes(text))).Result!.CountsByRule[ClassifierRuleIds.AuTfn]);
    }

    [Fact]
    public async Task FileThatIsNotText_IsLeftToItsOwnReader()
    {
        Assert.Null((await ReadAsync("backup.bak", [.. new byte[200_000]])).Parts);
        Assert.Null((await ReadAsync("export", Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(new string('a', 100_000))).ToArray())).Parts);
        Assert.False(LargeTextFile.Needs("page.html", 1_000_000, Limit));
        Assert.False(LargeTextFile.Needs("settings.yaml", 1_000_000, Limit));
        Assert.False(LargeTextFile.Needs("staff.csv", 1_000, Limit));
        Assert.True(LargeTextFile.Needs("access_log", 1_000_000, Limit));
    }
}
