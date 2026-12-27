using System.Text.RegularExpressions;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Tables kept as data files. Each sample was written by the usual library for its format, and not by Riffle.</summary>
public sealed class ClassifierDataFileTests
{
    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    private static ClassificationResult Classify(byte[] content, string name) => AustralianClassifierEngine.ClassifyBuffer(content, name);

    [Theory]
    [InlineData("people-none.parquet")]
    [InlineData("people-snappy.parquet")]
    [InlineData("people-gzip.parquet")]
    [InlineData("people-brotli.parquet")]
    [InlineData("people-zstd.parquet")]
    [InlineData("people-lz4.parquet")]
    [InlineData("people-v2.parquet")]
    [InlineData("people-plain.parquet")]
    [InlineData("people-delta.parquet")]
    [InlineData("people-null.avro")]
    [InlineData("people-deflate.avro")]
    [InlineData("people-snappy.avro")]
    [InlineData("people-zstandard.avro")]
    [InlineData("app.db")]
    public void EveryRow_IsReadUnderItsOwnColumn(string name)
    {
        var result = Classify(Sample(name), name);

        // 40 people, each beside another number. No real order numbers would all pass the check, so these count as well.
        Assert.Equal(80, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        var rows = DocumentExtractor.Extract(Sample(name), name).Segments[0].Text;
        var (theirs, others) = (Under("tax file number"), Under("order (?:id|no)"));
        Assert.Equal((40, 40), (theirs.Count, others.Count));
        Assert.Empty(theirs.Intersect(others));

        // Beside each row's own numbers, one format repeats those of the first person as the manager.
        HashSet<string> Under(string heading) => [.. Regex.Matches(rows, $@"(?:^|\n| ; ){heading}: (\d{{9}})\b").Select(static m => m.Groups[1].Value)];

        Assert.False(result.Truncated);
        Assert.Empty(result.Warnings);
        Assert.True(DocumentExtractor.CouldInspect(result.FormatInspected));
    }

    [Fact]
    public void Values_AreWrittenAsPeopleWouldReadThem()
    {
        var parquet = DocumentExtractor.Extract(Sample("people-snappy.parquet"), "people.parquet").Segments[0].Text.Split('\n');
        Assert.Contains("full name: Zoë Person 2", parquet[2], StringComparison.Ordinal);
        Assert.Contains("salary: 70002.50 ; born: 2026-03-04 ; added at: 2026-03-04 05:06:07 ; active: false", parquet[2], StringComparison.Ordinal);
        Assert.Contains("phones: 0412 345 678, 0400000002 ; home suburb: Dubbo ; home postcode: 2832", parquet[2], StringComparison.Ordinal);
        Assert.DoesNotContain("full name", parquet[7], StringComparison.Ordinal); // It has no value in this row.
        Assert.DoesNotContain("phones", parquet[5], StringComparison.Ordinal);

        var avro = DocumentExtractor.Extract(Sample("people-snappy.avro"), "people.avro").Segments[0].Text.Split('\n');
        Assert.Contains("kind: STAFF ; born: 2026-03-04 ; pay: 70000.50 ; added: 2026-03-04 05:06:07 ; phones: 0412 345 678 ; notes seen by: Zoë", avro[0], StringComparison.Ordinal);
        Assert.Contains("manager tax file number: ", avro[0], StringComparison.Ordinal);
    }

    /// <summary>The same rows, read in parts as from a file too large to fetch whole. The end of this one takes 7 KB.</summary>
    [Fact]
    public async Task LargeParquetFile_IsReadInParts()
    {
        var file = Sample("people-none.parquet");

        var (all, bytesForAll) = await ReadAsync(limit: file.Length * 2);
        Assert.Equal(80, all.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.False(all.Truncated);
        Assert.InRange(bytesForAll, 1, file.Length * 3 / 2);

        // Three groups of rows, and room for about one of them.
        var (some, bytesForSome) = await ReadAsync(limit: 10_000);
        Assert.InRange(some.CountsByRule[ClassifierRuleIds.AuTfn], 26, 79);
        Assert.True(some.Truncated);
        Assert.Contains("The file holds more rows than Riffle reads from one file, and the rest were not read", some.Warnings);
        Assert.InRange(bytesForSome, 1, 12_000);

        async Task<(ClassificationResult Result, int Bytes)> ReadAsync(int limit)
        {
            var bytes = 0;
            var parts = await LargeParquetFile.ReadAsync((from, length) =>
            {
                bytes += length;
                return Task.FromResult(file.AsSpan((int)from, length).ToArray());
            }, file.Length, limit, endLength: 1_000, smallestShare: 100);
            return (AustralianClassifierEngine.ClassifyBuffer(parts.Join(), "people.parquet", null, new ClassifyOptions(Parts: parts)), bytes);
        }
    }

    [Fact]
    public void DatabaseFile_IsReadWhateverItIsCalled()
    {
        var database = Sample("app.db");
        Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, Classify(database, "app.db").UniqueRuleIds); // In a table kept without row numbers.
        Assert.Equal(80, Classify(database, "Cookies").CountsByRule[ClassifierRuleIds.AuTfn]);

        // A long row goes on in other pages.
        Assert.Contains(new string('x', 9_000), DocumentExtractor.Extract(database, "app.db").Segments[0].Text, StringComparison.Ordinal);
    }

    /// <summary>An app can keep scanned forms and other documents in its own database.</summary>
    [Fact]
    public void DocumentsInAColumn_AreOpened()
    {
        var path = Path.Combine(Path.GetTempPath(), $"riffle-{Guid.NewGuid():N}.db");
        try
        {
            using (var database = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False"))
            {
                database.Open();
                using var command = database.CreateCommand();
                command.CommandText = "CREATE TABLE forms (id INTEGER, person TEXT, scan BLOB, note BLOB)";
                command.ExecuteNonQuery();
                command.CommandText = "INSERT INTO forms VALUES (@id, @person, @scan, @note)";
                byte[][] scans = [Sample("doc.pdf"), Sample("staff.xlsx"), [.. new byte[100], .. Sample("doc.doc")], "Medicare 2428 77813 2"u8.ToArray()];
                for (var i = 0; i < 60; i++)
                {
                    command.Parameters.Clear();
                    command.Parameters.AddWithValue("@id", i);
                    command.Parameters.AddWithValue("@person", $"Person {i}");
                    command.Parameters.AddWithValue("@scan", i < scans.Length ? scans[i] : DBNull.Value);
                    command.Parameters.AddWithValue("@note", DBNull.Value);
                    command.ExecuteNonQuery();
                }
            }

            var file = File.ReadAllBytes(path);
            var result = Classify(file, "forms.db");
            string[] places = [.. result.FoundIn!.Select(static f => f.Name)];
            foreach (var n in new[] { 1, 2, 3 }) Assert.Contains(places, p => p.StartsWith($"forms.scan, document {n}", StringComparison.Ordinal));
            Assert.Equal(1, result.CountsByRule[ClassifierRuleIds.AuMedicare] - Classify(Sample("doc.pdf"), "doc.pdf").CountsByRule.GetValueOrDefault(ClassifierRuleIds.AuMedicare));
            Assert.Empty(result.Warnings);
            Assert.False(result.Truncated);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ColumnThatIsNotText_IsReportedAsNotInspected()
    {
        var result = Classify(Sample("photo.parquet"), "photo.parquet");

        Assert.Equal(3, result.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.True(result.Truncated);
        Assert.Equal(["The column 'photo' holds something other than text, such as pictures, so it was not inspected"], result.Warnings);
    }

    [Fact]
    public void FileThatWasCutShort_IsNotCalledClean()
    {
        var parquet = Classify(Sample("people-snappy.parquet")[..^400], "people.parquet");
        Assert.False(DocumentExtractor.CouldInspect(parquet.FormatInspected));
        Assert.Contains(parquet.Warnings, static w => w.StartsWith("The end of the Parquet file is missing", StringComparison.Ordinal));

        var avro = Classify(Sample("people-null.avro")[..^2_000], "people.avro");
        Assert.True(avro.Truncated);

        var database = Classify(Sample("app.db")[..12_288], "app.db");
        Assert.True(database.Truncated);
        Assert.Equal(80, database.CountsByRule[ClassifierRuleIds.AuTfn]); // Only the other table and the end of a long row are gone.
        Assert.Empty(database.Warnings);
    }
}
