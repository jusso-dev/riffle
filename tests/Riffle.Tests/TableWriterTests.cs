using System.Globalization;
using System.IO.Compression;
using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Sheets as people make them: with a title above the table, gaps in it, and another table below.</summary>
public sealed class TableWriterTests
{
    private static readonly string[] Headings = ["Id", "Name", "TFN", "Order no"];
    private static readonly string[] Numbers = ["123456782", "865414088", "459599230", "112474082", "565051603"];

    /// <summary>Sixty people, five of them with a tax file number. One order number in five passes the same check by chance.</summary>
    private static string[][] People(int indent = 0) =>
        [.. Enumerable.Range(0, 60).Select(i => (string[])[.. Enumerable.Repeat(string.Empty, indent), $"{1000 + i}", $"Person {(char)('A' + (i % 26))}", i % 12 == 5 ? Numbers[i / 12] : "none", i % 5 == 0 ? "626018159" : $"{100000001 + (i * 7919)}"])];

    public static TheoryData<string> Layouts => [.. Sheets.Keys];

    private static readonly Dictionary<string, string[][]> Sheets = new()
    {
        ["headings first"] = [Headings, .. People()],
        ["title"] = [["Payroll report 2026"], [], Headings, .. People()],
        ["title without a gap"] = [["Payroll report 2026"], Headings, .. People()],
        ["title, notes and gaps"] = [["Payroll report"], [], ["Prepared by", "Robin Lee"], ["As at", "2026-06-30"], [], Headings, [], .. People()],
        ["many notes"] = [.. Enumerable.Range(1, 40).Select(static i => new[] { $"Note {i}" }), Headings, .. People()],
        ["groups of columns"] = [["Staff", "", "Payroll"], Headings, .. People()],
        ["headings of two lines"] = [["Id", "Name", "TFN", ""], ["", "", "", "Order no"], .. People()],
        ["headings split over two lines"] = [["Id", "Name", "", ""], ["", "", "TFN", "Order no"], .. People()],
        ["gaps in the table"] = [Headings, .. People().SelectMany(static (row, i) => i % 10 == 9 ? new[] { row, [] } : [row])],
        ["another table above"] = [["Name", "Postcode"], ["Casey", "2830"], ["Robin", "2000"], [], ["Staff pay"], Headings, .. People()],
        ["another table above, of words"] = [["Name", "Suburb"], ["Casey", "Dubbo"], ["Robin", "Sydney"], [], Headings, .. People()],
        ["empty columns first"] = [["", "", "Payroll"], ["", "", .. Headings], .. People(indent: 2)],
        ["years for headings"] = [["2024", "2025", "TFN", "2026"], .. People()],
        ["dates in headings"] = [["Id", "Name", "TFN at 30/06/2026", "Order no 2026-06-30"], .. People()],
    };

    [Theory]
    [MemberData(nameof(Layouts))]
    public void NumbersFarBelowTheirHeading_AreKnownForWhatTheyAre(string layout)
    {
        var rows = Sheets[layout];
        var tableRows = string.Concat(rows.Select(static r => $"<tr>{string.Concat(r.Select(static c => $"<td>{c}</td>"))}</tr>\n"));
        Assert.Equal(5, Count("payroll.xlsx", Workbook(rows)));
        Assert.Equal(5, Count("payroll.csv", Encoding.UTF8.GetBytes(string.Concat(rows.Select(static r => string.Join(',', r) + "\r\n")))));
        Assert.Equal(5, Count("payroll.html", Encoding.UTF8.GetBytes($"<html><body><table>{tableRows}</table></body></html>")));
    }

    private static int Count(string name, byte[] content) => AustralianClassifierEngine.ClassifyBuffer(content, name, null).CountsByRule.GetValueOrDefault(ClassifierRuleIds.AuTfn);

    /// <summary>A workbook as Excel writes it, which leaves out empty rows and cells and says where the others are.</summary>
    private static byte[] Workbook(string[][] rows)
    {
        var sheet = new StringBuilder("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>");
        for (var r = 0; r < rows.Length; r++)
        {
            if (rows[r].Length == 0) continue;
            sheet.Append(CultureInfo.InvariantCulture, $"<row r=\"{r + 1}\">");
            for (var c = 0; c < rows[r].Length; c++)
            {
                if (rows[r][c].Length > 0) sheet.Append(CultureInfo.InvariantCulture, $"<c r=\"{(char)('A' + c)}{r + 1}\" t=\"inlineStr\"><is><t>{rows[r][c]}</t></is></c>");
            }

            sheet.Append("</row>");
        }

        using var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        using (var part = zip.CreateEntry("xl/worksheets/sheet1.xml").Open()) part.Write(Encoding.UTF8.GetBytes(sheet.Append("</sheetData></worksheet>").ToString()));
        return file.ToArray();
    }

    /// <summary>The start of this sheet is all old test records. The people come after 40,000 of them.</summary>
    [Fact]
    public void LongSheet_IsReadAllThrough()
    {
        string[][] rows = [Headings, .. Enumerable.Range(0, 50_000).Select(static i => (string[])[$"{i}", $"Somebody with a rather long name {i % 1_000}", i % 1_000 == 999 && i > 40_000 ? Numbers[i / 1_000 % 5] : "none", $"A note about order {i} that takes up some room, as notes do, and goes on for a while longer"])];
        var result = AustralianClassifierEngine.ClassifyBuffer(Workbook(rows), "staff.xlsx", null);
        Assert.True(result.Truncated);
        Assert.Equal(["Sheet 1 is too long to read in full. Rows from all through it were read, and the rest were not"], result.Warnings);

        var text = Assert.Single(DocumentExtractor.Extract(Workbook(rows), "staff.xlsx", null).Segments).Text;
        var read = System.Text.RegularExpressions.Regex.Matches(text, @"^Id: (\d+)", System.Text.RegularExpressions.RegexOptions.Multiline).Select(static m => int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)).ToList();
        Assert.Equal(Enumerable.Range(0, 10_000), read[..10_000]); // The start is read row by row.
        Assert.InRange(read[^1], 49_900, 49_999);
        for (var i = 1; i < read.Count; i++) Assert.InRange(read[i] - read[i - 1], 1, 10);
    }

    [Theory]
    [InlineData(1_000)]
    [InlineData(5_000)]
    [InlineData(100_000)]
    public void RowsThatAreChosen_FillTheRoomThereIs(int rows)
    {
        const int room = 100_000;
        var output = new StringBuilder();
        var spread = new RowSpread(output, room);
        var last = 0;
        for (var i = 1; i <= rows; i++)
        {
            if (!spread.Wants((double)i / rows)) continue;
            output.Append(new string('x', 50));
            last = i;
        }

        Assert.Equal(rows > 2_000, spread.IsCut);
        Assert.InRange(output.Length, Math.Min(rows * 50, room * 3 / 4), room + 50);
        Assert.InRange(last, rows * 0.95, rows);
    }

    [Fact]
    public void Rows_AreWrittenUnderTheirOwnHeadings()
    {
        var rows = TableText.Format([["Pay"], ["Staff", "", "Bank"], ["Name", "Suburb", "BSB", "Amount"], ["Casey", "Dubbo", "062-000", "12"], [], ["Robin", "", "082-001", "13"], [], ["Room", "Phone"], ["Two", "0298765432"]]);
        Assert.Equal(
            "Pay\ncol1: Staff ; col3: Bank\ncol1: Name ; col2: Suburb ; col3: BSB ; col4: Amount\nName: Casey ; Suburb: Dubbo ; BSB: 062-000 ; Amount: 12\n" +
            "Name: Robin ; BSB: 082-001 ; Amount: 13\ncol1: Room ; col2: Phone\nRoom: Two ; Phone: 0298765432\n",
            rows);
    }

    /// <summary>Old Word files mark the end of a cell and of a row in the same way. Here the mark is "|".</summary>
    [Theory]
    [InlineData("Name|TFN||Casey|1||Robin|2||", "Name|TFN/Casey|1/Robin|2/")]
    [InlineData("Id|Name|||||Order||1|Casey|2||", "Id|Name|/||Order/1|Casey|2/")] // Of the five marks together, one ends the row.
    [InlineData("Staff||Id|Name||1|Casey||2|||", "Staff/Id|Name/1|Casey/2|/")] // The title is merged over both columns.
    [InlineData("Hello.\rName|TFN||Casey|1||\rBye.\rRoom|Desk|Bed||1|2|3||\rEnd", "Hello.\rName|TFN/Casey|1/\rBye.\rRoom|Desk|Bed/1|2|3/\rEnd")]
    [InlineData("No table", "No table")]
    public void RowsInOldWordFiles_EndWhereTheyShould(string raw, string expected) =>
        Assert.Equal(expected, LegacyOfficeReader.WithRowEnds(raw.Replace('|', '\u0007')).Replace('\u0007', '|').Replace('\n', '/'));

    [Fact]
    public void OldWordFileMadeToTakeForEver_TakesSeconds()
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        foreach (var unit in new[] { "\u0007", "x\u0007", "x\u0007x\u0007\u0007x\u0007\u0007" }) LegacyOfficeReader.WithRowEnds(string.Concat(Enumerable.Repeat(unit, 1_000_000 / unit.Length)));
        Assert.InRange(clock.Elapsed.TotalSeconds, 0, 20);
    }

    [Fact]
    public void TabbedText_CanHaveGapsAndTitles()
    {
        const string text = "Dear Casey,\n\tset in from the edge\nPay for June\t\t\nName\tTFN\tPay\nCasey\t123456782\t5\n\t\t\nRobin\t865414088\t6\nRegards\n1\t2\n3\t4\n";
        Assert.Equal("Pay for June\ncol1: Name ; col2: TFN ; col3: Pay\nName: Casey ; TFN: 123456782 ; Pay: 5\nName: Robin ; TFN: 865414088 ; Pay: 6\n", TableText.FromTabbedText(text));
    }

    [Fact]
    public void MergedCellsInAWebPage_KeepTheRestInTheirColumns()
    {
        var (_, rows) = HtmlReader.Read(
            "<table><tr><th rowspan=2>Name</th><th colspan=\"2\">Payroll</th><th rowspan='2'>Suburb</th></tr><tr><th>TFN</th><th>Pay</th></tr>" +
            "<tr><td>Casey</td><td>123456782</td><td>5</td><td rowspan=2>Dubbo</td></tr><tr><td>Robin</td><td colspan=999999999>none</td></tr><tr><td>Alex</td><td>865414088</td><td>6</td><td>Sydney</td></tr></table>");
        Assert.Equal(
            "col1: Name ; col2: Payroll ; col4: Suburb\ncol2: TFN ; col3: Pay\nName: Casey ; Payroll TFN: 123456782 ; Pay: 5 ; Suburb: Dubbo\n" +
            "Name: Robin ; Payroll TFN: none\nName: Alex ; Payroll TFN: 865414088 ; Pay: 6 ; Suburb: Sydney\n",
            rows);
    }
}
