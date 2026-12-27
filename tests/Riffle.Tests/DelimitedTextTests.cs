using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>Tables that programs write to text files, in every layout and under every ending.</summary>
public sealed class DelimitedTextTests
{
    private static readonly string[] TaxFileNumbers = ["123456782", "865414088", "459599230", "112474082", "565051603"];

    private static int Count(string text, string name = "export.txt", string rule = ClassifierRuleIds.AuTfn) =>
        AustralianClassifierEngine.ClassifyBuffer(Encoding.UTF8.GetBytes(text), name, null).CountsByRule.GetValueOrDefault(rule);

    /// <summary>Sixty people, of whom five have a tax file number, far apart.</summary>
    private static string Table(string separator, string quote = "", string end = "\r\n")
    {
        string Row(params string[] cells) => string.Join(separator, cells.Select(c => $"{quote}{c}{quote}")) + end;
        return Row("id", "name", "tax_file_number", "amount") +
            string.Concat(Enumerable.Range(0, 60).Select(i => Row($"{1000 + i}", $"Person {i}", i % 12 == 0 ? TaxFileNumbers[i / 12] : "none", $"{i * 13}{(separator == "," ? "." : ",")}50")));
    }

    [Theory]
    [InlineData("payroll.csv", ";")]
    [InlineData("payroll.csv", "\t")]
    [InlineData("payroll.csv", "|")]
    [InlineData("payroll.tsv", ",")]
    [InlineData("payroll.txt", ",")]
    [InlineData("payroll.txt", ";")]
    [InlineData("payroll.txt", "\t")]
    [InlineData("payroll.dat", "|")]
    [InlineData("payroll", ",")]
    [InlineData("payroll.csv.20260630", ",")]
    [InlineData("spool.out", "|")]
    public void Table_IsReadWhateverSeparatesItsColumnsAndWhateverItIsCalled(string name, string separator)
    {
        Assert.Equal(5, Count(Table(separator), name));
        Assert.Equal(5, Count(Table(separator, quote: "\"", end: "\n"), name));
    }

    [Theory]
    [InlineData("Payroll report,,,\r\nPrepared for the board,,,\r\n,,,\r\n")]
    [InlineData("Payroll report\r\nPrepared by Lee, Robin\r\n\r\n")]
    [InlineData("One\r\nTwo\r\nThree\r\nFour\r\nFive\r\nSix\r\nSeven\r\n")]
    public void LinesAboveTheHeadings_AreNotTakenForThem(string above) => Assert.Equal(5, Count(above + Table(","), "payroll.csv"));

    [Fact]
    public void FirstLineForExcel_SaysWhatSeparatesTheColumns() => Assert.Equal(5, Count("sep=^\r\n" + Table("^"), "payroll.csv"));

    [Fact]
    public void TablesThatDatabaseToolsPrint_AreRead()
    {
        static string Rows(Func<int, string> row) => string.Concat(Enumerable.Range(0, 60).Select(row));
        static string Number(int i) => i % 12 == 0 ? TaxFileNumbers[i / 12] : "none";
        Assert.Equal(5, Count("id          name                 tax_file_number\n----------- -------------------- ---------------\n" + Rows(static i => $"{i,11} {$"Person {i}",-20} {Number(i),-15}\n") + "\n(60 rows affected)\n", "result.rpt"));
        Assert.Equal(5, Count(" id |   name    | tax_file_number \n----+-----------+-----------------\n" + Rows(static i => $" {i,2} | {$"Person {i}",-9} | {Number(i),-15} \n") + "(60 rows)\n"));
        const string line = "+----+-----------+-----------------+\n";
        Assert.Equal(5, Count(line + "| id | name      | tax_file_number |\n" + line + Rows(static i => $"| {i,2} | {$"Person {i}",-9} | {Number(i),-15} |\n") + line));
    }

    [Fact]
    public void ListOfNumbersUnderOneHeading_IsRead()
    {
        var list = "Tax file number\n" + string.Concat(Enumerable.Range(0, 60).Select(static i => (i % 12 == 0 ? TaxFileNumbers[i / 12] : $"{i}") + "\n"));
        Assert.Equal(5, Count(list));
        Assert.Equal(5, Count(list, "numbers.csv"));
    }

    [Fact]
    public void RowsWithoutHeadings_AreNotLabelledWithTheFirstOfThem()
    {
        var rows = DelimitedText.Read("1001,Casey,123456782\n1002,Robin,865414088\n", ',');
        Assert.Equal("col1: 1001 ; col2: Casey ; col3: 123456782\ncol1: 1002 ; col2: Robin ; col3: 865414088\n", rows);
    }

    [Theory]
    [InlineData("Dear Casey,\n\nThank you for your letter, which came today.\nWe will write again, once we know more.\nUntil then, there is nothing to do.\n\nYours sincerely,\nRobin\n")]
    [InlineData("2026-06-30 10:00:00 | INFO | started\n2026-06-30 10:00:01 | INFO | ready\n2026-06-30 10:00:02 | WARN | slow\n2026-06-30 10:00:03 | INFO | done\n")]
    [InlineData("int a = 1;\nint b = 2;\nfor (;;) { a++; b--; }\nreturn a;\n")]
    [InlineData("Minutes\nWe met on 3 June.\nCasey spoke for 20 minutes.\nThe next meeting is on 10 June.\n")]
    [InlineData("- - -\n")]
    [InlineData("")]
    public void OtherText_IsNotTakenForATable(string text) => Assert.Empty(DelimitedText.Find(text));
}
