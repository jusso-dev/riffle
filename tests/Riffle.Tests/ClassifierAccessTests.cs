using System.Text;
using Riffle.Classifiers;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;
using static Riffle.Tests.AccessFileBuilder;

namespace Riffle.Tests;

/// <summary>
/// Microsoft Access databases. These are written by the test, and the reader was also checked by hand against
/// databases that Access 97 to 2019 wrote.
/// </summary>
public sealed class ClassifierAccessTests
{
    private static ClassificationResult Classify(byte[] file, string name = "staff.mdb") => AustralianClassifierEngine.ClassifyBuffer(file, name);

    private static string TaxFileNumber(int i)
    {
        int[] weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
        for (var n = 100_000_000 + (i * 1_000); ; n++)
        {
            var digits = n.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (digits.Select((d, at) => (d - '0') * weights[at]).Sum() % 11 == 0) return digits;
        }
    }

    private static AccessFileBuilder Database(byte version, uint key = 0)
    {
        var database = new AccessFileBuilder(version, key);
        database.AddTable(
            "Staff",
            [("ID", Long), ("Full_Name", Text), ("Tax File Number", AccessFileBuilder.Double), ("Order", Long), ("Pay", Money), ("Rate", AccessFileBuilder.Decimal), ("Born", Date), ("Active", YesNo), ("Notes", Memo), ("Address", Text), ("City", Text)],
            Enumerable.Range(0, 60).Select(static i => new object?[]
            {
                i + 1, $"Zoë Person {i}", double.Parse(TaxFileNumber(i), System.Globalization.CultureInfo.InvariantCulture), 123456782, 70_000.5m, -1.25m, new DateTime(1980, 3, 4).AddDays(i), i % 2 == 0,
                i switch { 0 => "Short", 1 => $"{new string('n', 900)} Medicare card number: 2428 77910 1", 2 => $"{new string('n', 9_000)} Passport number: PA1234567", _ => null },
                new string('a', 180), i == 3 ? null : new string('c', 90),
            }));
        database.AddTable("MSysSecret", [("Tax File Number", Text)], [["865 414 088"]], unchecked((int)0x80000000));
        database.AddLink("Customers", "crm", "ODBC;DRIVER=SQL Server;SERVER=sql01;UID=riffle;PWD=Tr0ub4dor&3x!;DATABASE=crm");
        return database;
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(0, 0x1234ABCD)]
    [InlineData(1, 0)]
    [InlineData(1, 0x1234ABCD)]
    [InlineData(3, 0)]
    public void EveryRow_IsReadUnderItsOwnColumn(byte version, int key)
    {
        var file = Database(version, (uint)key).Build();

        var result = Classify(file);

        Assert.Equal("access", result.FormatInspected);
        Assert.Empty(result.Warnings);
        Assert.Equal(60, result.CountsByRule[ClassifierRuleIds.AuTfn]); // The order number passes the same check.
        Assert.Contains(ClassifierRuleIds.AuMedicare, result.UniqueRuleIds);
        Assert.Contains(ClassifierRuleIds.AuPassport, result.UniqueRuleIds);
        Assert.Equal(["Table 'Staff'", "Linked tables"], result.FoundIn!.Select(static p => p.Name));

        var rows = DocumentExtractor.Extract(file, "staff.mdb").Segments.Single(static s => s.Place == "Table 'Staff'").Text.TrimEnd().Split('\n');
        Assert.Equal(60, rows.Length); // Moved rows are here once, and deleted ones are not.
        Assert.StartsWith($"ID: 1 ; Full Name: Zoë Person 0 ; Tax File Number: {TaxFileNumber(0)} ; Order: 123456782 ; Pay: 70000.5000 ; Rate: -1.25 ; Born: 1980-03-04 ; Active: yes ; Notes: Short ; Address: aaa", rows[0], StringComparison.Ordinal);
        Assert.EndsWith(new string('a', 180), rows[3], StringComparison.Ordinal); // It has no city.
    }

    [Fact]
    public void AttachmentsAndOldText_AreReadUnderTheirOwnField()
    {
        var database = new AccessFileBuilder(3);
        var staff = database.AddTable("Staff", [("ID", Long)], [[1]], 0x40000);
        var files = database.AddTable("f_0A1B2C3D0A1B2C3D0A1B2C3D0A1B2C3D_Contracts", [("FileName", Text), ("FileData", Ole)], [["pay.csv", Attachment("csv", "tfn\n123 456 782\n"u8.ToArray())], ["odd.csv", new byte[5]]], unchecked((int)0x800A0000));
        var old = database.AddTable("f_0A1B2C3D0A1B2C3D0A1B2C3D0A1B2C3E_VersionHistory_F5", [("Notes", Memo)], [["Tax file number: 865 414 088"]], unchecked((int)0x800A0000));
        var own = database.AddTable("MSysResources", [("ID", Long)], [], unchecked((int)0x80000002));
        var theme = database.AddTable("f_0A1B2C3D0A1B2C3D0A1B2C3D0A1B2C3F_Data", [("FileName", Text), ("FileData", Ole)], [["Office Theme.thmx", new byte[50]]], unchecked((int)0x800A0000));
        database.AddTable("MSysComplexColumns", [("ColumnName", Text), ("ConceptualTableID", Long), ("FlatTableID", Long)], [["Contracts", staff, files], ["VersionHistory_F5F8918F", staff, old], ["Data", own, theme]], unchecked((int)0x80000002));

        var result = Classify(database.Build(), "staff.accdb");

        Assert.Equal(["Table 'Staff', earlier versions", "pay.csv"], result.FoundIn!.Select(static p => p.Name).Order(StringComparer.Ordinal));
        Assert.True(result.Truncated);
        Assert.Equal(["The column 'Contracts' holds a file that was not opened"], result.Warnings);
    }

    [Fact]
    public void LockedOrDamagedDatabase_IsNeverCalledClean()
    {
        var locked = Classify(Database(3, 0x1234ABCD).Build(), "staff.accdb");
        Assert.False(DocumentExtractor.CouldInspect(locked.FormatInspected));
        Assert.Equal(["The Access database needs a password, so its contents were not inspected"], locked.Warnings);

        var file = Database(1).Build();
        file[2 * 4096] = 9; // The list of tables.
        var damaged = Classify(file);
        Assert.False(DocumentExtractor.CouldInspect(damaged.FormatInspected));
        Assert.Equal(["The Access file is damaged, so not all of it was read"], damaged.Warnings);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void DamagedDatabase_NeverFailsOrHangs(byte version)
    {
        var file = Database(version).Build();
        var random = new Random(version);
        for (var round = 0; round < 400; round++)
        {
            var damaged = file.ToArray();
            for (var i = 0; i < 1 + (round % 9); i++) damaged[random.Next(200, file.Length)] = (byte)random.Next(256);
            Assert.True(DocumentExtractor.Extract(damaged, "staff.mdb").Format is "access" or "unreadable");
        }
    }

    [Fact]
    public async Task LargeDatabaseInAFolder_IsReadAgainOnlyWhenItWasChanged()
    {
        var root = Directory.CreateTempSubdirectory("riffle-access-");
        try
        {
            var path = Path.Combine(root.FullName, "staff.mdb");
            await File.WriteAllBytesAsync(path, Database(1).Build(size: 17 * 1024 * 1024));
            var checks = 0;
            var engine = new RiffleEngine(new InMemoryRiffleStore())
            {
                Classifier = (bytes, name, type, options) =>
                {
                    checks++;
                    return AustralianClassifierEngine.ClassifyBuffer(bytes, name, type, options);
                },
            };
            engine.CreateSource(new CreateSourceRequest("Share", ConnectorTypes.LocalFs, true, new SourceSettings(Mode: "live", RootPath: root.FullName)));

            Assert.Equal(60, Assert.Single((await engine.RunScanAsync()).Assets).Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
            await engine.RunScanAsync();
            Assert.Equal(1, checks);

            // The first page of a database stays the same when a row is added.
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(5));
            await engine.RunScanAsync();
            Assert.Equal(2, checks);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }
}
