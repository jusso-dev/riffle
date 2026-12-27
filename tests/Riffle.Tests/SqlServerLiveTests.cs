using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// The SQL Server connector against a real one. This runs only when scripts/test-sql-server.sh starts a server for it.
/// It makes a database of its own with made-up people, and removes it afterwards.
/// </summary>
public sealed class SqlServerLiveTests
{
    private const string Database = "riffle_test";
    private const string Reader = "riffle_test_reader";
    private const string ReaderPassword = "Made-up-3-riffle!";

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", name)));

    [Fact]
    public async Task Tables_AreReadWithWhoCanReachThem()
    {
        if (Environment.GetEnvironmentVariable("RIFFLE_TEST_SQLSERVER_PORT") is not { Length: > 0 } given || Environment.GetEnvironmentVariable("RIFFLE_TEST_SQLSERVER_PASSWORD") is not { Length: > 0 } ownerPassword) return;
        var port = int.Parse(given, null);

        async Task RunAsync(string? database, params string[] statements)
        {
            await using var owner = await TdsConnection.OpenAsync("127.0.0.1", port, true, "sa", ownerPassword, database, CancellationToken.None);
            foreach (var statement in statements)
            {
                try
                {
                    await foreach (var _ in owner.AskAsync(statement, CancellationToken.None))
                    {
                    }
                }
                catch (IOException ex)
                {
                    Assert.Fail($"{statement[..Math.Min(statement.Length, 90)]}: {ex.Message}");
                }
            }
        }

        string[] clean = [$"IF DB_ID('{Database}') IS NOT NULL BEGIN ALTER DATABASE {Database} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {Database}; END", $"IF SUSER_ID('{Reader}') IS NOT NULL DROP LOGIN {Reader}"];
        await RunAsync(null, [.. clean, $"CREATE DATABASE {Database}", $"CREATE LOGIN {Reader} WITH PASSWORD = '{ReaderPassword}'"]);
        try
        {
            await RunAsync(
                Database,
                "CREATE SCHEMA hr",
                """
                CREATE TABLE hr.people (id int IDENTITY PRIMARY KEY, name nvarchar(80), tax_file_number varchar(11), born date, salary decimal(12,2), started datetime2, note nvarchar(max), guid uniqueidentifier DEFAULT NEWID(),
                    flags bit, pay money, big bigint, x xml, small_date smalldatetime, zoned datetimeoffset, clock time, f float, r real, tiny tinyint, bin varbinary(20))
                """,
                """
                INSERT hr.people (name, tax_file_number, born, salary, started, note, flags, pay, big, x, small_date, zoned, clock, f, r, tiny, bin)
                SELECT TOP (3000) N'Zoë 日本', CASE a.n WHEN 1 THEN '123456782' WHEN 2 THEN '865414088' ELSE 'none' END,
                    '1980-01-02', 70000.50, '2026-06-30T10:11:12', N'A note', 1, 12.34, 4111111111, '<a>1</a>', '2026-01-02', '2026-01-02T03:04:05+10:00', '10:11', 1.5, 2.5, 7, 0x0102
                FROM (SELECT TOP (3000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n FROM sys.all_columns x CROSS JOIN sys.all_columns y) a ORDER BY a.n
                """,
                "CREATE TABLE dbo.forms (id int, scan varbinary(max))",
                $"INSERT dbo.forms VALUES (1, 0x{Convert.ToHexString(Sample("pay-report.pdf"))}), (2, 0x{Convert.ToHexString(Sample("staff.xlsx"))})",
                "CREATE TABLE dbo.[odd table; name] ([select] int, [my tfn] varchar(20) MASKED WITH (FUNCTION = 'default()'))",
                "INSERT dbo.[odd table; name] VALUES (1, '123456782')",
                "CREATE ROLE payroll",
                "GRANT SELECT ON SCHEMA::hr TO payroll",
                "GRANT SELECT ON dbo.forms TO public",
                $"CREATE USER {Reader} FOR LOGIN {Reader}",
                $"ALTER ROLE db_datareader ADD MEMBER {Reader}",
                $"GRANT VIEW DEFINITION TO {Reader}");

            Environment.SetEnvironmentVariable("RIFFLE_TEST_SQLSERVER_READER", Reader);
            Environment.SetEnvironmentVariable("RIFFLE_TEST_SQLSERVER_READER_PASSWORD", ReaderPassword);
            var engine = new RiffleEngine(new InMemoryRiffleStore());
            engine.CreateSource(new CreateSourceRequest("Live", ConnectorTypes.SqlServer, true, new SourceSettings(
                Mode: "live", EndpointUrl: $"sqlserver://127.0.0.1:{port}/{Database}", UsernameEnvVar: "RIFFLE_TEST_SQLSERVER_READER", DelegatedTokenEnvVar: "RIFFLE_TEST_SQLSERVER_READER_PASSWORD")));
            var scan = await engine.RunScanAsync();

            ScannedAssetRecord Item(string name) => scan.Assets.Single(a => a.Name == name);
            var people = Item("hr.people");
            Assert.Equal(2, people.Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
            Assert.Equal((1_000L, 3_000L), (people.RowsRead, people.RowsHeld));
            Assert.True(Item("dbo.forms (files in scan)").Classification.CountsByRule[ClassifierRuleIds.AuTfn] >= 5);
            Assert.Equal(InspectionStatuses.PartlyInspected, Item("dbo.odd table; name").InspectionStatus); // A mask is in the way.

            var reach = scan.Findings.Single(static f => f.AssetName == "hr.people").ReachablePrincipals.Select(static p => p.DisplayName).ToList();
            Assert.Contains("Users with the role payroll", reach);
            Assert.Contains("Users with the role db_datareader", reach);
        }
        finally
        {
            await RunAsync(null, clean);
        }
    }
}
