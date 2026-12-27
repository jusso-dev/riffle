using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>The SQL Server connector and the protocol under it, against a small server that speaks the same protocol.</summary>
public sealed class SqlServerConnectorTests
{
    /// <summary>A server with one database that Riffle can open, one that it cannot, and people in roles inside roles.</summary>
    private static IEnumerable<string?[]> Answer(string database, string sql)
    {
        if (sql.Contains("ORIGINAL_LOGIN", StringComparison.Ordinal)) return [["riffle", "0"]];
        if (sql.Contains("FROM sys.databases", StringComparison.Ordinal)) return [["Payroll", "1"], ["Vault", "0"]];
        if (sql.Contains("'VIEW DEFINITION'", StringComparison.Ordinal)) return [["1"]];
        if (sql.Contains("FROM sys.database_principals", StringComparison.Ordinal)) return [["public", "R"], ["db_owner", "R"], ["db_datareader", "R"], ["clerks", "R"], ["inner", "R"], ["dbo", "S"], ["riffle", "S"], ["casey", "E"], [@"AGENCY\Finance", "G"], ["temp", "S"]];
        if (sql.Contains("sys.database_role_members", StringComparison.Ordinal)) return [["db_owner", "dbo"], ["db_datareader", "riffle"], ["clerks", "inner"], ["inner", "casey"]];
        if (sql.Contains("sys.database_permissions", StringComparison.Ordinal)) return [["1", "101", "clerks", "G"], ["3", "1", @"AGENCY\Finance", "G"], ["0", "0", "temp", "G"], ["1", "101", "temp", "D"], ["1", "102", "public", "G"]];
        if (sql.Contains("sysadmin", StringComparison.Ordinal)) return [["sa"]];
        if (sql.Contains("sys.security_predicates", StringComparison.Ordinal)) return [["103"]];
        if (sql.Contains("FROM sys.objects", StringComparison.Ordinal))
        {
            return
            [
                ["101", "dbo", "Employees", "U ", "1", "50000", "2020-01-02T03:04:05", "1"], ["102", "odd]schema", "my table", "U ", "5", "1", "2020-01-02T03:04:05", "1"],
                ["103", "dbo", "Cases", "V ", "1", null, "2020-01-02T03:04:05", "1"], ["104", "dbo", "Locked", "U ", "1", "9", "2020-01-02T03:04:05", "0"], ["105", "dbo", "InMemory", "U ", "1", "90000", "2020-01-02T03:04:05", "1"],
            ];
        }

        if (sql.Contains("max_length = -1) OR", StringComparison.Ordinal)) return [["101", "Photo"]];
        if (sql.Contains("SUBSTRING(CAST([Photo]", StringComparison.Ordinal)) return StoredFilesTests.Files.Select(static f => new string?[] { Convert.ToHexString(f) });
        if (sql.Contains("'encryption_type')", StringComparison.Ordinal)) return [["2"]];
        if (sql.Contains("c.object_id = 101 ", StringComparison.Ordinal)) return [["I]d", "int", ""], ["Tax File Number", "float", ""], ["Photo", "image", ""], ["Card", "nvarchar", "masked"], ["Secret", "varbinary", "encrypted"], ["Version", "timestamp", ""], ["Notes", "nvarchar", ""]];
        if (sql.Contains("c.object_id = ", StringComparison.Ordinal)) return [["Tax File Number", "nvarchar", ""]];
        if (sql.Contains("[Employees]", StringComparison.Ordinal))
        {
            return sql.Contains("TABLESAMPLE", StringComparison.Ordinal)
                ? Enumerable.Range(0, 201).Select(static i => new string?[] { $"{i}", i == 3 ? "123456782" : null, "xxxx", i == 9 ? "Medicare card number: 2428 77910 1" + new string('.', 4_000) : null })
                : [];
        }

        if (sql.Contains("[odd]]schema].[my table]", StringComparison.Ordinal)) return [["865 414 088"]];
        if (sql.Contains("[InMemory]", StringComparison.Ordinal)) return sql.Contains("TABLESAMPLE", StringComparison.Ordinal) ? [["refuse", "494"]] : [["123 456 782"]];
        return [];
    }

    private static CreateSourceRequest Source(int port, string path = "", string passwordVariable = "RIFFLE_TEST_MS_PASSWORD") =>
        new("Records", ConnectorTypes.SqlServer, true, new SourceSettings(Mode: "live", EndpointUrl: $"sqlserver://127.0.0.1:{port}/{path}", UsernameEnvVar: "RIFFLE_TEST_MS_USER", MaxSampleRows: 200, DelegatedTokenEnvVar: passwordVariable));

    private static void SetVariables()
    {
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MS_USER", "riffle");
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MS_PASSWORD", FakeSqlServer.Password);
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MS_WRONG", "wrong");
    }

    private static async Task<string> TestAsync(CreateSourceRequest source) =>
        (await new SqlServerConnector().TestConnectionAsync(new ConnectorContext(new DataSourceConfig("s", source.Name, source.ConnectorType, true, source.Settings, string.Empty, string.Empty)))).Message;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryDatabase_IsReadWithWhoCanReachIt(bool isStrict)
    {
        SetVariables();
        using var server = new FakeSqlServer(Answer) { IsStrict = isStrict };
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port));

        var scan = await engine.RunScanAsync();

        ScannedAssetRecord Table(string name) => scan.Assets.Single(a => a.Name == name);
        Assert.Equal(6, scan.Assets.Count);
        StoredFilesTests.AreRead(Table("dbo.Employees (files in Photo)"));
        var staff = Table("dbo.Employees");
        Assert.Equal((1, 1, 200L, 50_000L, "SQL Server: Payroll"), (staff.Classification.CountsByRule[ClassifierRuleIds.AuTfn], staff.Classification.CountsByRule[ClassifierRuleIds.AuMedicare], staff.RowsRead, staff.RowsHeld, staff.RepositoryName));
        Assert.Equal(1, Table("odd]schema.my table").Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal(1, Table("dbo.InMemory").Classification.CountsByRule[ClassifierRuleIds.AuTfn]); // It cannot be sampled, so its first rows were read.
        Assert.Equal((InspectionStatuses.PartlyInspected, InspectionStatuses.Unreadable), (Table("dbo.Cases").InspectionStatus, Table("dbo.Locked").InspectionStatus)); // A policy may hide rows.
        Assert.Contains(scan.Scan.SourceOutcomes!.Single().Gaps, static g => g.Detail == "Riffle's account may not open the database Vault");

        string[] Reach(string table) => [.. scan.Findings.Single(f => f.AssetName == table).ReachablePrincipals.Select(static p => p.DisplayName).Order(StringComparer.Ordinal)];
        Assert.Equal(
            [
                @"AGENCY\Finance (Windows group)", "Administrators of the server", "Users with the role clerks", "Users with the role db_datareader", "Users with the role db_owner",
                "casey (Entra account)", "dbo (SQL Server user)", "riffle (SQL Server user)", "sa (administrator)",
            ],
            Reach("dbo.Employees")); // The user called temp may read the whole database, but is refused this table.
        Assert.Contains("Every account that can open the database", Reach("odd]schema.my table"));
        Assert.Contains("temp (SQL Server user)", Reach("odd]schema.my table"));

        Assert.All(server.SignIns, static s => Assert.Equal(("riffle", FakeSqlServer.Password, "Riffle", true), (s.User, s.Password, s.App, s.ReadsOnly)));
        Assert.DoesNotContain(server.Asked, static q => q.Split(": ", 2)[1].Split(' ')[0] is not ("SELECT" or "SET" or "IF"));
        Assert.Contains("Payroll: SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED; SET LOCK_TIMEOUT 10000; SET DEADLOCK_PRIORITY LOW; SET NOCOUNT ON", server.Asked);
        var rows = server.Asked.First(static q => q.Contains("[Employees] TABLESAMPLE", StringComparison.Ordinal));
        Assert.EndsWith("FROM [dbo].[Employees] TABLESAMPLE SYSTEM (0.6 PERCENT) REPEATABLE (1)", rows, StringComparison.Ordinal);
        Assert.Contains("CAST([Tax File Number] AS decimal(38, 0))", rows, StringComparison.Ordinal);
        Assert.Contains("LEFT(CONVERT(nvarchar(max), [I]]d]), 65537)", rows, StringComparison.Ordinal);
        Assert.DoesNotContain("[Photo]", rows, StringComparison.Ordinal);
        Assert.DoesNotContain("[Secret]", rows, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AccountThatMayNotSeeOthers_SaysSo()
    {
        SetVariables();
        using var server = new FakeSqlServer(static (database, sql) => sql.Contains("'VIEW DEFINITION'", StringComparison.Ordinal) ? [["0"]] : Answer(database, sql));
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port, "Payroll"));

        var scan = await engine.RunScanAsync();

        Assert.Equal(6, scan.Assets.Count);
        Assert.Contains(scan.Scan.SourceOutcomes!.Single().Gaps, static g => g.Scope == CoverageScopes.Identity && g.Detail.StartsWith("Riffle's account may not see who else has access to the database Payroll, or whether a policy hides rows from it.", StringComparison.Ordinal));
        Assert.DoesNotContain(server.Asked, static q => q.Contains("FROM sys.databases", StringComparison.Ordinal));
    }

    /// <summary>
    /// A table can have a thousand columns, and a question about it then takes many packets. Only a real server minds how
    /// they are sent, which <see cref="SqlServerLiveTests"/> tries.
    /// </summary>
    [Fact]
    public async Task LongQuestion_ReachesTheServerWhole()
    {
        var question = $"SELECT {string.Join(", ", Enumerable.Range(0, 3_000).Select(static i => $"[column {i}]"))} FROM dbo.wide";
        using var server = new FakeSqlServer((_, sql) => sql == question ? [["whole"]] : []);
        await using var connection = await TdsConnection.OpenAsync("127.0.0.1", server.Port, true, "riffle", FakeSqlServer.Password, null, CancellationToken.None);
        var answer = new List<string?[]>();
        await foreach (var row in connection.AskAsync(question, CancellationToken.None)) answer.Add(row);
        Assert.Equal("whole", Assert.Single(answer)[0]);
    }

    [Fact]
    public async Task ConnectionTest_SaysWhatIsWrong()
    {
        SetVariables();
        using var server = new FakeSqlServer(Answer);
        using var moved = new FakeSqlServer(Answer) { SendsTo = ("127.0.0.1", server.Port) };
        using var plain = new FakeSqlServer(Answer) { OffersEncryption = false };

        Assert.Equal("Connected to SQL Server at 127.0.0.1. Riffle only reads.", await TestAsync(Source(server.Port)));
        Assert.Equal("Connected to SQL Server at 127.0.0.1. Riffle only reads.", await TestAsync(Source(moved.Port)));
        Assert.Equal((1, 2), (moved.SignIns.Count, server.SignIns.Count)); // Sent on from one to the other, as Azure does.
        Assert.Equal("127.0.0.1 did not accept the sign-in. Check the user name and password.", await TestAsync(Source(server.Port, passwordVariable: "RIFFLE_TEST_MS_WRONG")));
        Assert.Equal("127.0.0.1 does not offer an encrypted connection, so Riffle did not sign in.", await TestAsync(Source(plain.Port)));
        Assert.Empty(plain.SignIns);
    }

    [Fact]
    public async Task ServerOnAnotherComputer_HasToProveWhoItIs()
    {
        using var server = new FakeSqlServer(Answer);

        await Assert.ThrowsAsync<System.Security.Authentication.AuthenticationException>(() => TdsConnection.OpenAsync("localhost", server.Port, isThisComputer: false, "riffle", FakeSqlServer.Password, null, default));

        Assert.Empty(server.SignIns);
    }

    [Fact]
    public async Task ServerThatSendsRubbish_IsRefusedAndNotTrusted()
    {
        SetVariables();
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync();
                await client.GetStream().WriteAsync("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
                await Task.Delay(100);
            }
        });

        var message = await TestAsync(Source(((System.Net.IPEndPoint)listener.LocalEndpoint).Port));

        Assert.Equal("127.0.0.1 gave an answer that Riffle does not understand. Check that the address is the one for SQL Server.", message);
    }
}
