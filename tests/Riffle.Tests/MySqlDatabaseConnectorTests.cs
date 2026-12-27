using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// The MySQL and MariaDB connector, against a small server that speaks the same protocol. The questions were also
/// checked by hand against MySQL 8.4, which is what decides whether they mean what they should.
/// </summary>
public sealed class MySqlDatabaseConnectorTests
{
    private const string Password = "made-up-password";

    /// <summary>Answers questions with the rows that the test gives, and writes down what it was asked.</summary>
    private sealed class FakeMySql : IDisposable
    {
        private const int MoreToCome = 8;
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Func<string, IEnumerable<object?[]>> _answer;
        private readonly byte[] _challenge = [.. Enumerable.Range(1, 20).Select(static i => (byte)i)];

        public ConcurrentQueue<string> Asked { get; } = new();

        /// <summary>How many times a client went far enough to say who it is.</summary>
        public int SignIns { get; private set; }

        public string Version { get; init; } = "8.4.5";

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public FakeMySql(Func<string, IEnumerable<object?[]>> answer)
        {
            _answer = answer;
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync();
                    _ = Task.Run(() => ServeAsync(client));
                }
            });
        }

        public void Dispose() => _listener.Dispose();

        private async Task ServeAsync(TcpClient client)
        {
            using var _ = client;
            await using var stream = client.GetStream();
            byte number = 0;
            async Task<byte[]> TakeAsync()
            {
                var head = new byte[4];
                await stream.ReadExactlyAsync(head);
                number = (byte)(head[3] + 1);
                var body = new byte[head[0] | (head[1] << 8) | (head[2] << 16)];
                await stream.ReadExactlyAsync(body);
                return body;
            }

            async Task SendAsync(params byte[] body) => await stream.WriteAsync((byte[])[(byte)body.Length, (byte)(body.Length >> 8), (byte)(body.Length >> 16), number++, .. body]);
            Task DoneAsync(bool more) => SendAsync(0, 0, 0, (byte)(2 | (more ? MoreToCome : 0)), 0, 0, 0);
            Task RefuseAsync(int code, string why) => SendAsync([0xFF, .. Two(code), .. "#42000"u8, .. Encoding.UTF8.GetBytes(why)]);

            try
            {
                // It offers no encryption, and asks for the password mixed with 20 bytes of its own.
                const int abilities = 0x1 | 0x8 | 0x200 | 0x2000 | 0x8000 | 0x10000 | 0x20000 | 0x80000;
                await SendAsync([10, .. Text(Version), .. new byte[4], .. _challenge[..8], 0, .. Two(abilities), 45, .. Two(2), .. Two(abilities >> 16), 21, .. new byte[10], .. _challenge[8..], 0, .. Text("mysql_native_password")]);
                var reply = await TakeAsync();
                if (reply.Length < 32) return; // It only said goodbye.
                SignIns++;
                var from = 32 + Array.IndexOf(reply[32..], (byte)0) + 1;
                if (!reply.AsSpan(from + 1, reply[from]).SequenceEqual(Mixed()))
                {
                    await RefuseAsync(1045, "Access denied for user 'riffle'");
                    return;
                }

                await DoneAsync(more: false);
                while (true)
                {
                    var command = await TakeAsync();
                    if (command[0] == 1) return;
                    if (command[0] != 3)
                    {
                        await DoneAsync(more: false);
                        continue;
                    }

                    var sql = Encoding.UTF8.GetString(command.AsSpan(1)).TrimStart('\0', '\u0001');
                    Asked.Enqueue(sql);
                    if (sql.StartsWith("SET", StringComparison.Ordinal))
                    {
                        for (var left = sql.TrimEnd(';').Count(static c => c == ';'); left >= 0; left--) await DoneAsync(more: left > 0);
                        continue;
                    }

                    var rows = _answer(sql).ToList();
                    if (rows is [["refuse", int code]])
                    {
                        await RefuseAsync(code, "command denied for 123 456 782");
                        continue;
                    }

                    var columns = rows.Count == 0 ? 1 : rows[0].Length;
                    await SendAsync((byte)columns);
                    for (var i = 0; i < columns; i++)
                    {
                        var isFile = rows.Exists(r => r[i] is byte[]);
                        await SendAsync([.. Counted("def"u8), 0, 0, 0, .. Counted(Encoding.UTF8.GetBytes($"c{i}")), 0, 12, (byte)(isFile ? 63 : 45), 0, 0xFF, 0xFF, 0xFF, 0, (byte)(isFile ? 0xFC : 0xFD), (byte)(isFile ? 0x90 : 0), 0, 0, 0, 0]);
                    }

                    await SendAsync(0xFE, 0, 0, 2, 0);
                    foreach (var row in rows) await SendAsync([.. row.SelectMany(static v => v is null ? [0xFB] : Counted(v as byte[] ?? Encoding.UTF8.GetBytes((string)v)))]);
                    await SendAsync(0xFE, 0, 0, 2, 0);
                }
            }
            catch (IOException)
            {
                // The other side has gone.
            }
        }

        private byte[] Mixed()
        {
#pragma warning disable CA5350 // This is how the protocol does it. Nothing here is a secret.
            var once = SHA1.HashData(Encoding.UTF8.GetBytes(Password));
            var mixed = SHA1.HashData([.. _challenge, .. SHA1.HashData(once)]);
#pragma warning restore CA5350
            return [.. once.Select((b, i) => (byte)(b ^ mixed[i]))];
        }

        private static byte[] Text(string text) => [.. Encoding.UTF8.GetBytes(text), 0];

        private static byte[] Counted(ReadOnlySpan<byte> value) => value.Length < 251 ? [(byte)value.Length, .. value] : [0xFD, (byte)value.Length, (byte)(value.Length >> 8), (byte)(value.Length >> 16), .. value];

        private static byte[] Two(int number)
        {
            var bytes = new byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(bytes, (ushort)number);
            return bytes;
        }
    }

    private static IEnumerable<object?[]> Answer(string sql)
    {
        if (sql.Contains("CURRENT_USER", StringComparison.Ordinal)) return [["riffle@%"]];
        if (sql.Contains("FROM mysql.user", StringComparison.Ordinal)) return [["root", "localhost", "Y", "N"], ["mysql.sys", "localhost", "Y", "Y"], ["casey", "%", "N", "N"], ["app", "10.%", "N", "N"], ["payroll", "%", "N", "Y"], ["inner", "%", "N", "Y"], ["gone", "%", "N", "Y"], ["", "%", "N", "N"]];
        if (sql.Contains("FROM mysql.role_edges", StringComparison.Ordinal)) return [["payroll", "%", "inner", "%"], ["inner", "%", "casey", "%"]];
        if (sql.Contains("FROM mysql.db", StringComparison.Ordinal)) return [["app", "10.%", "h_"], ["gone", "%", "hr"], ["", "%", "odd%"]];
        if (sql.Contains("FROM mysql.tables_priv", StringComparison.Ordinal)) return [["payroll", "%", "hr", "staff"]];
        if (sql.Contains("information_schema.tables", StringComparison.Ordinal))
        {
            return
            [
                ["hr", "locked", "BASE TABLE", "4", "16384", null, null], ["hr", "names", "VIEW", null, null, null, null], ["hr", "staff", "BASE TABLE", "50000", "8192000", "2026-05-01T02:03:04Z", "2020-01-02T00:00:00Z"],
                ["odd `one", "my `table", "BASE TABLE", "1", "16384", null, null],
            ];
        }

        if (sql.Contains("'longblob')", StringComparison.Ordinal)) return [["hr", "staff", "photo"]];
        if (sql.Contains("LEFT(`photo`", StringComparison.Ordinal)) return StoredFilesTests.Files.Select(static f => new object?[] { f });
        if (sql.Contains("information_schema.columns", StringComparison.Ordinal))
        {
            return sql.Contains("'staff'", StringComparison.Ordinal) ? [["id", "int", "PRI"], ["full `name", "varchar", ""], ["tax file number", "varchar", ""], ["photo", "longblob", ""], ["note", "varbinary", ""]]
                : sql.Contains("'locked'", StringComparison.Ordinal) ? []
                : [["tax file number", "text", ""]];
        }

        if (sql.Contains("`hr`.`staff`", StringComparison.Ordinal))
        {
            var isNewest = sql.Contains("DESC", StringComparison.Ordinal);
            return Enumerable.Range(0, 100).Select(i => new object?[] { $"{(isNewest ? 50_000 - i : i)}", $"Zoë {i}", isNewest && i == 7 ? "123 456 782" : null, "Medicare card number: 2428 77910 1"u8.ToArray() });
        }

        if (sql.Contains("`odd ``one`.`my ``table`", StringComparison.Ordinal)) return [["865 414 088"]];
        return [];
    }

    private static CreateSourceRequest Source(int port, string path = "", string passwordVariable = "RIFFLE_TEST_MY_PASSWORD") =>
        new("Records", ConnectorTypes.MySql, true, new SourceSettings(Mode: "live", EndpointUrl: $"mysql://127.0.0.1:{port}/{path}", UsernameEnvVar: "RIFFLE_TEST_MY_USER", MaxSampleRows: 200, DelegatedTokenEnvVar: passwordVariable));

    private static void SetVariables()
    {
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MY_USER", "riffle");
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MY_PASSWORD", Password);
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MY_WRONG", "wrong");
    }

    [Fact]
    public async Task EveryDatabase_IsReadWithWhoCanReachIt()
    {
        SetVariables();
        using var server = new FakeMySql(Answer);
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port));

        var scan = await engine.RunScanAsync();

        ScannedAssetRecord Table(string name) => scan.Assets.Single(a => a.Name == name);
        Assert.Equal(5, scan.Assets.Count);
        StoredFilesTests.AreRead(Table("hr.staff (files in photo)"));
        var staff = Table("hr.staff");
        Assert.Equal((1, 1, 200L, 50_000L), (staff.Classification.CountsByRule[ClassifierRuleIds.AuTfn], staff.Classification.CountsByRule[ClassifierRuleIds.AuMedicare], staff.RowsRead, staff.RowsHeld));
        Assert.Equal((InspectionStatuses.PartlyInspected, "2026-05-01T02:03:04Z", "MySQL: hr"), (staff.InspectionStatus, staff.LastModifiedAt, staff.RepositoryName));
        Assert.Equal(1, Table("odd `one.my `table").Classification.CountsByRule[ClassifierRuleIds.AuTfn]);
        Assert.Equal(InspectionStatuses.Unreadable, Table("hr.locked").InspectionStatus);
        Assert.Null(Table("hr.names").InspectionStatus);
        Assert.DoesNotContain(scan.Scan.Warnings, static w => w.Contains("123 456 782", StringComparison.Ordinal));

        // Casey has the inner role, which has the payroll role. The account called gone is locked and is nobody's role.
        string[] Reach(string table) => [.. scan.Findings.Single(f => f.AssetName == table).ReachablePrincipals.Select(static p => p.DisplayName).Order(StringComparer.Ordinal)];
        Assert.Equal(["Accounts that can read every database", "Users with the role payroll", "app from 10.% (MySQL user)", "casey (MySQL user)", "root from localhost (MySQL user)"], Reach("hr.staff"));
        Assert.True(Table("odd `one.my `table").AnonymousReachable); // An account with no name lets anyone in.

        Assert.StartsWith("SET SESSION TRANSACTION READ ONLY;", server.Asked.First(static q => q.StartsWith("SET", StringComparison.Ordinal) && q.Contains("TRANSACTION", StringComparison.Ordinal)), StringComparison.Ordinal);
        Assert.DoesNotContain(server.Asked, static q => !q.StartsWith("SELECT", StringComparison.Ordinal) && !q.StartsWith("SET ", StringComparison.Ordinal));
        Assert.Contains(server.Asked, static q => q.EndsWith("FROM `hr`.`staff` ORDER BY `id` DESC LIMIT 100", StringComparison.Ordinal));
        Assert.Contains(server.Asked, static q => q.Contains("LEFT(CAST(`full ``name` AS CHAR), 65537)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AccountThatMayNotSeeOthers_SaysSo()
    {
        SetVariables();
        using var server = new FakeMySql(static sql => sql.Contains("FROM mysql.", StringComparison.Ordinal) ? [["refuse", 1142]] : Answer(sql)) { Version = "11.4.2-MariaDB" };
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port, "hr"));

        var scan = await engine.RunScanAsync();

        Assert.Equal(4, scan.Assets.Count);
        Assert.All(scan.Assets, static a => Assert.Equal("MariaDB: hr", a.RepositoryName));
        Assert.Contains(scan.Scan.SourceOutcomes!.Single().Gaps, static g => g.Scope == CoverageScopes.Identity && g.Detail.StartsWith("Riffle's account may not see who else has access to MariaDB. Give it SELECT on the tables user, db, tables_priv and roles_mapping", StringComparison.Ordinal));
        Assert.Contains(server.Asked, static q => q.Contains("max_statement_time", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ConnectionTest_SaysWhatIsWrong()
    {
        SetVariables();
        using var server = new FakeMySql(Answer);
        async Task<string> TestAsync(CreateSourceRequest source) =>
            (await new MySqlDatabaseConnector().TestConnectionAsync(new ConnectorContext(new DataSourceConfig("s", source.Name, source.ConnectorType, true, source.Settings, string.Empty, string.Empty)))).Message;

        Assert.Equal("Connected to MySQL at 127.0.0.1. Riffle only reads.", await TestAsync(Source(server.Port)));
        Assert.Equal("127.0.0.1 did not accept the sign-in. Check the user name and password.", await TestAsync(Source(server.Port, passwordVariable: "RIFFLE_TEST_MY_WRONG")));
    }

    [Fact]
    public async Task PasswordIsNeverSentOverANetworkWithoutEncryption()
    {
        SetVariables();
        using var server = new FakeMySql(Answer);

        var problem = await Assert.ThrowsAsync<InvalidOperationException>(() => MySqlDatabaseConnector.OpenAsync(Source(server.Port).Settings, new DatabaseAddress("localhost", server.Port, null, IsThisComputer: false), default));

        Assert.Equal("localhost does not offer an encrypted connection, so Riffle did not sign in.", problem.Message);
        Assert.Equal(0, server.SignIns);
    }

    [Theory]
    [InlineData("%", "hr", true)]
    [InlineData("h_", "hr", true)]
    [InlineData("h_", "hrx", false)]
    [InlineData("h\\_", "h_", true)]
    [InlineData("h\\_", "hr", false)]
    [InlineData("%pay%roll", "my pay and roll", true)]
    [InlineData("%pay%roll", "payrolls", false)]
    [InlineData("", "", true)]
    public void Pattern_CoversWhatLikeWould(string pattern, string name, bool covers) => Assert.Equal(covers, MySqlDatabaseConnector.Matches(pattern, name));

    [Fact]
    public void PatternMadeToTakeForEver_DoesNot() =>
        Assert.False(MySqlDatabaseConnector.Matches(string.Concat(Enumerable.Repeat("%a", 30)) + "b", new string('a', 64)));
}
