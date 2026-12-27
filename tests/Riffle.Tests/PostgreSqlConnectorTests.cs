using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// The PostgreSQL connector, against a small server that speaks the same protocol. The questions were also checked by
/// hand against PostgreSQL 17, which is what decides whether they mean what they should.
/// </summary>
public sealed class PostgreSqlConnectorTests
{
    private const string Password = "made-up-password";

    /// <summary>Answers questions with the rows that the test gives, and writes down what it was asked and told.</summary>
    private sealed class FakePostgres : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Func<string, string, IEnumerable<string?[]>> _answer;
        private readonly bool _sendsAsAsked;
        private readonly ConcurrentDictionary<int, bool> _told = new();
        private int _connections;

        public ConcurrentQueue<string> Asked { get; } = new();

        /// <summary>What was sent in place of a password, for the server to check.</summary>
        public ConcurrentQueue<string> Passwords { get; } = new();

        public bool NeedsPassword { get; init; } = true;

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <param name="answer">Given the database and the question, the rows of the answer.</param>
        /// <param name="sendsAsAsked">True to make each row only when the last has been sent, as a real server does.</param>
        public FakePostgres(Func<string, string, IEnumerable<string?[]>> answer, bool sendsAsAsked = false)
        {
            _sendsAsAsked = sendsAsAsked;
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
            async Task<byte[]> TakeAsync(int count)
            {
                var bytes = new byte[count];
                await stream.ReadExactlyAsync(bytes);
                return bytes;
            }

            async Task<byte[]> BodyAsync() => await TakeAsync(BinaryPrimitives.ReadInt32BigEndian(await TakeAsync(4)) - 4);
            async Task SendAsync(char kind, params byte[][] parts)
            {
                var body = parts.SelectMany(static p => p).ToArray();
                await stream.WriteAsync((byte[])[(byte)kind, .. Four(body.Length + 4), .. body]);
            }

            try
            {
                var start = await BodyAsync();
                while (BinaryPrimitives.ReadInt32BigEndian(start) == 80877103)
                {
                    await stream.WriteAsync("N"u8.ToArray()); // It has no encryption to offer.
                    start = await BodyAsync();
                }

                if (BinaryPrimitives.ReadInt32BigEndian(start) == 80877102)
                {
                    // Someone wants another connection to stop what it is doing, and names it by its number.
                    _told.TryAdd(BinaryPrimitives.ReadInt32BigEndian(start.AsSpan(4)), true);
                    return;
                }

                var me = Interlocked.Increment(ref _connections);
                var settings = Encoding.UTF8.GetString(start.AsSpan(4)).Split('\0');
                var database = settings[Array.IndexOf(settings, "database") + 1];
                if (NeedsPassword)
                {
                    await SendAsync('R', Four(3));
                    await TakeAsync(1);
                    var sent = Encoding.UTF8.GetString(await BodyAsync()).TrimEnd('\0');
                    Passwords.Enqueue(sent);
                    if (sent != Password)
                    {
                        await SendAsync('E', Text("SFATAL"), Text("C28P01"), Text($"Mpassword authentication failed for {sent}"), [0]);
                        return;
                    }
                }

                await SendAsync('R', Four(0));
                await SendAsync('S', Text("server_version"), Text("17.4"));
                await SendAsync('S', Text("client_encoding"), Text("UTF8"));
                await SendAsync('K', Four(me), Four(1));
                await SendAsync('Z', "I"u8.ToArray());

                var sql = string.Empty;
                List<string?[]> rows = [];
                IEnumerable<string?[]>? made = null;
                var isRefused = false;
                while (true)
                {
                    var kind = (char)(await TakeAsync(1))[0];
                    var body = await BodyAsync();
                    if (kind != 'S' && isRefused) continue;
                    switch (kind)
                    {
                        case 'P':
                            sql = Encoding.UTF8.GetString(body).Split('\0')[1];
                            Asked.Enqueue(sql);
                            made = _sendsAsAsked && sql.Contains("row_to_json", StringComparison.Ordinal) ? _answer(database, sql) : null;
                            rows = made is not null ? [.. made.Take(1)] : sql.StartsWith("SET", StringComparison.Ordinal) ? [] : _answer(database, sql).ToList();
                            if (rows is [["refuse", { } state]])
                            {
                                isRefused = true;
                                await SendAsync('E', Text("SERROR"), Text($"C{state}"), Text("Mpermission denied for 123 456 782"), [0]);
                                break;
                            }

                            await SendAsync('1');
                            break;
                        case 'B': await SendAsync('2'); break;
                        case 'D' when rows.Count == 0: await SendAsync('n'); break;
                        case 'D':
                            await SendAsync('T', Two(rows[0].Length), [.. rows[0].SelectMany((_, i) => (byte[])[.. Text($"c{i}"), .. Four(0), .. Two(0), .. Four(rows[0][i]?.StartsWith(Bytes, StringComparison.Ordinal) == true ? 17 : 25), .. Two(-1), .. Four(-1), .. Two(1)])]);
                            break;
                        case 'E':
                            foreach (var row in (made ?? rows).TakeWhile(_ => !_told.ContainsKey(me))) await SendAsync('D', Two(row.Length), [.. row.SelectMany(static v => v is null ? Four(-1) : (byte[])[.. Four(Raw(v).Length), .. Raw(v)])]);
                            isRefused = _told.TryRemove(me, out var wasTold) && wasTold;
                            if (isRefused) await SendAsync('E', Text("SERROR"), Text("C57014"), Text("Mcanceling statement due to user request"), [0]);
                            else await SendAsync('C', Text(rows.Count == 0 ? "SET" : $"SELECT {rows.Count}"));
                            break;
                        case 'S':
                            isRefused = false;
                            await SendAsync('Z', "I"u8.ToArray());
                            break;
                        case 'X': return;
                    }
                }
            }
            catch (IOException)
            {
                // The other side has gone.
            }
        }

        /// <summary>In front of a value that is a file and not text.</summary>
        public const string Bytes = "bytes:";

        private static byte[] Raw(string value) => value.StartsWith(Bytes, StringComparison.Ordinal) ? Convert.FromBase64String(value[Bytes.Length..]) : Encoding.UTF8.GetBytes(value);

        private static byte[] Text(string text) => [.. Encoding.UTF8.GetBytes(text), 0];

        private static byte[] Four(int number)
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(bytes, number);
            return bytes;
        }

        private static byte[] Two(int number)
        {
            var bytes = new byte[2];
            BinaryPrimitives.WriteInt16BigEndian(bytes, (short)number);
            return bytes;
        }
    }

    /// <summary>A server with two databases that Riffle can open, one that it cannot, and people in roles inside roles.</summary>
    private static IEnumerable<string?[]> Answer(string database, string sql)
    {
        if (sql.Contains("current_user", StringComparison.Ordinal)) return [["riffle", "false"]];
        if (sql.Contains("FROM pg_roles", StringComparison.Ordinal)) return [["owner", "true", "true"], ["riffle", "true", "false"], ["casey", "true", "false"], ["robin", "true", "false"], ["payroll", "false", "false"], ["inner", "false", "false"], ["pg_read_all_data", "false", "false"]];
        if (sql.Contains("FROM pg_auth_members", StringComparison.Ordinal)) return [["payroll", "inner"], ["inner", "casey"], ["pg_read_all_data", "robin"]];
        if (sql.Contains("FROM pg_database", StringComparison.Ordinal)) return sql.Contains("NOT has_database_privilege", StringComparison.Ordinal) ? [["vault"]] : [["hr"], ["web"]];
        if (sql.Contains("aclexplode", StringComparison.Ordinal)) return database == "hr" ? [["1", "payroll", "false"], ["1", "owner", "true"], ["2", null, "false"]] : [];
        if (sql.Contains("row_security_active", StringComparison.Ordinal))
        {
            return database == "hr"
                ? [["1", "public", "staff", "r", "50000", "8192000", "false", "owner"], ["2", "odd \"one", "my table", "r", "2", "8192", "true", "owner"], ["3", "public", "locked", "r", "9", "8192", "false", "owner"], ["4", "public", "empty", "v", "-1", "0", "false", "owner"], ["5", "school", "class", "r", "1", "8192", "false", "owner"]]
                : [];
        }

        if (sql.Contains("'bytea'::regtype", StringComparison.Ordinal)) return database == "hr" ? [["1", "photo"]] : [];
        if (sql.Contains("substring(\"photo\"", StringComparison.Ordinal)) return StoredFilesTests.Files.Select(static f => new string?[] { FakePostgres.Bytes + Convert.ToBase64String(f) });
        if (sql.Contains("a.attrelid = 1 ", StringComparison.Ordinal)) return [["id", "int4", "false", "N"], ["full \"name", "text", "true", "S"], ["photo", "bytea", "true", "U"], ["extra", "jsonb", "true", "U"]];
        if (sql.Contains("a.attrelid = ", StringComparison.Ordinal)) return [["tfn", "text", "true", "S"]];
        if (sql.Contains("\"staff\"", StringComparison.Ordinal)) return Enumerable.Range(0, sql.Contains("TABLESAMPLE", StringComparison.Ordinal) ? 201 : 0).Select(static i => new string?[] { i == 3 ? "{\"tax file number\":\"123 456 782\"}" : $"{{\"id\":{i}}}", i == 5 ? "true" : "false" });
        if (sql.Contains("\"odd \"\"one\".\"my table\"", StringComparison.Ordinal)) return [["{\"tfn\":\"865 414 088\"}", "false"]];
        if (sql.Contains("\"school\".\"class\"", StringComparison.Ordinal)) return [["{\"teacher tfn\":\"123 456 782\"}", "false"]];
        if (sql.Contains("\"locked\"", StringComparison.Ordinal)) return [["refuse", "42501"]];
        return [];
    }

    private static CreateSourceRequest Source(int port, string path = "", string passwordVariable = "RIFFLE_TEST_PG_PASSWORD") =>
        new("Records", ConnectorTypes.PostgreSql, true, new SourceSettings(Mode: "live", EndpointUrl: $"postgresql://127.0.0.1:{port}/{path}", UsernameEnvVar: "RIFFLE_TEST_PG_USER", MaxSampleRows: 200, DelegatedTokenEnvVar: passwordVariable.Length == 0 ? null : passwordVariable));

    private static void SetVariables(string password = Password)
    {
        Environment.SetEnvironmentVariable("RIFFLE_TEST_PG_USER", "riffle");
        Environment.SetEnvironmentVariable(password == Password ? "RIFFLE_TEST_PG_PASSWORD" : "RIFFLE_TEST_PG_WRONG", password);
    }

    [Fact]
    public async Task EveryDatabase_IsReadWithWhoCanReachIt()
    {
        SetVariables();
        using var server = new FakePostgres(Answer);
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port));

        var scan = await engine.RunScanAsync();

        ScannedAssetRecord Table(string name) => scan.Assets.Single(a => a.Name == name);
        Assert.Equal(6, scan.Assets.Count);
        StoredFilesTests.AreRead(Table("public.staff (files in photo)"));
        Assert.Equal(1, Table("school.class").Classification.CountsByRule[ClassifierRuleIds.AuTfn]); // It is not a Java program.
        Assert.Equal((1, 200L, 50_000L, InspectionStatuses.PartlyInspected), (Table("public.staff").Classification.CountsByRule[ClassifierRuleIds.AuTfn], Table("public.staff").RowsRead, Table("public.staff").RowsHeld, Table("public.staff").InspectionStatus));
        Assert.Equal((1, InspectionStatuses.PartlyInspected), (Table("odd \"one.my table").Classification.CountsByRule[ClassifierRuleIds.AuTfn], Table("odd \"one.my table").InspectionStatus)); // A policy may hide rows.
        Assert.Equal(InspectionStatuses.Unreadable, Table("public.locked").InspectionStatus);
        Assert.Null(Table("public.empty").InspectionStatus);
        Assert.Contains(scan.Scan.Warnings, static w => w.EndsWith("Riffle's account is not allowed to read it. Give it SELECT on the table and USAGE on its schema", StringComparison.Ordinal));
        Assert.DoesNotContain(scan.Scan.Warnings, static w => w.Contains("123 456 782", StringComparison.Ordinal));
        Assert.Contains(scan.Scan.SourceOutcomes!.Single().Gaps, static g => g.Detail == "Riffle's account may not open the database vault");

        // Casey has the inner role, which has the payroll role, which can read the table.
        string[] Reach(string table) => [.. scan.Findings.Single(f => f.AssetName == table).ReachablePrincipals.Select(static p => p.DisplayName).Order(StringComparer.Ordinal)];
        Assert.Contains("casey (PostgreSQL user)", Reach("public.staff"));
        Assert.Contains("robin (PostgreSQL user)", Reach("public.staff"));
        Assert.DoesNotContain("casey (PostgreSQL user)", Reach("odd \"one.my table"));
        Assert.Contains("Every account that can open the database", Reach("odd \"one.my table"));
        Assert.EndsWith("open to too many people (odd \"one.my table)", scan.Findings.Single(static f => f.AssetName.StartsWith("odd", StringComparison.Ordinal)).Title, StringComparison.Ordinal);
        Assert.StartsWith("Tax file number found (", scan.Findings.Single(static f => f.AssetName == "public.staff").Title, StringComparison.Ordinal); // Nobody but the people who need it.

        // The server is told to refuse changes before it is asked anything.
        Assert.Contains("SET default_transaction_read_only = on", server.Asked);
        Assert.DoesNotContain(server.Asked, static q => !q.StartsWith("SELECT", StringComparison.Ordinal) && !q.StartsWith("SET ", StringComparison.Ordinal));
        var rows = server.Asked.First(static q => q.Contains("TABLESAMPLE", StringComparison.Ordinal));
        Assert.Contains("FROM \"public\".\"staff\" TABLESAMPLE SYSTEM (0.6) REPEATABLE (1) LIMIT 201", rows, StringComparison.Ordinal);
        Assert.Contains("left(s.\"full \"\"name\"::text, 65536) AS \"full \"\"name\"", rows, StringComparison.Ordinal);
        Assert.DoesNotContain("photo", rows, StringComparison.Ordinal);
        Assert.Equal(Reach("public.staff"), Reach("public.staff (files in photo)"));
    }

    /// <summary>Rows can be far larger than the few that are wanted, and all of them together do not fit in memory.</summary>
    [Fact]
    public async Task LargeRows_AreTakenOnlyUntilThereIsEnough()
    {
        SetVariables();
        var given = 0;
        IEnumerable<string?[]> Rows()
        {
            for (var i = 0; i < 200; i++)
            {
                given++;
                yield return [$"{{\"tax file number\":\"{(i == 1 ? "123 456 782" : string.Empty)}\",\"notes\":\"{new string('n', 300_000)}\"}}", "false"];
            }
        }

        using var server = new FakePostgres((database, sql) => sql.Contains("row_to_json", StringComparison.Ordinal) ? Rows() : Answer(database, sql), sendsAsAsked: true);
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port, "hr"));

        var staff = (await engine.RunScanAsync()).Assets.Single(static a => a.Name == "public.staff");

        Assert.Equal((1, InspectionStatuses.PartlyInspected, 7L), (staff.Classification.CountsByRule[ClassifierRuleIds.AuTfn], staff.InspectionStatus, staff.RowsRead)); // 7 of them are 2 MB.
        Assert.True(given < 200, $"The server had to make {given} rows, for four tables of 200 each.");
    }

    [Fact]
    public async Task OneDatabaseInTheAddress_IsTheOnlyOneRead()
    {
        SetVariables();
        using var server = new FakePostgres(Answer);
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port, "web"));

        Assert.Empty((await engine.RunScanAsync()).Assets);
        Assert.DoesNotContain(server.Asked, static q => q.Contains("FROM pg_database", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ServerWithoutAPassword_IsReportedAsOpenToAnyone()
    {
        SetVariables();
        using var server = new FakePostgres(Answer) { NeedsPassword = false };
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port, passwordVariable: string.Empty));

        var scan = await engine.RunScanAsync();

        Assert.True(scan.Assets.Single(static a => a.Name == "public.staff").AnonymousReachable);
    }

    [Fact]
    public async Task ConnectionTest_SaysWhatIsWrong()
    {
        SetVariables();
        SetVariables("wrong");
        using var server = new FakePostgres(Answer);
        async Task<ConnectorTestResult> TestAsync(CreateSourceRequest source) =>
            await new PostgreSqlConnector().TestConnectionAsync(new ConnectorContext(new DataSourceConfig("s", source.Name, source.ConnectorType, true, source.Settings, string.Empty, string.Empty)));

        var good = await TestAsync(Source(server.Port));
        Assert.True(good.Ok, good.Message);
        Assert.Equal("Connected to PostgreSQL at 127.0.0.1. Riffle only reads.", good.Message);
        Assert.Equal("127.0.0.1 did not accept the sign-in. Check the user name and password.", (await TestAsync(Source(server.Port, passwordVariable: "RIFFLE_TEST_PG_WRONG"))).Message);
        Assert.Equal("The environment variable RIFFLE_NOT_SET is not set on Riffle's server.", (await TestAsync(Source(server.Port, passwordVariable: "RIFFLE_NOT_SET"))).Message);
    }

    [Fact]
    public async Task PasswordIsNeverSentOverANetworkWithoutEncryption()
    {
        SetVariables();
        using var server = new FakePostgres(Answer);
        var elsewhere = new DatabaseAddress("localhost", server.Port, "hr", IsThisComputer: false);

        var problem = await Assert.ThrowsAsync<InvalidOperationException>(() => PostgreSqlConnector.OpenAsync(Source(server.Port).Settings, elsewhere, "hr", default));

        Assert.Equal("localhost does not offer an encrypted connection, so Riffle did not sign in.", problem.Message);
        Assert.Empty(server.Passwords);
    }

    [Theory]
    [InlineData("", "The server address is missing. Add it to the source.")]
    [InlineData("https://db.example.gov.au/", "The server address must look like postgresql://db.example.gov.au:5432/")]
    [InlineData("postgresql://riffle:secret@db.example.gov.au/", "The server address must not hold a user name or password. Put them in environment variables.")]
    [InlineData("postgresql://db.example.gov.au/hr?sslmode=disable", "The server address must not hold settings after a question mark. It should look like postgresql://db.example.gov.au:5432/")]
    [InlineData("postgresql://169.254.169.254/", "169.254.169.254 is a cloud metadata address, which Riffle does not read.")]
    public void Address_ThatIsNotADatabaseServerIsRefused(string address, string why) =>
        Assert.Equal(why, Assert.Throws<ArgumentException>(() => DatabaseAddress.Parse(address, 5432, "postgresql", "postgres")).Message);

    [Fact]
    public void Address_IsReadWithItsDatabase()
    {
        Assert.Equal(new DatabaseAddress("db.example.gov.au", 5432, null, false), DatabaseAddress.Parse("postgres://db.example.gov.au", 5432, "postgresql", "postgres"));
        Assert.Equal(new DatabaseAddress("localhost", 6000, "pay roll", true), DatabaseAddress.Parse(" postgresql://localhost:6000/pay%20roll ", 5432, "postgresql"));
        Assert.Equal("::1", DatabaseAddress.Parse("postgresql://[::1]:6000/", 5432, "postgresql").Host);
    }
}
