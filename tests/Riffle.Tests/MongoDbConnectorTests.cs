using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>
/// The MongoDB connector and the protocol under it, against a small server that speaks the same protocol. The questions
/// were also checked by hand against MongoDB 8, which is what decides whether they mean what they should.
/// </summary>
public sealed class MongoDbConnectorTests
{
    private const string Password = "made-up,password=1";

    /// <summary>Answers commands with the documents that the test gives, and writes down what it was asked.</summary>
    private sealed class FakeMongo : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Func<string, JsonElement, Bson[]?> _answer;

        public ConcurrentQueue<string> Asked { get; } = new();

        public bool NeedsSignIn { get; init; } = true;

        /// <summary>Servers before version 4 only know SCRAM-SHA-1.</summary>
        public bool IsOld { get; init; }

        /// <summary>A server that does not know the password, and hopes that nobody checks.</summary>
        public bool IsImpostor { get; init; }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <param name="answer">Given the database and the command, the documents of the answer, or null for a refusal.</param>
        public FakeMongo(Func<string, JsonElement, Bson[]?> answer)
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
            var isIn = !NeedsSignIn;
            var said = string.Empty;
            byte[] proof = [];
            var hash = IsOld ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256;
            Queue<Bson> left = new();
            try
            {
                while (true)
                {
                    var header = new byte[21];
                    await stream.ReadExactlyAsync(header);
                    var body = new byte[BinaryPrimitives.ReadInt32LittleEndian(header) - 21];
                    await stream.ReadExactlyAsync(body);
                    using var json = JsonDocument.Parse(BsonReader.ToJson(body, isAnswer: true, out var _));
                    var command = json.RootElement;
                    var (name, database) = (command.EnumerateObject().First().Name, command.GetProperty("$db").GetString()!);
                    async Task ReplyAsync(Bson reply)
                    {
                        var bytes = reply.ToArray();
                        await stream.WriteAsync((byte[])[.. BitConverter.GetBytes(21 + bytes.Length), .. new byte[8], .. BitConverter.GetBytes(2013), .. new byte[5], .. bytes]);
                    }

                    Task RefuseAsync(int code) => ReplyAsync(new Bson().Add("ok", 0).Add("errmsg", "not allowed for 123 456 782").Add("code", code));
                    string Payload() => Encoding.UTF8.GetString(command.GetProperty("payload").GetBytesFromBase64());
                    switch (name)
                    {
                        case "hello":
                            await ReplyAsync(IsOld ? new Bson().Add("ok", 1) .Add("saslSupportedMechs", (0x04, new Bson().Add("0", "SCRAM-SHA-1").ToArray())) : new Bson().Add("ok", 1));
                            break;
                        case "saslStart":
                            var first = Payload()[3..];
                            said = $"{first},{first[(first.IndexOf(",r=", StringComparison.Ordinal) + 1)..]}SERVER,s={Convert.ToBase64String(new byte[16])},i=4096";
                            await ReplyAsync(new Bson().Add("ok", 1).Add("conversationId", 7).Add("done", false).Add("payload", Encoding.UTF8.GetBytes(said[(first.Length + 1)..])));
                            break;
                        case "saslContinue":
                            var last = Payload();
                            var all = Encoding.UTF8.GetBytes($"{said},{last[..last.IndexOf(",p=", StringComparison.Ordinal)]}");
                            var known = IsOld ? Convert.ToHexStringLower(MD5.HashData(Encoding.UTF8.GetBytes($"riffle:mongo:{Password}"))) : Password;
                            var salted = Rfc2898DeriveBytes.Pbkdf2(known, new byte[16], 4096, hash, IsOld ? 20 : 32);
                            var key = CryptographicOperations.HmacData(hash, salted, "Client Key"u8);
                            var signature = CryptographicOperations.HmacData(hash, CryptographicOperations.HashData(hash, key), all);
                            proof = [.. key.Select((b, i) => (byte)(b ^ signature[i]))];
                            if (!IsImpostor && last[(last.IndexOf(",p=", StringComparison.Ordinal) + 3)..] != Convert.ToBase64String(proof))
                            {
                                await RefuseAsync(18);
                                break;
                            }

                            isIn = true;
                            var mine = IsImpostor ? new byte[32] : CryptographicOperations.HmacData(hash, CryptographicOperations.HmacData(hash, salted, "Server Key"u8), all);
                            await ReplyAsync(new Bson().Add("ok", 1).Add("conversationId", 7).Add("done", true).Add("payload", Encoding.UTF8.GetBytes($"v={Convert.ToBase64String(mine)}")));
                            break;
                        case "getMore":
                            var next = left.Dequeue();
                            await ReplyAsync(new Bson().Add("cursor", new Bson().Add("nextBatch", (0x04, new Bson().Add("0", next).ToArray())).Add("id", left.Count == 0 ? 0L : 99L).Add("ns", $"{database}.x")).Add("ok", 1));
                            break;
                        default:
                            Asked.Enqueue($"{database}: {command.GetRawText()}");
                            if (!isIn || _answer(database, command) is not { } documents)
                            {
                                await RefuseAsync(13);
                                break;
                            }

                            if (name is not ("find" or "listCollections"))
                            {
                                await ReplyAsync(documents[0].Add("ok", 1));
                                break;
                            }

                            // One document comes with the answer, and each of the rest has to be asked for.
                            left = new Queue<Bson>(documents.Skip(1));
                            var batch = new Bson();
                            if (documents.Length > 0) batch.Add("0", documents[0]);
                            await ReplyAsync(new Bson().Add("cursor", new Bson().Add("firstBatch", (0x04, batch.ToArray())).Add("id", left.Count == 0 ? 0L : 99L).Add("ns", $"{database}.x")).Add("ok", 1));
                            break;
                    }
                }
            }
            catch (IOException)
            {
                // The other side has gone.
            }
        }
    }

    private static (byte, ReadOnlyMemory<byte>) List(params Bson[] items)
    {
        var list = new Bson();
        for (var i = 0; i < items.Length; i++) list.Add($"{i}", items[i]);
        return (0x04, list.ToArray());
    }

    private static Bson Role(string role, string database) => new Bson().Add("role", role).Add("db", database);

    private static Bson[]? Answer(string database, JsonElement command)
    {
        string Collection(string name) => command.GetProperty(name).GetString()!;
        switch (command.EnumerateObject().First().Name)
        {
            case "listDatabases": return [new Bson().Add("databases", List(new Bson().Add("name", "admin"), new Bson().Add("name", "portal"), new Bson().Add("name", "web")))];
            case "listCollections" when database == "portal":
                return [.. new[] { "people", "fs.files", "fs.chunks", "locked", "system.views", "empty" }.Select(static n => new Bson().Add("name", n).Add("type", "collection")), new Bson().Add("name", "seen").Add("type", "view")];
            case "listCollections": return [new Bson().Add("name", "pages").Add("type", "collection")];
            case "count": return [new Bson().Add("n", Collection("count") == "people" ? 5_000 : 1)];
            case "usersInfo":
                return
                [
                    new Bson().Add("users", List(
                        new Bson().Add("_id", "admin.root").Add("roles", List(Role("root", "admin"))),
                        new Bson().Add("_id", "portal.app").Add("roles", List(Role("readWrite", "portal"))),
                        new Bson().Add("_id", "admin.casey").Add("roles", List(Role("peopleOnly", "admin"))),
                        new Bson().Add("_id", "admin.backupless").Add("roles", List(Role("dbAdmin", "portal"))))),
                ];
            case "rolesInfo":
                // A real server only says what named roles may do, and refuses to do so for every database at once.
                if (command.GetProperty("rolesInfo").ValueKind != JsonValueKind.Array) return null;
                static Bson Privilege(string database, string collection, string action) =>
                    new Bson().Add("resource", new Bson().Add("db", database).Add("collection", collection)).Add("actions", (0x04, new Bson().Add("0", action).ToArray()));
                return
                [
                    new Bson().Add("roles", [.. command.GetProperty("rolesInfo").EnumerateArray().Select(static r => r.GetProperty("role").GetString()!).Select(static name =>
                        Role(name, name is "root" or "peopleOnly" ? "admin" : "portal").Add("inheritedPrivileges", name switch
                        {
                            "root" => [Privilege(string.Empty, string.Empty, "find"), Privilege(string.Empty, "system.js", "find")],
                            "readWrite" => [Privilege("portal", string.Empty, "find")],
                            "peopleOnly" => [Privilege("portal", "people", "find"), Privilege("portal", "locked", "insert")],
                            _ => (Bson[])[Privilege("portal", string.Empty, "collMod")],
                        }))]),
                ];
            case "find" when Collection("find") == "locked": return null;
            case "find" when Collection("find") == "empty": return [];
            case "find" when Collection("find") == "fs.files": return [new Bson().Add("_id", (0x07, new byte[12])).Add("length", 27L).Add("filename", "form.txt"), new Bson().Add("_id", 2).Add("length", 900_000_000L)];
            case "find" when Collection("find") == "fs.chunks": return [new Bson().Add("n", 0).Add("data", "Tax file number: "u8.ToArray()), new Bson().Add("n", 1).Add("data", "123 456 782"u8.ToArray())];
            case "find":
                var isNewest = command.TryGetProperty("sort", out var sort) && sort.GetProperty("_id").GetInt32() == -1;
                return [.. Enumerable.Range(0, 3).Select(i => new Bson().Add("_id", i).Add("person", new Bson().Add("tax_file_number", isNewest && i == 1 ? "865 414 088" : "none")).Add("order_no", 123456782L).Add("photo", new byte[] { 0xFF, 0xD8, 0xFF }))];
            default: return null;
        }
    }

    private static CreateSourceRequest Source(int port, string path = "", string? userVariable = "RIFFLE_TEST_MONGO_USER", string passwordVariable = "RIFFLE_TEST_MONGO_PASSWORD") =>
        new("Records", ConnectorTypes.MongoDb, true, new SourceSettings(Mode: "live", EndpointUrl: $"mongodb://127.0.0.1:{port}/{path}", UsernameEnvVar: userVariable, MaxSampleRows: 200, DelegatedTokenEnvVar: userVariable is null ? null : passwordVariable));

    private static void SetVariables()
    {
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MONGO_USER", "riffle");
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MONGO_PASSWORD", Password);
        Environment.SetEnvironmentVariable("RIFFLE_TEST_MONGO_WRONG", "wrong");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryCollection_IsReadWithWhoCanReachIt(bool isOld)
    {
        SetVariables();
        using var server = new FakeMongo(Answer) { IsOld = isOld };
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port));

        var scan = await engine.RunScanAsync();

        ScannedAssetRecord Item(string name) => scan.Assets.Single(a => a.Name == name);
        Assert.Equal(["portal.empty", "portal.fs (files)", "portal.fs.files", "portal.locked", "portal.people", "portal.seen", "web.pages"], scan.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        var people = Item("portal.people");
        Assert.Equal((1, 6L, 5_000L, InspectionStatuses.PartlyInspected), (people.Classification.CountsByRule[ClassifierRuleIds.AuTfn], people.RowsRead, people.RowsHeld, people.InspectionStatus));
        Assert.Equal((1, "form.txt"), (Item("portal.fs (files)").Classification.CountsByRule[ClassifierRuleIds.AuTfn], Assert.Single(Item("portal.fs (files)").Classification.FoundIn!).Name));
        Assert.Equal((InspectionStatuses.Unreadable, null), (Item("portal.locked").InspectionStatus, Item("portal.empty").InspectionStatus));
        Assert.DoesNotContain(scan.Scan.Warnings, static w => w.Contains("123 456 782", StringComparison.Ordinal));

        string[] Reach(string name) => [.. scan.Findings.Single(f => f.AssetName == name).ReachablePrincipals.Select(static p => p.DisplayName).Order(StringComparer.Ordinal)];
        Assert.Equal(["Accounts that can read every database", "app (MongoDB user)", "casey (MongoDB user)", "root (MongoDB user)"], Reach("portal.people"));
        Assert.Equal(["Accounts that can read every database", "app (MongoDB user)", "root (MongoDB user)"], Reach("portal.fs (files)"));
        Assert.False(people.AnonymousReachable);

        string[] reads = ["listDatabases", "listCollections", "count", "find", "usersInfo", "rolesInfo"];
        Assert.All(server.Asked, q => Assert.Contains(JsonDocument.Parse(q[(q.IndexOf(": ", StringComparison.Ordinal) + 2)..]).RootElement.EnumerateObject().First().Name, reads));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ServerThatAsksForNoSignIn_IsOpenToAnyone(bool hasAccount)
    {
        SetVariables();
        using var server = new FakeMongo(Answer) { NeedsSignIn = false };
        var engine = new RiffleEngine(new InMemoryRiffleStore());
        engine.CreateSource(Source(server.Port, userVariable: hasAccount ? "RIFFLE_TEST_MONGO_USER" : null));

        var scan = await engine.RunScanAsync();

        Assert.True(scan.Assets.Single(static a => a.Name == "portal.people").AnonymousReachable);
        Assert.StartsWith("Tax file number that anyone can read", scan.Findings.Single(static f => f.AssetName == "portal.people").Title, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConnectionTest_SaysWhatIsWrong()
    {
        SetVariables();
        using var server = new FakeMongo(Answer);
        using var impostor = new FakeMongo(Answer) { IsImpostor = true };
        static async Task<string> TestAsync(CreateSourceRequest source) =>
            (await new MongoDbConnector().TestConnectionAsync(new ConnectorContext(new DataSourceConfig("s", source.Name, source.ConnectorType, true, source.Settings, string.Empty, string.Empty)))).Message;

        Assert.Equal("Connected to MongoDB at 127.0.0.1. Riffle only reads.", await TestAsync(Source(server.Port)));
        Assert.Equal("127.0.0.1 did not accept the sign-in. Check the user name and password.", await TestAsync(Source(server.Port, passwordVariable: "RIFFLE_TEST_MONGO_WRONG")));
        Assert.Equal("127.0.0.1 asks for a sign-in. Make an account for Riffle, and give its user name and password.", await TestAsync(Source(server.Port, userVariable: null)));
        Assert.Equal("127.0.0.1 gave an answer that Riffle does not understand. Check that the address is the one for MongoDB.", await TestAsync(Source(impostor.Port)));
        Assert.StartsWith("Give the address of one server", await TestAsync(new CreateSourceRequest("Atlas", ConnectorTypes.MongoDb, true, new SourceSettings(Mode: "live", EndpointUrl: "mongodb+srv://cluster0.example.net/"))), StringComparison.Ordinal);
    }

    [Fact]
    public void Document_BecomesALineOfJson()
    {
        var document = new Bson()
            .Add("text", "Zoë \"x\"").Add("whole", 42).Add("long", 4111111111111111L).Add("yes", true).Add("inner", new Bson().Add("a", 1)).Add("list", List(new Bson().Add("b", 2)))
            .Add("fraction", (0x01, BitConverter.GetBytes(4111111111111111d))).Add("small", (0x01, BitConverter.GetBytes(0.25))).Add("when", (0x09, BitConverter.GetBytes(1_751_342_700_000L)))
            .Add("id", (0x07, Convert.FromHexString("665f1c2e9b1e8a0012345678"))).Add("nothing", (0x0A, Array.Empty<byte>())).Add("words", "plain"u8.ToArray()).Add("money", (0x13, Convert.FromHexString("0F270000000000000000000000003C30")))
            .Add("photo", new byte[] { 0xFF, 0xD8, 0xFF });

        var line = Encoding.UTF8.GetString(BsonReader.ToJson(document.ToArray(), isAnswer: false, out var isCut));

        Assert.Equal(
            "{\"text\":\"Zoë \\\"x\\\"\",\"whole\":42,\"long\":4111111111111111,\"yes\":true,\"inner\":{\"a\":1},\"list\":[{\"b\":2}],\"fraction\":4111111111111111,\"small\":0.25,\"when\":\"2025-07-01T04:05:00Z\",\"id\":\"665f1c2e9b1e8a0012345678\",\"nothing\":null,\"words\":\"plain\",\"money\":\"99.99\",\"photo\":null}",
            line);
        Assert.True(isCut); // The photo was left out.
    }

    [Fact]
    public void DamagedDocument_NeverHangsOrReadsPastItsEnd()
    {
        var whole = new Bson().Add("name", "Casey").Add("inner", new Bson().Add("n", 1).Add("data", new byte[20])).Add("list", List(new Bson().Add("x", 2.0 is var _ ? 2 : 0))).ToArray();
        var random = new Random(3);
        for (var round = 0; round < 20_000; round++)
        {
            var damaged = whole.ToArray();
            for (var i = 0; i < 1 + (round % 4); i++) damaged[random.Next(damaged.Length)] = (byte)random.Next(256);
            var problem = Record.Exception(() => BsonReader.ToJson(damaged, isAnswer: false, out _));
            Assert.True(problem is null or InvalidDataException or ArgumentException, $"{problem}");
        }
    }
}
