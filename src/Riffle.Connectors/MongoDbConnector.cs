using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads the collections of a MongoDB server, and who can read them. This works with MongoDB Atlas as well, by the
/// address of one of its servers. The connection is encrypted and checks the server's certificate, unless the server
/// is on this computer. Riffle sends only commands that read, and asks a copy of the data where there is one.
/// </summary>
public sealed class MongoDbConnector : IDataConnector
{
    private const int DefaultPort = 27017;
    private const int LongestAnswer = 110_000;
    private static readonly string[] Own = ["admin", "local", "config"];

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["mongo:portal:applications"] = "{\"_id\":\"665f1c2e9b1e8a0012345678\",\"applicant\":{\"name\":\"Robin Example\",\"medicare_number\":\"2428 77910 1\"},\"order_no\":865414088}\n",
        ["mongo:portal:postcodes"] = "{\"_id\":1,\"postcode\":\"2600\",\"suburb\":\"Barton\"}\n",
    };

    public string ConnectorType => ConnectorTypes.MongoDb;

    public async Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode)) return ConnectionTest.Sample();
        try
        {
            var server = Address(context.Source.Settings);
            await using var connection = await OpenAsync(context.Source.Settings, server, cancellationToken);
            await AskAsync(connection, server, server.Database ?? "admin", server.Database is null ? new Bson().Add("listDatabases", 1).Add("nameOnly", true) : new Bson().Add("listCollections", 1).Add("nameOnly", true), cancellationToken);
            return ConnectionTest.Connected($"MongoDB at {server.Host}", HasAccount(context.Source.Settings) ? DatabaseServer.Account(context.Source.Settings).User : null, noSignIn: !HasAccount(context.Source.Settings));
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            return ConnectionTest.NotConnected(ex.Message);
        }
    }

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        var settings = context.Source.Settings;
        if (SourceModes.IsSample(settings.Mode)) return BuildFixtureInventory(context.Source);

        var server = Address(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static _ => throw new NotSupportedException());
        var found = new LiveInventory(context, api, "collections");
        await using var connection = await OpenAsync(settings, server, cancellationToken);
        var isOpen = !HasAccount(settings) || await AnyoneCanReadAsync(server, cancellationToken);
        var rules = isOpen ? null : await ReadRulesAsync(connection, server, found, api, cancellationToken);

        var databases = server.Database is { } only
            ? [only]
            : (await AskAsync(connection, server, "admin", new Bson().Add("listDatabases", 1).Add("nameOnly", true), cancellationToken)).Array("databases")
                .Select(static d => d.Text("name") ?? string.Empty).Where(d => d.Length > 0 && !Own.Contains(d) && DatabaseServer.IsWanted(settings, d)).Order(StringComparer.Ordinal).ToList();
        foreach (var database in databases)
        {
            if (found.IsFull()) break;
            var id = $"mongodb:{server.Authority}:{database}";
            var everything = new List<AccessGrant>();
            if (isOpen) everything.Add(found.Grant(LiveInventory.Anyone, "mongodb-no-sign-in", id));
            if (rules?.ReadsAll is { } readers) everything.Add(found.Grant(readers, "mongodb-read-all", id));
            var repository = found.Repository(
                id, $"MongoDB: {database}", $"mongodb://{server.Authority}/{database}", "mongodb-database", everything, encrypted: false, unverified: ["encryption"],
                publicReason: isOpen ? "MongoDB answers anyone who can reach it, without signing in" : null, tags: new() { ["host"] = server.Host });

            List<JsonElement> collections;
            try
            {
                collections = [];
                var list = new Bson().Add("listCollections", 1).Add("authorizedCollections", true).Add("nameOnly", true);
                await foreach (var item in DocumentsAsync(connection, server, database, list, cancellationToken)) collections.Add(Json(item));
            }
            catch (InvalidOperationException ex) when (databases.Count > 1)
            {
                api.Missed(CoverageScopes.Inventory, $"The database {database} could not be listed: {ex.Message}");
                continue;
            }

            var names = collections.Select(static c => (Name: c.Text("name") ?? string.Empty, Kind: c.Text("type"))).Where(static c => c.Name.Length > 0 && !c.Name.StartsWith("system.", StringComparison.Ordinal)).OrderBy(static c => c.Name, StringComparer.Ordinal).ToList();
            foreach (var (name, kind) in names)
            {
                if (found.IsFull()) break;
                if (!DatabaseServer.IsWanted(settings, database, name)) continue;

                // MongoDB splits a file into pieces and keeps them in a collection of their own.
                var bucket = name.EndsWith(".chunks", StringComparison.Ordinal) && names.Exists(n => n.Name == $"{name[..^7]}.files") ? name[..^7] : null;
                var target = $"{id}:{name}";
                var metadata = new Dictionary<string, string> { ["database"] = database, ["table"] = name };
                if (bucket is not null)
                {
                    metadata["bucket"] = bucket;
                }
                else if (kind != "view" && await CountAsync(connection, server, database, name, cancellationToken) is { } held)
                {
                    metadata[DiscoveredAsset.RowsHeldKey] = $"{held}";
                }

                List<AccessGrant> grants = isOpen ? []
                    : rules is null ? [found.Grant(new PrincipalRecord($"mongodb:{server.Authority}:permitted", "Users who MongoDB lets read this collection", "group"), "mongodb-permission", target)]
                    : [.. rules.Given.Where(g => g.Covers(database, name)).Select(static g => g.User).Distinct(StringComparer.Ordinal).Select(u => found.Grant(rules.Of(u), "mongodb-grant", target))];
                found.Item(
                    repository, target, bucket is null ? $"{database}.{name}" : $"{database}.{bucket} (files)", $"/{database}/{name}", $"mongodb://{server.Authority}/{database}/{name}",
                    bucket is null ? DiscoveredAsset.RowsType : "application/zip", grants, metadata);
            }
        }

        return found.Build();
    }

    /// <summary>How many documents a collection holds, which MongoDB keeps count of. Null when Riffle may not ask.</summary>
    private static async Task<long?> CountAsync(MongoConnection connection, DatabaseAddress server, string database, string collection, CancellationToken cancellationToken)
    {
        try
        {
            return (await AskAsync(connection, server, database, new Bson().Add("count", collection), cancellationToken)).Whole("n");
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    // ─── People ──────────────────────────────────────────────────────────────

    /// <summary>MongoDB is installed without a sign-in, and asks for one only once it is told to. So Riffle also tries the door.</summary>
    private static async Task<bool> AnyoneCanReadAsync(DatabaseAddress server, CancellationToken cancellationToken)
    {
        try
        {
            await using var visitor = await MongoConnection.OpenAsync(server.Host, server.Port, server.IsThisComputer, cancellationToken);
            await visitor.AskAsync("admin", new Bson().Add("listDatabases", 1).Add("nameOnly", true).Add("filter", new Bson().Add("name", "admin")), cancellationToken);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }

    /// <param name="Database">Null for every database.</param>
    /// <param name="Collection">Null for every collection.</param>
    private sealed record Rule(string User, string? Database, string? Collection)
    {
        public bool Covers(string database, string collection) => (Database is null || Database == database) && (Collection is null || Collection == collection);
    }

    private sealed record Rules(string Server, List<Rule> Given, PrincipalRecord? ReadsAll)
    {
        public PrincipalRecord Of(string user) => Named(Server, user);

        public static PrincipalRecord Named(string server, string user) => new($"mongodb:{server}:{user}", $"{user[(user.IndexOf('.', StringComparison.Ordinal) + 1)..]} (MongoDB user)", "user");
    }

    /// <summary>Null when Riffle's account may not see who has access, which is then recorded.</summary>
    private static async Task<Rules?> ReadRulesAsync(MongoConnection connection, DatabaseAddress server, LiveInventory found, PagedApi api, CancellationToken cancellationToken)
    {
        List<JsonElement> users, roles = [];
        try
        {
            users = [.. (await AskAsync(connection, server, "admin", new Bson().Add("usersInfo", new Bson().Add("forAllDBs", true)), cancellationToken)).Array("users")];

            // MongoDB says what a role may do, its own roles and yours alike, with whatever each takes from others worked out.
            foreach (var some in users.SelectMany(static u => u.Array("roles")).Select(static r => (Name: r.Text("role") ?? string.Empty, Database: r.Text("db") ?? string.Empty)).Distinct().Chunk(200))
            {
                var asked = new Bson().Add("rolesInfo", [.. some.Select(static r => new Bson().Add("role", r.Name).Add("db", r.Database))]).Add("showPrivileges", true);
                roles.AddRange((await AskAsync(connection, server, "admin", asked, cancellationToken)).Array("roles"));
            }
        }
        catch (InvalidOperationException)
        {
            api.Missed(CoverageScopes.Identity, "Riffle's account may not see who else has access to MongoDB. Give it a role with viewUser on the cluster and viewRole on every database");
            return null;
        }

        var allowed = roles.ToDictionary(
            static r => $"{r.Text("db")}.{r.Text("role")}",
            static r => r.Array("inheritedPrivileges").Where(static p => p.Array("actions").Any(static a => a.GetString() is "find" or "anyAction"))
                .Select(static p => p.Object("resource")).OfType<JsonElement>().Where(static r => r.Has("db") || r.Has("anyResource"))
                .Select(static r => (Database: r.Text("db") is { Length: > 0 } db ? db : null, Collection: r.Text("collection") is { Length: > 0 } name ? name : null)).ToList(),
            StringComparer.Ordinal);

        var given = new List<Rule>();
        foreach (var user in users)
        {
            if (user.Text("_id") is not { } id) continue;
            foreach (var role in user.Array("roles"))
            {
                if (allowed.TryGetValue($"{role.Text("db")}.{role.Text("role")}", out var privileges)) given.AddRange(privileges.Select(p => new Rule(id, p.Database, p.Collection)));
            }
        }

        // Those who can read everything are named once for each database, and not for each collection.
        var all = given.Where(static g => g is { Database: null, Collection: null }).Select(static g => g.User).Distinct(StringComparer.Ordinal).ToList();
        given.RemoveAll(g => all.Contains(g.User));
        return new Rules(
            server.Authority, given,
            all.Count == 0 ? null : new PrincipalRecord($"mongodb:{server.Authority}:read-all", "Accounts that can read every database", "group", MemberIds: [.. all.Select(u => found.Know(Rules.Named(server.Authority, u)).Id)]));
    }

    // ─── Documents ───────────────────────────────────────────────────────────

    public async Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is not { } known) return [];
        if (known.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), maxBytes);
        if (!known.TryGetValue("database", out var database) || !known.TryGetValue("table", out var collection)) return [];

        var server = Address(context.Source.Settings);
        await using var connection = await OpenAsync(context.Source.Settings, server, cancellationToken);
        if (known.TryGetValue("bucket", out var bucket)) return await StoredFiles.PackAsync(asset, FilesAsync(connection, server, database, bucket, cancellationToken));

        var wanted = DatabaseServer.RowsToRead(context.Source.Settings);
        var isLarge = long.TryParse(known.GetValueOrDefault(DiscoveredAsset.RowsHeldKey), out var held) && held > wanted;
        Bson Find(int limit) => new Bson().Add("find", collection).Add("limit", limit).Add("batchSize", Math.Min(limit, 50)).Add("maxTimeMS", LongestAnswer);

        // The first documents of a large collection are its oldest, and can be tests. So half of what is read are its newest.
        Bson[] questions = isLarge
            ? [Find(wanted - (wanted / 2)).Add("sort", new Bson().Add("_id", 1)), Find(wanted / 2).Add("sort", new Bson().Add("_id", -1))]
            : [Find(wanted + 1)];
        var sample = new RowSample(asset, wanted, maxBytes);
        foreach (var question in questions)
        {
            // Each half of a large collection gets half of the room.
            var room = sample.Count == 0 && questions.Length > 1 ? maxBytes / 2 : maxBytes;
            var used = 0;
            await foreach (var document in DocumentsAsync(connection, server, database, question, cancellationToken))
            {
                var line = Encoding.UTF8.GetString(BsonReader.ToJson(document.Span, isAnswer: false, out var isCut));
                sample.Add(line, isCut);
                used += line.Length;
                if (sample.IsFull || used >= room) break;
            }
        }

        return sample.Finish(isPart: isLarge);
    }

    /// <summary>The files of a bucket, each put together from its pieces.</summary>
    private static async IAsyncEnumerable<(string Name, byte[] File)> FilesAsync(
        MongoConnection connection, DatabaseAddress server, string database, string bucket, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var files = new List<ReadOnlyMemory<byte>>();
        await foreach (var file in DocumentsAsync(connection, server, database, new Bson().Add("find", $"{bucket}.files").Add("limit", StoredFiles.ToAskFor).Add("maxTimeMS", LongestAnswer), cancellationToken)) files.Add(file);
        foreach (var file in files)
        {
            if (BsonReader.Find(file, "_id") is not { } id) continue;
            var length = BsonReader.Whole(BsonReader.Find(file, "length")) ?? 0;
            using var joined = new MemoryStream();
            if (length <= StoredFiles.BytesToAskFor)
            {
                var pieces = new Bson().Add("find", $"{bucket}.chunks").Add("filter", new Bson().Add("files_id", id)).Add("sort", new Bson().Add("n", 1)).Add("maxTimeMS", LongestAnswer);
                await foreach (var piece in DocumentsAsync(connection, server, database, pieces, cancellationToken))
                {
                    if (BsonReader.Bytes(BsonReader.Find(piece, "data")) is { } data) joined.Write(data.Span);
                    if (joined.Length > StoredFiles.BytesToAskFor) break;
                }
            }

            // A file that is too long is not fetched, and is handed over as one that cannot be read.
            yield return (BsonReader.Text(BsonReader.Find(file, "filename")) ?? string.Empty, length > StoredFiles.BytesToAskFor ? new byte[StoredFiles.BytesToAskFor] : joined.ToArray());
        }
    }

    // ─── The connection ──────────────────────────────────────────────────────

    private static DatabaseAddress Address(SourceSettings settings)
    {
        if (settings.EndpointUrl?.Trim().StartsWith("mongodb+srv://", StringComparison.OrdinalIgnoreCase) == true)
        {
            throw new ArgumentException("Give the address of one server, such as mongodb://cluster0-shard-00-00.example.mongodb.net:27017/. Riffle cannot look one up from an address that starts with mongodb+srv.");
        }

        return DatabaseAddress.Parse(settings.EndpointUrl, DefaultPort, "mongodb");
    }

    private static bool HasAccount(SourceSettings settings) => !string.IsNullOrWhiteSpace(settings.UsernameEnvVar);

    private static async Task<MongoConnection> OpenAsync(SourceSettings settings, DatabaseAddress server, CancellationToken cancellationToken)
    {
        var (user, password) = HasAccount(settings) ? DatabaseServer.Account(settings) : (string.Empty, null);
        for (var tries = 0; ; tries++)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            MongoConnection? connection = null;
            try
            {
                connection = await MongoConnection.OpenAsync(server.Host, server.Port, server.IsThisComputer, limit.Token);
                if (user.Length > 0) await SignInAsync(connection, user, password ?? string.Empty, server.Database, limit.Token);
                return connection;
            }
            catch (Exception ex) when (tries < DatabaseServer.Waits.Length && ex is System.Net.Sockets.SocketException && !cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(DatabaseServer.Waits[tries], cancellationToken);
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                if (connection is not null) await connection.DisposeAsync();
                throw Explain(ex, server.Host, hasAccount: true);
            }
        }
    }

    /// <summary>Accounts are kept in the database "admin", unless they were made in the one that they are for.</summary>
    private static async Task SignInAsync(MongoConnection connection, string user, string password, string? database, CancellationToken cancellationToken)
    {
        try
        {
            await connection.SignInAsync(user, password, "admin", cancellationToken);
        }
        catch (MongoException ex) when (ex.Number == NotSignedIn && database is not null)
        {
            await connection.SignInAsync(user, password, database, cancellationToken);
        }
    }

    private static JsonElement Json(ReadOnlyMemory<byte> document)
    {
        using var json = JsonDocument.Parse(BsonReader.ToJson(document.Span, isAnswer: true, out _));
        return json.RootElement.Clone();
    }

    private static async Task<JsonElement> AskAsync(MongoConnection connection, DatabaseAddress server, string database, Bson command, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromMinutes(2));
        try
        {
            return await connection.AskAsync(database, command, limit.Token);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw Explain(ex, server.Host, connection.IsSignedIn);
        }
    }

    private static async IAsyncEnumerable<ReadOnlyMemory<byte>> DocumentsAsync(
        MongoConnection connection, DatabaseAddress server, string database, Bson command, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromMinutes(2));
        await using var documents = connection.DocumentsAsync(database, command, limit.Token).GetAsyncEnumerator(limit.Token);
        while (true)
        {
            try
            {
                if (!await documents.MoveNextAsync()) yield break;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested && ex is not OutOfMemoryException)
            {
                throw Explain(ex, server.Host, connection.IsSignedIn);
            }

            yield return documents.Current;
        }
    }

    private const int NotSignedIn = 18;

    /// <summary>Says in plain words what went wrong, and never repeats what the server said about a value.</summary>
    private static InvalidOperationException Explain(Exception problem, string where, bool hasAccount) => new(
        problem switch
        {
            MongoException { Number: NotSignedIn } => DatabaseServer.WrongPassword(where),
            MongoException { Number: 13 } when !hasAccount => $"{where} asks for a sign-in. Make an account for Riffle, and give its user name and password.",
            MongoException { Number: 13 or 8000 } => "Riffle's account is not allowed to read it. Give it the role read on the database.",
            MongoException { Number: 50 } => "It took too long to answer, so Riffle stopped waiting.",
            MongoException or InvalidOperationException => problem.Message,
            OperationCanceledException => $"{where} did not answer in time.",
            _ when DatabaseServer.WhyNotReached(problem, where) is { } reason => reason,
            InvalidDataException or JsonException => $"{where} gave an answer that Riffle does not understand. Check that the address is the one for MongoDB.",
            _ => $"The connection to {where} was lost. If the server needs an encrypted connection, or does not offer one, this is how it says so.",
        },
        problem);

    // ─── Sample data ─────────────────────────────────────────────────────────

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string server = "mongo01.internal.example.gov.au:27017";
        var id = $"mongodb:{source.Id}:portal";
        var anyone = LiveInventory.Anyone;
        AccessGrant Grant(string target) => new($"mongodb-no-sign-in:{target}", anyone.Id, anyone.DisplayName, anyone.Type, "read", "mongodb-no-sign-in", target, $"{anyone.DisplayName} can read it", External: true, Anonymous: true, LinkScope: "anonymous");
        DiscoveredAsset Collection(string name) => new(
            $"{id}:{name}", $"mongodb://{server}/portal/{name}", source.Id, ConnectorTypes.MongoDb, id, "MongoDB: portal", $"portal.{name}", $"/portal/{name}", DiscoveredAsset.RowsType,
            FixturePayloads.Utf8(FixtureContentMap[$"mongo:portal:{name}"]).Length, now, [], Encrypted: true, Metadata: new() { ["fixtureKey"] = $"mongo:portal:{name}" });
        return new ConnectorInventory(
            ConnectorTypes.MongoDb, source.Id, "fixture", now, [anyone],
            [new RepositoryRecord(id, source.Id, ConnectorTypes.MongoDb, "MongoDB: portal", $"mongodb://{server}/portal", "mongodb-database", true, true, true, new() { ["host"] = "mongo01.internal.example.gov.au" }, [Grant(id)], Region: source.Settings.Region ?? "ap-southeast-2", PublicAccessReason: "MongoDB answers anyone who can reach it, without signing in")],
            [Collection("applications"), Collection("postcodes")],
            []);
    }
}
