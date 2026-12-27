using System.Runtime.CompilerServices;
using Npgsql;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads the tables and views of a PostgreSQL server, and who can read them. This works with every service that
/// speaks PostgreSQL's own language, such as Amazon RDS and Aurora, Azure Database and Cloud SQL. The connection is
/// encrypted and checks the server's certificate, unless the server is on this computer, and it is set so that the
/// server refuses every change.
/// </summary>
public sealed class PostgreSqlConnector : IDataConnector
{
    private const int DefaultPort = 5432;

    /// <summary>A larger document is left out, because part of one makes no sense.</summary>
    private const int LargestDocument = 256 * 1024;

    /// <summary>A table with this many times more rows than Riffle reads is read here and there, and not from its start.</summary>
    private const int WorthSpreading = 4;

    /// <summary>Ordinary tables, ones split into parts, views, stored views, and tables that are kept on another server.</summary>
    private const string Tables = "c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'";

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["pg:hr:staff"] = "{\"id\":1,\"full_name\":\"Casey Example\",\"tax_file_number\":\"123 456 782\",\"order_no\":\"865414088\",\"email\":\"casey@example.gov.au\"}\n",
        ["pg:hr:offices"] = "{\"code\":\"CBR-02\",\"city\":\"Canberra\",\"state\":\"ACT\"}\n",
    };

    public string ConnectorType => ConnectorTypes.PostgreSql;

    public async Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode)) return ConnectionTest.Sample();
        try
        {
            var server = Address(context.Source.Settings);
            await using var connection = await OpenAsync(context.Source.Settings, server, server.Database, cancellationToken);
            var account = (await AskAsync(connection, "SELECT current_user::text, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)::text", cancellationToken))[0];
            var result = ConnectionTest.Connected($"PostgreSQL at {server.Host}", account[0], noSignIn: !DatabaseServer.HasPassword(context.Source.Settings));
            return account[1] == "true" ? result with { Message = $"{result.Message} This account is a superuser, which Riffle does not need. Give it one that can only read." } : result;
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
        var found = new LiveInventory(context, api, "tables");
        await using var first = await OpenAsync(settings, server, server.Database, cancellationToken);
        var people = await ReadPeopleAsync(first, server, found, cancellationToken);
        var databases = server.Database is { } only
            ? [only]
            : (await AskAsync(first, "SELECT datname::text FROM pg_database WHERE datallowconn AND NOT datistemplate AND has_database_privilege(oid, 'CONNECT') ORDER BY datname", cancellationToken)).Select(static d => d[0]!).ToList();
        if (server.Database is null)
        {
            var closed = (await AskAsync(first, "SELECT datname::text FROM pg_database WHERE datallowconn AND NOT datistemplate AND NOT has_database_privilege(oid, 'CONNECT') ORDER BY datname", cancellationToken)).Select(static d => d[0]!).Where(d => DatabaseServer.IsWanted(settings, d)).ToList();
            if (closed.Count > 0) api.Missed(CoverageScopes.Inventory, $"Riffle's account may not open {(closed.Count == 1 ? "the database" : "the databases")} {string.Join(", ", closed)}");
        }

        foreach (var database in databases.Where(d => DatabaseServer.IsWanted(settings, d)))
        {
            if (found.IsFull()) break;
            try
            {
                await using var connection = await OpenAsync(settings, server, database, cancellationToken);
                await ReadDatabaseAsync(connection, server, database, settings, found, people, cancellationToken);
            }
            catch (Exception ex) when (databases.Count > 1 && ex is not OperationCanceledException)
            {
                api.Missed(CoverageScopes.Inventory, $"The database {database} could not be listed: {ex.Message}");
            }
        }

        return found.Build();
    }

    private static async Task ReadDatabaseAsync(
        NpgsqlConnection connection, DatabaseAddress server, string database, SourceSettings settings, LiveInventory found, People people, CancellationToken cancellationToken)
    {
        // A permission on a table is worth nothing without one on the schema that it is in.
        var grants = (await AskAsync(
            connection,
            $"""
            SELECT DISTINCT c.oid::text, CASE WHEN a.grantee <> 0 THEN pg_get_userbyid(a.grantee)::text END, (a.grantee = c.relowner)::text
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL (
                SELECT x.grantee, x.privilege_type FROM aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) x
                UNION SELECT x.grantee, x.privilege_type FROM pg_attribute t, aclexplode(t.attacl) x WHERE t.attrelid = c.oid AND t.attacl IS NOT NULL) a
            WHERE {Tables} AND a.privilege_type = 'SELECT'
                AND CASE WHEN a.grantee = 0 THEN has_schema_privilege('public', n.oid, 'USAGE') ELSE has_schema_privilege(a.grantee, n.oid, 'USAGE') END
            """,
            cancellationToken)).ToLookup(static g => g[0]!, static g => (Role: g[1], IsOwner: g[2] == "true"));

        var id = $"postgresql:{server.Authority}:{database}";
        var everything = new List<AccessGrant>();
        if (people.Superusers is not null) everything.Add(found.Grant(people.Superusers, "postgres-superuser", id));
        if (people.ReadsAll is not null) everything.Add(found.Grant(people.ReadsAll, "postgres-read-all", id));
        if (!DatabaseServer.HasPassword(settings)) everything.Add(found.Grant(LiveInventory.Anyone, "postgres-no-password", id));
        var repository = found.Repository(
            id, $"PostgreSQL: {database}", $"postgresql://{server.Authority}/{database}", "postgresql-database", everything, encrypted: false, unverified: ["encryption"],
            publicReason: DatabaseServer.HasPassword(settings) ? null : "PostgreSQL lets anyone who can reach it sign in as Riffle's account, because it asks for no password",
            tags: new() { ["host"] = server.Host });

        var tables = await AskAsync(
            connection,
            $"""
            SELECT c.oid::text, n.nspname::text, c.relname::text, c.relkind::text, greatest(c.reltuples, -1)::bigint::text, (greatest(c.relpages, 0)::bigint * 8192)::text, row_security_active(c.oid)::text, pg_get_userbyid(c.relowner)::text
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {Tables} ORDER BY n.nspname, c.relname
            """,
            cancellationToken);
        var fileColumns = (await AskAsync(connection, "SELECT attrelid::text, attname::text FROM pg_attribute WHERE atttypid = 'bytea'::regtype AND attnum > 0 AND NOT attisdropped ORDER BY attrelid, attnum", cancellationToken)).ToLookup(static c => c[0]!, static c => c[1]!);
        foreach (var table in tables)
        {
            if (found.IsFull()) break;
            var (oid, schema, name, kind) = (table[0]!, table[1]!, table[2]!, table[3]!);
            if (!DatabaseServer.IsWanted(settings, schema, name)) continue;

            var target = $"{id}:{schema}.{name}";
            var metadata = new Dictionary<string, string> { ["database"] = database, ["oid"] = oid, ["schema"] = schema, ["table"] = name, ["kind"] = kind };
            if (long.Parse(table[4]!, System.Globalization.CultureInfo.InvariantCulture) is >= 0 and var rows && kind is not "v" and not "f") metadata[DiscoveredAsset.RowsHeldKey] = $"{rows}";
            if (table[6] == "true") metadata["hidesRows"] = "true";
            IReadOnlyList<AccessGrant> Grants(string item) => [.. grants[oid].Select(g => found.Grant(people.Of(g.Role), g.IsOwner ? "postgres-owner" : g.Role is null ? "postgres-public" : "postgres-grant", item))];
            var listed = found.Item(
                repository, target, $"{schema}.{name}", $"/{schema}/{name}", $"postgresql://{server.Authority}/{database}/{schema}/{name}", DiscoveredAsset.RowsType, Grants(target),
                metadata, long.Parse(table[5]!, System.Globalization.CultureInfo.InvariantCulture), owner: table[7]);
            foreach (var column in fileColumns[oid]) StoredFiles.AddTo(found, repository, listed, column, Grants);
        }
    }

    // ─── People ──────────────────────────────────────────────────────────────

    /// <summary>Who can sign in to the server, and the groups that they are in.</summary>
    private sealed record People(string Server, LiveInventory Found, Dictionary<string, bool> CanSignIn, ILookup<string, string> Members, PrincipalRecord? Superusers, PrincipalRecord? ReadsAll)
    {
        /// <param name="role">The name of a role, or null for every account.</param>
        public PrincipalRecord Of(string? role)
        {
            if (role is null) return new PrincipalRecord($"postgresql:{Server}:everyone", "Every account that can open the database", "group", BroadScope: true);
            return CanSignIn.GetValueOrDefault(role)
                ? new PrincipalRecord($"postgresql:{Server}:role:{role}", $"{role} (PostgreSQL user)", "user")
                : new PrincipalRecord($"postgresql:{Server}:role:{role}", $"Users with the role {role}", "group", MemberIds: [.. SignIns(role, []).Select(name => Found.Know(Of(name)).Id)]);
        }

        /// <summary>The accounts that have a role. A role can be given to another role.</summary>
        public HashSet<string> SignIns(string role, HashSet<string> seen)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            if (!seen.Add(role)) return names;
            foreach (var member in Members[role])
            {
                if (CanSignIn.GetValueOrDefault(member)) names.Add(member);
                names.UnionWith(SignIns(member, seen));
            }

            return names;
        }
    }

    private static async Task<People> ReadPeopleAsync(NpgsqlConnection connection, DatabaseAddress server, LiveInventory found, CancellationToken cancellationToken)
    {
        var roles = await AskAsync(connection, "SELECT rolname::text, rolcanlogin::text, rolsuper::text FROM pg_roles", cancellationToken);
        var links = await AskAsync(connection, "SELECT g.rolname::text, m.rolname::text FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid JOIN pg_roles m ON m.oid = a.member", cancellationToken);
        var people = new People(server.Authority, found, roles.ToDictionary(static r => r[0]!, static r => r[1] == "true", StringComparer.Ordinal), links.ToLookup(static l => l[0]!, static l => l[1]!), null, null);

        PrincipalRecord? Group(string id, string name, IEnumerable<string> members) =>
            members.Select(m => found.Know(people.Of(m)).Id).ToList() is { Count: > 0 } held ? new PrincipalRecord($"postgresql:{server.Authority}:{id}", name, "group", MemberIds: held) : null;

        return people with
        {
            Superusers = Group("superusers", "Superusers of the server", roles.Where(static r => r[1] == "true" && r[2] == "true").Select(static r => r[0]!)),
            ReadsAll = Group("read-all", "Users with the role pg_read_all_data", people.SignIns("pg_read_all_data", [])),
        };
    }

    // ─── Rows ────────────────────────────────────────────────────────────────

    public async Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is not { } known) return [];
        if (known.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), maxBytes);
        if (!known.TryGetValue("oid", out var oid) || !known.TryGetValue("database", out var database)) return [];

        await using var connection = await OpenAsync(context.Source.Settings, Address(context.Source.Settings), database, cancellationToken);
        if (StoredFiles.ColumnOf(asset) is { } files) return await StoredFiles.PackAsync(asset, ReadFilesAsync(connection, known, files, cancellationToken));
        var columns = await AskAsync(
            connection,
            $"""
            SELECT a.attname::text, t.typname::text, (t.typlen = -1)::text, t.typcategory::text
            FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid WHERE a.attrelid = {uint.Parse(oid, System.Globalization.CultureInfo.InvariantCulture)} AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum
            """,
            cancellationToken);

        var chosen = new List<string>();
        var tooLong = new List<string>();
        foreach (var column in columns)
        {
            var (name, type, isLong) = (Quote(column[0]!), column[1]!, column[2] == "true");
            if (type == "bytea") continue; // Files, which are an item of their own.
            if (!isLong)
            {
                chosen.Add($"s.{name}");
            }
            else if (column[3] == "S")
            {
                chosen.Add($"left(s.{name}::text, {DatabaseServer.LongestValue}) AS {name}");
                tooLong.Add($"coalesce(octet_length(s.{name}::text) > {DatabaseServer.LongestValue}, false)");
            }
            else
            {
                // What a value takes on the disk is known without opening it, and can be far less than what it opens to.
                var fits = $"CASE WHEN pg_column_size(s.{name}) <= {LargestDocument} THEN octet_length(s.{name}::text) <= {LargestDocument} ELSE false END";
                chosen.Add($"CASE WHEN {fits} THEN s.{name} END AS {name}");
                tooLong.Add($"(s.{name} IS NOT NULL AND NOT {fits})");
            }
        }

        if (known.ContainsKey("hidesRows")) asset.MarkSampled();
        if (chosen.Count == 0) return "\n"u8.ToArray();

        var wanted = DatabaseServer.RowsToRead(context.Source.Settings);
        var spread = known.GetValueOrDefault("kind") is "r" or "m" or "p" && long.TryParse(known.GetValueOrDefault(DiscoveredAsset.RowsHeldKey), out var held) && held > (long)wanted * WorthSpreading
            ? $" TABLESAMPLE SYSTEM ({(150.0 * wanted / held).ToString("0.######", System.Globalization.CultureInfo.InvariantCulture)}) REPEATABLE (1)"
            : string.Empty;
        var sample = new RowSample(asset, wanted, maxBytes);
        await ReadRowsAsync(spread);

        // Few pages hold many rows each, so a small part of them can miss a table altogether.
        if (spread.Length > 0 && sample.Count < wanted / 2 && !sample.IsFull)
        {
            sample.Restart();
            await ReadRowsAsync(string.Empty);
        }

        return sample.Finish(isPart: spread.Length > 0);

        async Task ReadRowsAsync(string part)
        {
            var question = $"""
                SELECT row_to_json(x)::text, ({(tooLong.Count == 0 ? "false" : string.Join(" OR ", tooLong))})::text
                FROM (SELECT * FROM {Quote(known["schema"])}.{Quote(known["table"])}{part} LIMIT {wanted + 1}) s
                CROSS JOIN LATERAL (SELECT {string.Join(", ", chosen)}) x
                """;
            await foreach (var row in RowsAsync(connection, question, cancellationToken))
            {
                sample.Add((string)row[0]!, (string)row[1]! == "true");
                if (sample.IsFull) break;
            }
        }
    }

    private static async IAsyncEnumerable<byte[]> ReadFilesAsync(NpgsqlConnection connection, Dictionary<string, string> known, string column, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var question = $"SELECT substring({Quote(column)} FROM 1 FOR {StoredFiles.BytesToAskFor}) FROM {Quote(known["schema"])}.{Quote(known["table"])} WHERE octet_length({Quote(column)}) > 0 LIMIT {StoredFiles.ToAskFor}";
        await foreach (var row in RowsAsync(connection, question, cancellationToken)) yield return (byte[])row[0]!;
    }

    /// <summary>Quotes a name as PostgreSQL does. A quote inside it is written twice, and nothing else in it means anything.</summary>
    private static string Quote(string name) => $"\"{name.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";

    // ─── The connection ──────────────────────────────────────────────────────

    private static DatabaseAddress Address(SourceSettings settings) => DatabaseAddress.Parse(settings.EndpointUrl, DefaultPort, "postgresql", "postgres");

    internal static async Task<NpgsqlConnection> OpenAsync(SourceSettings settings, DatabaseAddress server, string? database, CancellationToken cancellationToken)
    {
        var (user, password) = DatabaseServer.Account(settings);
        var builder = new NpgsqlSlimDataSourceBuilder(new NpgsqlConnectionStringBuilder
        {
            Host = server.Host,
            Port = server.Port,
            Database = database ?? "postgres",
            Username = user,
            Password = password,
            SslMode = server.IsThisComputer ? SslMode.Disable : SslMode.VerifyFull,
            GssEncryptionMode = GssEncryptionMode.Disable,
            ApplicationName = "Riffle",
            Pooling = false,
            Timeout = 15,
            CommandTimeout = 120,
        }.ConnectionString);
        builder.EnableTransportSecurity();
        builder.ConfigureTypeLoading(static types => types.EnableTypeLoading(false));
        await using var source = builder.Build();
        for (var tries = 0; ; tries++)
        {
            try
            {
                var connection = await source.OpenConnectionAsync(cancellationToken);
                await using var setup = connection.CreateCommand();
                setup.CommandText = "SET default_transaction_read_only = on; SET statement_timeout = '110s'; SET lock_timeout = '10s'";
                await setup.ExecuteNonQueryAsync(cancellationToken);
                return connection;
            }
            catch (NpgsqlException ex) when (ex.IsTransient && tries < DatabaseServer.Waits.Length)
            {
                await Task.Delay(DatabaseServer.Waits[tries], cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw Explain(ex, server, database);
            }
        }
    }

    /// <summary>Asks for rows of text, which is the only kind of answer that Riffle's questions about a server have.</summary>
    private static async Task<List<string?[]>> AskAsync(NpgsqlConnection connection, string sql, CancellationToken cancellationToken)
    {
        var rows = new List<string?[]>();
        await foreach (var row in RowsAsync(connection, sql, cancellationToken)) rows.Add(Array.ConvertAll(row, static v => (string?)v));
        return rows;
    }

    private static IAsyncEnumerable<object?[]> RowsAsync(NpgsqlConnection connection, string sql, CancellationToken cancellationToken) =>
        DatabaseServer.RowsAsync(connection, sql, problem => Explain(problem, null, connection.Database), cancellationToken);

    /// <summary>Says in plain words what went wrong, and never repeats what the server said about a value.</summary>
    private static Exception Explain(Exception problem, DatabaseAddress? server, string? database)
    {
        var where = server?.Host ?? "PostgreSQL";
        var why = problem switch
        {
            PostgresException { SqlState: "28P01" } => DatabaseServer.WrongPassword(where),
            PostgresException { SqlState: "28000" } => $"{where} does not let this account sign in from Riffle's server.",
            PostgresException { SqlState: "3D000" } => $"{where} has no database called {database}.",
            PostgresException { SqlState: "42501" } => "Riffle's account is not allowed to read it. Give it SELECT on the table and USAGE on its schema.",
            PostgresException { SqlState: "53300" } => $"{where} has no connections left to give. Try again when it is less busy.",
            PostgresException { SqlState: "57014" or "55P03" } => "It took too long to answer, so Riffle stopped waiting.",
            PostgresException { SqlState: var state } => $"PostgreSQL refused the question (error {state}).",
            _ when DatabaseServer.WhyNotReached(problem, where) is { } reason => reason,
            NpgsqlException when problem.Message.Contains("SSL", StringComparison.Ordinal) => DatabaseServer.NoEncryption(where),
            ArgumentException or InvalidOperationException => problem.Message,
            _ => $"The connection to {where} was lost.",
        };
        return new InvalidOperationException(why, problem);
    }

    // ─── Sample data ─────────────────────────────────────────────────────────

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string server = "db.internal.example.gov.au:5432";
        var id = $"postgresql:{source.Id}:hr";
        var everyone = new PrincipalRecord($"postgresql:{source.Id}:everyone", "Every account that can open the database", "group", BroadScope: true);
        var payroll = new PrincipalRecord($"postgresql:{source.Id}:role:payroll", "Users with the role payroll", "group");
        AccessGrant Grant(PrincipalRecord who, string mechanism, string target) => new($"{mechanism}:{target}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} can read it");
        DiscoveredAsset Table(string name, string key, PrincipalRecord who, string mechanism) => new(
            $"{id}:public.{name}", $"postgresql://{server}/hr/public/{name}", source.Id, ConnectorTypes.PostgreSql, id, "PostgreSQL: hr", $"public.{name}", $"/public/{name}", DiscoveredAsset.RowsType,
            FixturePayloads.Utf8(FixtureContentMap[key]).Length, now, [Grant(who, mechanism, $"{id}:public.{name}")], OwnerDisplayName: "hr_admin", Encrypted: true, Metadata: new() { ["fixtureKey"] = key });
        return new ConnectorInventory(
            ConnectorTypes.PostgreSql, source.Id, "fixture", now, [everyone, payroll],
            [new RepositoryRecord(id, source.Id, ConnectorTypes.PostgreSql, "PostgreSQL: hr", $"postgresql://{server}/hr", "postgresql-database", true, false, true, new() { ["host"] = "db.internal.example.gov.au" }, [], Region: source.Settings.Region ?? "ap-southeast-2")],
            [Table("staff", "pg:hr:staff", everyone, "postgres-public"), Table("offices", "pg:hr:offices", payroll, "postgres-grant")],
            []);
    }
}
