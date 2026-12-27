using System.Globalization;
using System.Runtime.CompilerServices;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads the tables and views of a Microsoft SQL Server, Azure SQL Database or Azure SQL Managed Instance, and who
/// can read them. The connection is always encrypted, and checks the server's certificate unless the server is on
/// this computer. Riffle sends nothing but questions, and takes no locks that others would wait for.
/// </summary>
public sealed class SqlServerConnector : IDataConnector
{
    private const int DefaultPort = 1433;
    private static readonly TimeSpan Longest = TimeSpan.FromMinutes(2);

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["ms:payroll:employees"] = "{\"EmployeeId\":\"1\",\"FullName\":\"Casey Example\",\"TaxFileNumber\":\"123 456 782\",\"OrderNo\":\"865414088\",\"BSB\":\"062-000\",\"AccountNumber\":\"10482931\"}\n",
        ["ms:payroll:leavetypes"] = "{\"Code\":\"AL\",\"Name\":\"Annual leave\"}\n",
    };

    public string ConnectorType => ConnectorTypes.SqlServer;

    public async Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode)) return ConnectionTest.Sample();
        try
        {
            var server = Address(context.Source.Settings);
            await using var connection = await OpenAsync(context.Source.Settings, server, server.Database, cancellationToken);
            var account = (await AskAsync(connection, server, "SELECT CAST(ORIGINAL_LOGIN() AS nvarchar(200)), CAST(IS_SRVROLEMEMBER('sysadmin') AS nvarchar(5))", cancellationToken))[0];
            var result = ConnectionTest.Connected($"SQL Server at {server.Host}", account[0]);
            return account[1] == "1" ? result with { Message = $"{result.Message} This account is an administrator, which Riffle does not need. Give it one that can only read." } : result;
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
        var databases = new List<string>();
        if (server.Database is { } only)
        {
            databases.Add(only);
        }
        else
        {
            await using var first = await OpenAsync(settings, server, null, cancellationToken);
            var all = await AskAsync(first, server, "SELECT CAST(name AS nvarchar(200)), CAST(HAS_DBACCESS(name) AS nvarchar(5)) FROM sys.databases WHERE name NOT IN ('master', 'tempdb', 'model', 'msdb') AND state = 0 ORDER BY name", cancellationToken);
            var wanted = all.Where(d => DatabaseServer.IsWanted(settings, d[0]!)).ToList();
            databases.AddRange(wanted.Where(static d => d[1] == "1").Select(static d => d[0]!));
            var closed = wanted.Where(static d => d[1] != "1").Select(static d => d[0]!).ToList();
            if (closed.Count > 0) api.Missed(CoverageScopes.Inventory, $"Riffle's account may not open {(closed.Count == 1 ? "the database" : "the databases")} {string.Join(", ", closed)}");
        }

        foreach (var database in databases)
        {
            if (found.IsFull()) break;
            try
            {
                await using var connection = await OpenAsync(settings, server, database, cancellationToken);
                await ReadDatabaseAsync(connection, server, database, settings, found, api, cancellationToken);
            }
            catch (Exception ex) when (databases.Count > 1 && ex is not OperationCanceledException)
            {
                api.Missed(CoverageScopes.Inventory, $"The database {database} could not be listed: {ex.Message}");
            }
        }

        return found.Build();
    }

    private static async Task ReadDatabaseAsync(
        TdsConnection connection, DatabaseAddress server, string database, SourceSettings settings, LiveInventory found, PagedApi api, CancellationToken cancellationToken)
    {
        var id = $"sqlserver:{server.Authority}:{database}";
        var people = await ReadPeopleAsync(connection, server, database, found, cancellationToken);
        if (people is null) api.Missed(CoverageScopes.Identity, $"Riffle's account may not see who else has access to the database {database}, or whether a policy hides rows from it. Give it VIEW DEFINITION on the database");
        var repository = found.Repository(
            id, $"SQL Server: {database}", $"sqlserver://{server.Authority}/{database}", "sql-server-database",
            people?.Administrators is { } administrators ? [found.Grant(administrators, "sqlserver-administrator", id)] : [], encrypted: false, unverified: ["encryption"], tags: new() { ["host"] = server.Host });

        // A policy or a mask can keep rows and values from Riffle's account, and says nothing when it does.
        var tables = await AskAsync(
            connection,
            server,
            """
            SELECT CAST(o.object_id AS nvarchar(20)), CAST(s.name AS nvarchar(200)), CAST(o.name AS nvarchar(200)), CAST(o.type AS nvarchar(5)), CAST(o.schema_id AS nvarchar(20)),
                CAST((SELECT SUM(p.rows) FROM sys.partitions p WHERE p.object_id = o.object_id AND p.index_id IN (0, 1)) AS nvarchar(30)),
                CONVERT(nvarchar(30), o.create_date, 126),
                CAST(HAS_PERMS_BY_NAME(QUOTENAME(s.name) + '.' + QUOTENAME(o.name), 'OBJECT', 'SELECT') AS nvarchar(5))
            FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id WHERE o.type IN ('U', 'V') AND o.is_ms_shipped = 0 ORDER BY s.name, o.name
            """,
            cancellationToken);
        var hidden = (await AskAsync(connection, server, "IF OBJECT_ID('sys.security_predicates') IS NOT NULL EXEC sp_executesql N'SELECT DISTINCT CAST(target_object_id AS nvarchar(20)) FROM sys.security_predicates WHERE predicate_type = 0'", cancellationToken)).Select(static r => r[0]).ToHashSet();
        var fileColumns = (await AskAsync(connection, server, "SELECT CAST(object_id AS nvarchar(20)), CAST(name AS nvarchar(200)) FROM sys.columns WHERE (TYPE_NAME(system_type_id) = 'varbinary' AND max_length = -1) OR TYPE_NAME(system_type_id) = 'image' ORDER BY object_id, column_id", cancellationToken)).ToLookup(static c => c[0]!, static c => c[1]!);
        foreach (var table in tables)
        {
            if (found.IsFull()) break;
            var (number, schema, name) = (table[0]!, table[1]!, table[2]!);
            if (!DatabaseServer.IsWanted(settings, schema, name)) continue;
            var target = $"{id}:{schema}.{name}";
            var metadata = new Dictionary<string, string> { ["database"] = database, ["number"] = number, ["schema"] = schema, ["table"] = name, ["kind"] = table[3]!.Trim() };
            if (table[3]!.Trim() == "U" && table[5] is { } rows) metadata[DiscoveredAsset.RowsHeldKey] = rows;
            if (hidden.Contains(number)) metadata["hidesRows"] = "true";
            if (table[7] == "0") metadata["mayNotRead"] = "true";
            IReadOnlyList<AccessGrant> Grants(string item) => people is null
                ? [found.Grant(new PrincipalRecord($"{id}:permitted", "Users who SQL Server lets read this table", "group"), "sqlserver-permission", item)]
                : [.. people.WhoReads(number, table[4]!).Select(who => found.Grant(people.Of(who), who == People.Everyone ? "sqlserver-public" : "sqlserver-grant", item))];
            var listed = found.Item(repository, target, $"{schema}.{name}", $"/{schema}/{name}", $"sqlserver://{server.Authority}/{database}/{schema}/{name}", DiscoveredAsset.RowsType, Grants(target), metadata, created: table[6]);
            foreach (var column in fileColumns[number]) StoredFiles.AddTo(found, repository, listed, column, Grants);
        }
    }

    // ─── People ──────────────────────────────────────────────────────────────

    /// <param name="Kinds">Each user and role of the database, by name, and what kind of thing it is.</param>
    /// <param name="Members">Who is in each role. A role can be in another role.</param>
    /// <param name="Given">What each may read: a class (the database, a schema or an object), its number, the user or role, and whether it is refused.</param>
    private sealed record People(string Id, LiveInventory Found, Dictionary<string, string> Kinds, ILookup<string, string> Members, List<(string Class, string Number, string Who, bool IsRefused)> Given, PrincipalRecord? Administrators)
    {
        public const string Everyone = "public";

        /// <summary>Roles that come with every database and can read all of it.</summary>
        private static readonly string[] ReadsAll = ["db_datareader", "db_owner"];

        public IEnumerable<string> WhoReads(string number, string schema)
        {
            bool Covers((string Class, string Number, string Who, bool IsRefused) rule) => rule.Class == "0" || (rule.Class == "3" && rule.Number == schema) || (rule.Class == "1" && rule.Number == number);
            var refused = Given.Where(g => g.IsRefused && Covers(g)).Select(static g => g.Who).ToHashSet(StringComparer.Ordinal);
            return ReadsAll.Where(r => SignIns(r, []).Count > 0).Concat(Given.Where(g => !g.IsRefused && Covers(g)).Select(static g => g.Who)).Distinct().Where(w => !refused.Contains(w));
        }

        public PrincipalRecord Of(string name)
        {
            if (name == Everyone) return new PrincipalRecord($"{Id}:everyone", "Every account that can open the database", "group", BroadScope: true);
            return Kinds.GetValueOrDefault(name) switch
            {
                "R" or "A" => new PrincipalRecord($"{Id}:role:{name}", $"Users with the role {name}", "group", MemberIds: [.. SignIns(name, []).Select(n => Found.Know(Of(n)).Id)]),
                "G" => new PrincipalRecord($"{Id}:user:{name}", $"{name} (Windows group)", "group"),
                "X" => new PrincipalRecord($"{Id}:user:{name}", $"{name} (Entra group)", "group"),
                "U" => new PrincipalRecord($"{Id}:user:{name}", $"{name} (Windows account)", "user"),
                "E" => new PrincipalRecord($"{Id}:user:{name}", $"{name} (Entra account)", "user"),
                _ => new PrincipalRecord($"{Id}:user:{name}", $"{name} (SQL Server user)", "user"),
            };
        }

        /// <summary>The users and groups that have a role, whether it was given to them or to another role that they have.</summary>
        public HashSet<string> SignIns(string role, HashSet<string> seen)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            if (!seen.Add(role)) return names;
            foreach (var member in Members[role])
            {
                if (Kinds.GetValueOrDefault(member) == "R") names.UnionWith(SignIns(member, seen));
                else names.Add(member);
            }

            return names;
        }
    }

    /// <summary>Null when Riffle's account may not see who has access.</summary>
    private static async Task<People?> ReadPeopleAsync(TdsConnection connection, DatabaseAddress server, string database, LiveInventory found, CancellationToken cancellationToken)
    {
        if ((await AskAsync(connection, server, "SELECT CAST(HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION') AS nvarchar(5))", cancellationToken)) is not [["1"]]) return null;
        var kinds = await AskAsync(connection, server, "SELECT CAST(name AS nvarchar(200)), CAST(type AS nvarchar(5)) FROM sys.database_principals WHERE name NOT IN ('INFORMATION_SCHEMA', 'sys')", cancellationToken);
        var members = await AskAsync(connection, server, "SELECT CAST(r.name AS nvarchar(200)), CAST(m.name AS nvarchar(200)) FROM sys.database_role_members l JOIN sys.database_principals r ON r.principal_id = l.role_principal_id JOIN sys.database_principals m ON m.principal_id = l.member_principal_id", cancellationToken);
        var given = await AskAsync(
            connection,
            server,
            """
            SELECT CAST(p.class AS nvarchar(5)), CAST(p.major_id AS nvarchar(20)), CAST(g.name AS nvarchar(200)), CAST(p.state AS nvarchar(5))
            FROM sys.database_permissions p JOIN sys.database_principals g ON g.principal_id = p.grantee_principal_id
            WHERE p.class IN (0, 1, 3) AND p.permission_name IN ('SELECT', 'CONTROL') AND NOT (p.state = 'D' AND p.minor_id <> 0) AND p.major_id >= 0
            """,
            cancellationToken);
        var administrators = (await AskAsync(connection, server, "IF OBJECT_ID('sys.server_role_members') IS NOT NULL EXEC sp_executesql N'SELECT CAST(m.name AS nvarchar(200)) FROM sys.server_role_members l JOIN sys.server_principals r ON r.principal_id = l.role_principal_id JOIN sys.server_principals m ON m.principal_id = l.member_principal_id WHERE r.name = ''sysadmin'' AND m.is_disabled = 0 AND m.name NOT LIKE ''NT %'''", cancellationToken)).ConvertAll(static r => r[0]!);
        var id = $"sqlserver:{server.Authority}";
        return new People(
            $"{id}:{database}", found, kinds.DistinctBy(static k => k[0]).ToDictionary(static k => k[0]!, static k => k[1]!.Trim(), StringComparer.Ordinal), members.ToLookup(static m => m[0]!, static m => m[1]!),
            given.ConvertAll(static g => (g[0]!, g[1]!, g[2]!, g[3]!.Trim() == "D")),
            administrators.Count == 0 ? null : new PrincipalRecord($"{id}:administrators", "Administrators of the server", "group", MemberIds: [.. administrators.Select(a => found.Know(new PrincipalRecord($"{id}:login:{a}", $"{a} (administrator)", "user")).Id)]));
    }

    // ─── Rows ────────────────────────────────────────────────────────────────

    public async Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is not { } known) return [];
        if (known.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), maxBytes);
        if (!known.TryGetValue("number", out var number) || !known.TryGetValue("database", out var database)) return [];
        if (known.ContainsKey("mayNotRead")) throw new InvalidOperationException(NotAllowed);

        var server = Address(context.Source.Settings);
        await using var connection = await OpenAsync(context.Source.Settings, server, database, cancellationToken);
        if (StoredFiles.ColumnOf(asset) is { } files)
        {
            // As text, two letters for each byte.
            var sent = RowsAsync(
                connection, server, $"SELECT TOP ({StoredFiles.ToAskFor}) CONVERT(nvarchar(max), SUBSTRING(CAST({Quote(files)} AS varbinary(max)), 1, {StoredFiles.BytesToAskFor}), 2) FROM {Quote(known["schema"])}.{Quote(known["table"])} WHERE DATALENGTH({Quote(files)}) > 0", cancellationToken);
            return await StoredFiles.PackAsync(asset, sent.Select(static r => Convert.FromHexString(r[0]!)));
        }

        var hasMasks = (await AskAsync(connection, server, "SELECT CAST(COUNT(*) AS nvarchar(20)) FROM sys.all_columns WHERE object_id = OBJECT_ID('sys.columns') AND name IN ('is_masked', 'encryption_type')", cancellationToken)) is [["2"]];
        var columns = await AskAsync(
            connection,
            server,
            $"""
            SELECT CAST(c.name AS nvarchar(200)), CAST(CASE WHEN c.max_length = -1 AND TYPE_NAME(c.system_type_id) = 'varbinary' THEN 'image' ELSE TYPE_NAME(c.system_type_id) END AS nvarchar(200)), {(hasMasks ? "CAST(CASE WHEN c.encryption_type IS NOT NULL THEN 'encrypted' WHEN c.is_masked = 1 AND HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'UNMASK') = 0 THEN 'masked' ELSE '' END AS nvarchar(20))" : "CAST('' AS nvarchar(20))")}
            FROM sys.columns c WHERE c.object_id = {int.Parse(number, CultureInfo.InvariantCulture)} ORDER BY c.column_id
            """,
            cancellationToken);
        if (columns.Count == 0) throw new InvalidOperationException(NotAllowed);

        var names = new List<string>();
        var chosen = new List<string>();
        foreach (var column in columns)
        {
            var (name, type) = (Quote(column[0]!), column[1]);
            if (column[2] is { Length: > 0 }) asset.MarkSampled(); // Kept from Riffle's account.
            if (type == "image") continue; // Files, which are an item of their own.
            if (type is "varbinary" or "binary" or null || column[2] == "encrypted")
            {
                asset.MarkSampled(); // Numbers and codes that are not text, and types that a program added.
                continue;
            }

            if (type is "timestamp") continue; // A counter that SQL Server keeps for itself.
            names.Add(column[0]!);

            // A long whole number kept as a fraction would come as 1.2e+008.
            var text = type is "float" or "real" ? $"CASE WHEN {name} = FLOOR({name}) AND ABS({name}) < 1e18 THEN CONVERT(nvarchar(max), CAST({name} AS decimal(38, 0))) ELSE CONVERT(nvarchar(max), {name}) END"
                : type is "date" or "datetime" or "datetime2" or "smalldatetime" or "datetimeoffset" or "time" ? $"CONVERT(nvarchar(max), {name}, 126)"
                : $"CONVERT(nvarchar(max), {name})";
            chosen.Add($"LEFT({text}, {DatabaseServer.LongestValue + 1})");
        }

        if (known.ContainsKey("hidesRows")) asset.MarkSampled();
        if (chosen.Count == 0) return "\n"u8.ToArray();

        var wanted = DatabaseServer.RowsToRead(context.Source.Settings);
        var from = $"SELECT TOP ({wanted + 1}) {string.Join(", ", chosen)} FROM {Quote(known["schema"])}.{Quote(known["table"])}";
        var isLarge = long.TryParse(known.GetValueOrDefault(DiscoveredAsset.RowsHeldKey), CultureInfo.InvariantCulture, out var held) && held > wanted;
        var isSpread = isLarge && held > (long)wanted * WorthSpreading;
        var sample = new RowSample(asset, wanted, maxBytes);
        if (isSpread)
        {
            try
            {
                await ReadRowsAsync($"{from} TABLESAMPLE SYSTEM ({(150.0 * wanted / held).ToString("0.######", CultureInfo.InvariantCulture)} PERCENT) REPEATABLE (1)");
            }
            catch (InvalidOperationException ex) when (ex.InnerException is TdsException)
            {
                // Tables that are kept in memory or somewhere else cannot be read this way.
            }
        }

        // Few pages hold many rows each, so a small part of them can miss a table altogether.
        if (!isSpread || (sample.Count < wanted / 2 && !sample.IsFull))
        {
            sample.Restart();
            await ReadRowsAsync(from);
        }

        return sample.Finish(isPart: isLarge);

        async Task ReadRowsAsync(string question)
        {
            await foreach (var row in RowsAsync(connection, server, question, cancellationToken))
            {
                var isCut = false;
                for (var i = 0; i < row.Length; i++)
                {
                    if (row[i]?.Length is not > DatabaseServer.LongestValue) continue;
                    row[i] = row[i]![..DatabaseServer.LongestValue];
                    isCut = true;
                }

                sample.Add(SqlText.Row(names, row), isCut);
                if (sample.IsFull) break; // The connection is closed next, so nothing is left to arrive.
            }
        }
    }

    /// <summary>A table with this many times more rows than Riffle reads is read here and there, and not from its start.</summary>
    private const int WorthSpreading = 4;

    private const string NotAllowed = "Riffle's account is not allowed to read it. Give it SELECT on the table.";

    /// <summary>Quotes a name as SQL Server does. A closing bracket inside it is written twice, and nothing else in it means anything.</summary>
    private static string Quote(string name) => $"[{name.Replace("]", "]]", StringComparison.Ordinal)}]";

    // ─── The connection ──────────────────────────────────────────────────────

    private static DatabaseAddress Address(SourceSettings settings) => DatabaseAddress.Parse(settings.EndpointUrl, DefaultPort, "sqlserver", "mssql");

    private static async Task<TdsConnection> OpenAsync(SourceSettings settings, DatabaseAddress server, string? database, CancellationToken cancellationToken)
    {
        var (user, password) = DatabaseServer.Account(settings);
        if (password is null) throw new InvalidOperationException("Name the environment variable that holds the password.");
        for (var tries = 0; ; tries++)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            try
            {
                var connection = await TdsConnection.OpenAsync(server.Host, server.Port, server.IsThisComputer, user, password, database, limit.Token);

                // Without locks, a scan never keeps anyone waiting, and at worst reads a row that is about to change.
                await AskAsync(connection, server, "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED; SET LOCK_TIMEOUT 10000; SET DEADLOCK_PRIORITY LOW; SET NOCOUNT ON", cancellationToken);
                return connection;
            }
            catch (Exception ex) when (tries < DatabaseServer.Waits.Length && IsWorthAnotherTry(ex) && !cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(DatabaseServer.Waits[tries], cancellationToken);
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw Explain(ex, server.Host, database);
            }
        }
    }

    /// <summary>A connection that was lost or refused, and the numbers with which Azure says that it is busy or still waking up.</summary>
    private static bool IsWorthAnotherTry(Exception problem) =>
        problem is System.Net.Sockets.SocketException or TdsException { Number: 40197 or 40501 or 40613 or 49918 or 49919 or 49920 or 10928 or 10929 } || (problem is IOException and not TdsException && problem.InnerException is System.Net.Sockets.SocketException);

    private static async Task<List<string?[]>> AskAsync(TdsConnection connection, DatabaseAddress server, string sql, CancellationToken cancellationToken)
    {
        var rows = new List<string?[]>();
        await foreach (var row in RowsAsync(connection, server, sql, cancellationToken)) rows.Add(row);
        return rows;
    }

    /// <summary>Asks a question and gives the rows as they arrive. Nothing else can be asked on a connection that is left before the last of them.</summary>
    private static async IAsyncEnumerable<string?[]> RowsAsync(TdsConnection connection, DatabaseAddress server, string sql, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Longest);
        await using var rows = connection.AskAsync(sql, limit.Token).GetAsyncEnumerator(limit.Token);
        while (true)
        {
            try
            {
                if (!await rows.MoveNextAsync()) yield break;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested && ex is not OutOfMemoryException)
            {
                throw Explain(ex, server.Host, null);
            }

            yield return rows.Current;
        }
    }

    /// <summary>Says in plain words what went wrong, and never repeats what the server said about a value.</summary>
    private static InvalidOperationException Explain(Exception problem, string where, string? database) => new(
        problem switch
        {
            TdsException { Number: 18456 or 18452 } => DatabaseServer.WrongPassword(where),
            TdsException { Number: 4060 or 911 } => database is null ? $"{where} does not let this account open the database it starts in." : $"{where} has no database called {database}, or this account may not open it.",
            TdsException { Number: 40615 or 40914 } => $"The firewall of {where} does not let Riffle's server in.",
            TdsException { Number: 18486 or 18487 or 18488 } => $"This account is locked on {where}, or its password has expired.",
            TdsException { Number: 229 or 230 or 916 } => NotAllowed,
            TdsException { Number: 1222 or 1205 } => "The table was in use, and Riffle did not wait any longer.",
            NotSupportedException => DatabaseServer.NoEncryption(where),
            InvalidOperationException => problem.Message,
            OperationCanceledException => $"{where} did not answer in time.",
            TdsException => problem.Message,
            _ when DatabaseServer.WhyNotReached(problem, where) is { } reason => reason,
            InvalidDataException => $"{where} gave an answer that Riffle does not understand. Check that the address is the one for SQL Server.",
            _ => $"The connection to {where} was lost.",
        },
        problem);

    // ─── Sample data ─────────────────────────────────────────────────────────

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string server = "sql01.internal.example.gov.au:1433";
        var id = $"sqlserver:{source.Id}:Payroll";
        var everyone = new PrincipalRecord($"{id}:everyone", "Every account that can open the database", "group", BroadScope: true);
        var clerks = new PrincipalRecord($"{id}:role:payroll_clerks", "Users with the role payroll_clerks", "group");
        AccessGrant Grant(PrincipalRecord who, string mechanism, string target) => new($"{mechanism}:{target}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} can read it");
        DiscoveredAsset Table(string name, string key, PrincipalRecord who, string mechanism) => new(
            $"{id}:dbo.{name}", $"sqlserver://{server}/Payroll/dbo/{name}", source.Id, ConnectorTypes.SqlServer, id, "SQL Server: Payroll", $"dbo.{name}", $"/dbo/{name}", DiscoveredAsset.RowsType,
            FixturePayloads.Utf8(FixtureContentMap[key]).Length, now, [Grant(who, mechanism, $"{id}:dbo.{name}")], Encrypted: true, Metadata: new() { ["fixtureKey"] = key });
        return new ConnectorInventory(
            ConnectorTypes.SqlServer, source.Id, "fixture", now, [everyone, clerks],
            [new RepositoryRecord(id, source.Id, ConnectorTypes.SqlServer, "SQL Server: Payroll", $"sqlserver://{server}/Payroll", "sql-server-database", true, false, true, new() { ["host"] = "sql01.internal.example.gov.au" }, [], Region: source.Settings.Region ?? "ap-southeast-2")],
            [Table("Employees", "ms:payroll:employees", everyone, "sqlserver-public"), Table("LeaveTypes", "ms:payroll:leavetypes", clerks, "sqlserver-grant")],
            []);
    }
}
