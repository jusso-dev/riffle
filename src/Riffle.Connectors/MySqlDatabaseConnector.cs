using System.Globalization;
using System.Text;
using MySqlConnector;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads the tables and views of a MySQL or MariaDB server, and who can read them. This works with Amazon RDS and
/// Aurora, Azure Database and Cloud SQL as well. The connection is encrypted and checks the server's certificate,
/// unless the server is on this computer, and it is set so that the server refuses every change.
/// </summary>
public sealed class MySqlDatabaseConnector : IDataConnector
{
    private const int DefaultPort = 3306;
    private const string NotSystem = "NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')";

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["my:crm:customers"] = "{\"id\":\"1\",\"full_name\":\"Robin Example\",\"medicare_number\":\"2428 77910 1\",\"order_no\":\"865414088\",\"email\":\"robin@example.com\"}\n",
        ["my:crm:regions"] = "{\"code\":\"QLD\",\"name\":\"Queensland\"}\n",
    };

    public string ConnectorType => ConnectorTypes.MySql;

    public async Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode)) return ConnectionTest.Sample();
        try
        {
            var server = Address(context.Source.Settings);
            await using var connection = await OpenAsync(context.Source.Settings, server, cancellationToken);
            var account = (await AskAsync(connection, "SELECT CURRENT_USER()", cancellationToken))[0][0];
            return ConnectionTest.Connected($"{Product(connection)} at {server.Host}", account, noSignIn: !DatabaseServer.HasPassword(context.Source.Settings));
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
        await using var connection = await OpenAsync(settings, server, cancellationToken);
        var product = Product(connection);
        var rules = await ReadRulesAsync(connection, server, found, product, api, cancellationToken);

        var repositories = new Dictionary<string, RepositoryRecord>(StringComparer.Ordinal);
        var tables = await AskAsync(
            connection,
            $"SELECT table_schema, table_name, table_type, table_rows, data_length, DATE_FORMAT(update_time, '%Y-%m-%dT%TZ'), DATE_FORMAT(create_time, '%Y-%m-%dT%TZ') FROM information_schema.tables WHERE table_schema {NotSystem} AND table_type <> 'SEQUENCE' ORDER BY table_schema, table_name",
            cancellationToken);
        var fileColumns = (await AskAsync(connection, $"SELECT table_schema, table_name, column_name FROM information_schema.columns WHERE table_schema {NotSystem} AND data_type IN ('blob', 'mediumblob', 'longblob') ORDER BY ordinal_position", cancellationToken)).ToLookup(static c => (c[0]!, c[1]!), static c => c[2]!);
        foreach (var table in tables)
        {
            if (found.IsFull()) break;
            var (database, name) = (table[0]!, table[1]!);
            if (server.Database is { } only ? only != database : !DatabaseServer.IsWanted(settings, database)) continue;
            if (!DatabaseServer.IsWanted(settings, database, name)) continue;

            var id = $"mysql:{server.Authority}:{database}";
            if (!repositories.TryGetValue(database, out var repository))
            {
                var everything = new List<AccessGrant>();
                if (rules?.ReadsAll is { } readers) everything.Add(found.Grant(readers, "mysql-read-all", id));
                if (!DatabaseServer.HasPassword(settings)) everything.Add(found.Grant(LiveInventory.Anyone, "mysql-no-password", id));
                repositories[database] = repository = found.Repository(
                    id, $"{product}: {database}", $"mysql://{server.Authority}/{database}", "mysql-database", everything, encrypted: false, unverified: ["encryption"],
                    publicReason: DatabaseServer.HasPassword(settings) ? null : $"{product} lets anyone who can reach it sign in as Riffle's account, because it asks for no password",
                    tags: new() { ["host"] = server.Host });
            }

            var target = $"{id}:{name}";
            var metadata = new Dictionary<string, string> { ["database"] = database, ["table"] = name };
            if (table[2] != "VIEW" && table[3] is { } rows) metadata[DiscoveredAsset.RowsHeldKey] = rows;
            IReadOnlyList<AccessGrant> Grants(string item) => rules is null
                ? [found.Grant(new PrincipalRecord($"mysql:{server.Authority}:permitted", $"Users who {product} lets read this table", "group"), "mysql-permission", item)]
                : [.. rules.Given.Where(g => g.Covers(database, name)).Select(static g => g.Account).Distinct().Select(a => found.Grant(rules.Of(a), "mysql-grant", item))];
            var listed = found.Item(
                repository, target, $"{database}.{name}", $"/{database}/{name}", $"mysql://{server.Authority}/{database}/{name}", DiscoveredAsset.RowsType,
                Grants(target), metadata, long.TryParse(table[4], CultureInfo.InvariantCulture, out var size) ? size : 0, modified: table[5], created: table[6]);
            foreach (var column in fileColumns[(database, name)]) StoredFiles.AddTo(found, repository, listed, column, Grants);
        }

        return found.Build();
    }

    // ─── People ──────────────────────────────────────────────────────────────

    /// <summary>An account is a name and where it may sign in from. The same name from somewhere else is another account.</summary>
    private readonly record struct Account(string User, string Host);

    /// <param name="Database">A pattern, in which % stands for any text and _ for any letter.</param>
    /// <param name="Table">Null for every table.</param>
    private sealed record Rule(Account Account, string Database, string? Table)
    {
        public bool Covers(string database, string table) => (Table is null ? Matches(Database, database) : Database == database) && (Table is null || Table == table);
    }

    /// <summary>Whether a name fits a pattern, as LIKE has it. It goes back no further than the last %, so no pattern is slow.</summary>
    internal static bool Matches(string pattern, string name)
    {
        var letters = new List<(char Letter, bool IsAnyText, bool IsAnyLetter)>();
        for (var i = 0; i < pattern.Length; i++)
        {
            if (pattern[i] == '\\' && i + 1 < pattern.Length) letters.Add((pattern[++i], false, false));
            else letters.Add((pattern[i], pattern[i] == '%', pattern[i] == '_'));
        }

        var (at, from, retry, retryFrom) = (0, 0, -1, 0);
        while (from < name.Length)
        {
            if (at < letters.Count && !letters[at].IsAnyText && (letters[at].IsAnyLetter || letters[at].Letter == name[from]))
            {
                at++;
                from++;
            }
            else if (at < letters.Count && letters[at].IsAnyText)
            {
                (retry, retryFrom) = (++at, from);
            }
            else if (retry >= 0)
            {
                (at, from) = (retry, ++retryFrom);
            }
            else
            {
                return false;
            }
        }

        while (at < letters.Count && letters[at].IsAnyText) at++;
        return at == letters.Count;
    }

    /// <summary>Who may read what, and which accounts have each role.</summary>
    private sealed record Rules(string Server, string Product, LiveInventory Found, HashSet<Account> CanSignIn, HashSet<Account> Roles, ILookup<Account, Account> Holders, List<Rule> Given, PrincipalRecord? ReadsAll)
    {
        public PrincipalRecord Of(Account account)
        {
            if (account.User.Length == 0) return LiveInventory.Anyone; // An account with no name lets anyone in.
            var id = $"mysql:{Server}:{account.User}@{account.Host}";
            return Roles.Contains(account)
                ? new PrincipalRecord(id, $"Users with the role {account.User}", "group", MemberIds: [.. SignIns(account, []).Select(a => Found.Know(Of(a)).Id)])
                : new PrincipalRecord(id, account.Host is "%" or "" ? $"{account.User} ({Product} user)" : $"{account.User} from {account.Host} ({Product} user)", "user");
        }

        /// <summary>The accounts that have a role. A role can be given to another role.</summary>
        public HashSet<Account> SignIns(Account role, HashSet<Account> seen)
        {
            var accounts = new HashSet<Account>();
            if (!seen.Add(role)) return accounts;
            foreach (var holder in Holders[role])
            {
                if (Roles.Contains(holder)) accounts.UnionWith(SignIns(holder, seen));
                else if (CanSignIn.Contains(holder)) accounts.Add(holder);
            }

            return accounts;
        }
    }

    /// <summary>Null when Riffle's account may not see who has access, which is then recorded.</summary>
    private static async Task<Rules?> ReadRulesAsync(MySqlConnection connection, DatabaseAddress server, LiveInventory found, string product, PagedApi api, CancellationToken cancellationToken)
    {
        try
        {
            var isMariaDb = product == MariaDb;
            var accounts = await AskAsync(connection, isMariaDb ? "SELECT User, Host, Select_priv, is_role FROM mysql.user" : "SELECT User, Host, Select_priv, account_locked FROM mysql.user", cancellationToken);
            var links = await AskAsync(connection, isMariaDb ? "SELECT Role, '', User, Host FROM mysql.roles_mapping" : "SELECT FROM_USER, FROM_HOST, TO_USER, TO_HOST FROM mysql.role_edges", cancellationToken);
            var databases = await AskAsync(connection, "SELECT User, Host, Db FROM mysql.db WHERE Select_priv = 'Y'", cancellationToken);
            var tables = await AskAsync(connection, "SELECT User, Host, Db, Table_name FROM mysql.tables_priv WHERE FIND_IN_SET('Select', Table_priv) > 0 OR FIND_IN_SET('Select', Column_priv) > 0", cancellationToken);

            var holders = links.ToLookup(static l => new Account(l[0]!, l[1]!), static l => new Account(l[2]!, l[3]!));
            var roles = isMariaDb ? accounts.Where(static a => a[3] == "Y").Select(static a => new Account(a[0]!, string.Empty)).ToHashSet() : holders.Select(static h => h.Key).ToHashSet();
            var signIns = accounts.Where(a => isMariaDb ? a[3] != "Y" : a[3] != "Y" || roles.Contains(new Account(a[0]!, a[1]!))).Select(static a => new Account(a[0]!, a[1]!)).ToHashSet();
            signIns.ExceptWith(roles);
            var given = databases.Select(static d => new Rule(new Account(d[0]!, d[1]!), d[2]!, null)).Concat(tables.Select(static t => new Rule(new Account(t[0]!, t[1]!), t[2]!, t[3]!)))
                .Where(r => signIns.Contains(r.Account) || roles.Contains(r.Account)).ToList();
            var rules = new Rules(server.Authority, product, found, signIns, roles, holders, given, null);

            // Those who can read everything are named once for each database, and not for each table.
            var all = accounts.Where(static a => a[2] == "Y").Select(a => new Account(a[0]!, isMariaDb && a[3] == "Y" ? string.Empty : a[1]!)).SelectMany(a => roles.Contains(a) ? rules.SignIns(a, []) : signIns.Contains(a) ? [a] : []).Distinct().ToList();
            return all.Count == 0 ? rules : rules with
            {
                ReadsAll = new PrincipalRecord($"mysql:{server.Authority}:read-all", "Accounts that can read every database", "group", MemberIds: [.. all.Select(a => found.Know(rules.Of(a)).Id)]),
            };
        }
        catch (InvalidOperationException)
        {
            api.Missed(CoverageScopes.Identity, $"Riffle's account may not see who else has access to {product}. Give it SELECT on the tables user, db, tables_priv and {(product == MariaDb ? "roles_mapping" : "role_edges")} of the mysql database");
            return null;
        }
    }

    // ─── Rows ────────────────────────────────────────────────────────────────

    public async Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is not { } known) return [];
        if (known.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), maxBytes);
        if (!known.TryGetValue("database", out var database) || !known.TryGetValue("table", out var table)) return [];

        await using var connection = await OpenAsync(context.Source.Settings, Address(context.Source.Settings), cancellationToken);
        if (StoredFiles.ColumnOf(asset) is { } column)
        {
            var files = RowsAsync(connection, $"SELECT LEFT({Quote(column)}, {StoredFiles.BytesToAskFor}) FROM {Quote(database)}.{Quote(table)} WHERE LENGTH({Quote(column)}) > 0 LIMIT {StoredFiles.ToAskFor}", cancellationToken);
            return await StoredFiles.PackAsync(asset, files.Select(static row => (byte[])row[0]!));
        }

        var columns = await AskAsync(connection, "SELECT column_name, data_type, column_key FROM information_schema.columns WHERE table_schema = @a AND table_name = @b ORDER BY ordinal_position", cancellationToken, database, table);
        if (columns.Count == 0) throw new InvalidOperationException("Riffle's account is not allowed to read it. Give it SELECT on the table.");

        columns.RemoveAll(static c => c[1] is "blob" or "mediumblob" or "longblob"); // Files, which are an item of their own.
        if (columns.Count == 0) return "\n"u8.ToArray();
        var isFile = columns.ConvertAll(static c => c[1] is "tinyblob" or "binary" or "varbinary" or "geometry" or "vector");
        var chosen = string.Join(", ", columns.Select((c, i) => isFile[i] ? $"LEFT({Quote(c[0]!)}, {DatabaseServer.LongestValue + 1})" : $"LEFT(CAST({Quote(c[0]!)} AS CHAR), {DatabaseServer.LongestValue + 1})"));
        var wanted = DatabaseServer.RowsToRead(context.Source.Settings);
        var from = $"SELECT {chosen} FROM {Quote(database)}.{Quote(table)}";
        var isLarge = long.TryParse(known.GetValueOrDefault(DiscoveredAsset.RowsHeldKey), CultureInfo.InvariantCulture, out var held) && held > wanted;
        var order = columns.Where(static c => c[2] == "PRI").Select(static c => Quote(c[0]!)).ToList();

        // The first rows of a large table are its oldest, and can be tests. So half of what is read are its newest.
        string[] questions = isLarge && order.Count > 0
            ? [$"{from} ORDER BY {string.Join(", ", order)} LIMIT {wanted - (wanted / 2)}", $"{from} ORDER BY {string.Join(", ", order.Select(static o => $"{o} DESC"))} LIMIT {wanted / 2}"]
            : [$"{from} LIMIT {wanted + 1}"];

        var names = columns.ConvertAll(static c => c[0]!);
        var sample = new RowSample(asset, wanted, maxBytes);
        foreach (var question in questions)
        {
            // Each half of a large table gets half of the room.
            var room = sample.Count == 0 && questions.Length > 1 ? maxBytes / 2 : maxBytes;
            var used = 0;
            await foreach (var row in RowsAsync(connection, question, cancellationToken))
            {
                var isCut = false;
                var cells = new string?[row.Length];
                for (var i = 0; i < row.Length; i++)
                {
                    var value = row[i] is byte[] bytes ? DatabaseServer.Text(bytes.AsSpan(0, Math.Min(bytes.Length, DatabaseServer.LongestValue))) : (string?)row[i];
                    isCut |= (value is null && row[i] is not null) || value?.Length > DatabaseServer.LongestValue || row[i] is byte[] { Length: > DatabaseServer.LongestValue };
                    cells[i] = value?.Length > DatabaseServer.LongestValue ? value[..DatabaseServer.LongestValue] : value;
                }

                var line = SqlText.Row(names, cells);
                sample.Add(line, isCut);
                used += line.Length;
                if (sample.IsFull || used >= room) break;
            }
        }

        return sample.Finish(isPart: isLarge);
    }

    /// <summary>Quotes a name as MySQL does. A quote inside it is written twice, and nothing else in it means anything.</summary>
    private static string Quote(string name) => $"`{name.Replace("`", "``", StringComparison.Ordinal)}`";

    // ─── The connection ──────────────────────────────────────────────────────

    private const string MariaDb = "MariaDB";

    private static string Product(MySqlConnection connection) => connection.ServerVersion.Contains(MariaDb, StringComparison.OrdinalIgnoreCase) ? MariaDb : "MySQL";

    private static DatabaseAddress Address(SourceSettings settings) => DatabaseAddress.Parse(settings.EndpointUrl, DefaultPort, "mysql", "mariadb");

    internal static async Task<MySqlConnection> OpenAsync(SourceSettings settings, DatabaseAddress server, CancellationToken cancellationToken)
    {
        var (user, password) = DatabaseServer.Account(settings);
        var builder = new MySqlConnectionStringBuilder
        {
            Server = server.Host,
            Port = (uint)server.Port,
            UserID = user,
            Password = password ?? string.Empty,

            // On this computer nothing crosses a network, so there is no other computer to be sure of.
            SslMode = server.IsThisComputer ? MySqlSslMode.Preferred : MySqlSslMode.VerifyFull,
            AllowLoadLocalInfile = false,
            AllowPublicKeyRetrieval = false,
            ApplicationName = "Riffle",
            Pooling = false,
            ConnectionTimeout = 15,
            DefaultCommandTimeout = 120,
        };
        for (var tries = 0; ; tries++)
        {
            var connection = new MySqlConnection(builder.ConnectionString);
            try
            {
                await connection.OpenAsync(cancellationToken);
                await using var setup = connection.CreateCommand();
                setup.CommandText = $"SET SESSION TRANSACTION READ ONLY; SET SESSION time_zone = '+00:00'; {(Product(connection) == MariaDb ? "SET SESSION max_statement_time = 110" : "SET SESSION max_execution_time = 110000")}";
                await setup.ExecuteNonQueryAsync(cancellationToken);
                return connection;
            }
            catch (MySqlException ex) when (ex.IsTransient && tries < DatabaseServer.Waits.Length)
            {
                await connection.DisposeAsync();
                await Task.Delay(DatabaseServer.Waits[tries], cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                await connection.DisposeAsync();
                throw Explain(ex, server.Host);
            }
        }
    }

    /// <summary>Asks for rows of text. What goes with the question is sent apart from it.</summary>
    private static async Task<List<string?[]>> AskAsync(MySqlConnection connection, string sql, CancellationToken cancellationToken, params string[] values)
    {
        var rows = new List<string?[]>();
        await foreach (var row in RowsAsync(connection, sql, cancellationToken, values)) rows.Add([.. row.Select(static v => v is byte[] bytes ? Encoding.UTF8.GetString(bytes) : v is null ? null : Convert.ToString(v, CultureInfo.InvariantCulture))]);
        return rows;
    }

    private static IAsyncEnumerable<object?[]> RowsAsync(MySqlConnection connection, string sql, CancellationToken cancellationToken, params string[] values) =>
        DatabaseServer.RowsAsync(connection, sql, problem => Explain(problem, connection.DataSource), cancellationToken, values);

    /// <summary>Says in plain words what went wrong, and never repeats what the server said about a value.</summary>
    private static InvalidOperationException Explain(Exception problem, string where) => new(
        problem switch
        {
            MySqlException { ErrorCode: MySqlErrorCode.AccessDenied } => DatabaseServer.WrongPassword(where),
            MySqlException { ErrorCode: MySqlErrorCode.HostNotPrivileged } => $"{where} does not let this account sign in from Riffle's server.",
            MySqlException { ErrorCode: MySqlErrorCode.TableAccessDenied or MySqlErrorCode.ColumnAccessDenied or MySqlErrorCode.DatabaseAccessDenied } => "Riffle's account is not allowed to read it. Give it SELECT on the table.",
            MySqlException { ErrorCode: MySqlErrorCode.TooManyUserConnections or MySqlErrorCode.ConnectionCountError } => $"{where} has no connections left to give. Try again when it is less busy.",
            MySqlException { ErrorCode: MySqlErrorCode.QueryTimeout or MySqlErrorCode.CommandTimeoutExpired or MySqlErrorCode.QueryInterrupted } => "It took too long to answer, so Riffle stopped waiting.",
            _ when DatabaseServer.WhyNotReached(problem, where) is { } reason => reason,
            MySqlException when problem.Message.Contains("SSL", StringComparison.Ordinal) => DatabaseServer.NoEncryption(where),
            MySqlException { ErrorCode: MySqlErrorCode.UnableToConnectToHost } => $"Nothing answered at {where}. Check the address, and that Riffle's server can reach it.",
            MySqlException { Number: > 0 and var number } => $"The database refused the question (error {number}).",
            ArgumentException or InvalidOperationException when problem is not MySqlException => problem.Message,
            _ => $"The connection to {where} was lost.",
        },
        problem);

    // ─── Sample data ─────────────────────────────────────────────────────────

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string server = "crm-db.internal.example.gov.au:3306";
        var id = $"mysql:{source.Id}:crm";
        var readers = new PrincipalRecord($"mysql:{source.Id}:read-all", "Accounts that can read every database", "group", BroadScope: true);
        var app = new PrincipalRecord($"mysql:{source.Id}:crm_app", "crm_app (MySQL user)", "user");
        AccessGrant Grant(PrincipalRecord who, string mechanism, string target) => new($"{mechanism}:{target}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} can read it");
        DiscoveredAsset Table(string name, string key) => new(
            $"{id}:{name}", $"mysql://{server}/crm/{name}", source.Id, ConnectorTypes.MySql, id, "MySQL: crm", $"crm.{name}", $"/crm/{name}", DiscoveredAsset.RowsType,
            FixturePayloads.Utf8(FixtureContentMap[key]).Length, now, [Grant(app, "mysql-grant", $"{id}:{name}")], Encrypted: true, Metadata: new() { ["fixtureKey"] = key });
        return new ConnectorInventory(
            ConnectorTypes.MySql, source.Id, "fixture", now, [readers, app],
            [new RepositoryRecord(id, source.Id, ConnectorTypes.MySql, "MySQL: crm", $"mysql://{server}/crm", "mysql-database", true, false, true, new() { ["host"] = "crm-db.internal.example.gov.au" }, [Grant(readers, "mysql-read-all", id)], Region: source.Settings.Region ?? "ap-southeast-2")],
            [Table("customers", "my:crm:customers"), Table("regions", "my:crm:regions")],
            []);
    }
}
