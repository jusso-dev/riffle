using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only ClickHouse Analytics DB HTTP interface connector.
/// Enforces ClickHouse server-side readonly=1 on every HTTP GET query, validates every database and
/// table identifier against a strict [A-Za-z0-9_] allowlist, and samples bounded JSONEachRow (.jsonl)
/// slices for cell-isolated classification. Flags unauthenticated HTTP port 8123 instances and plaintext
/// transport; never issues INSERT, ALTER, DROP, or SET statements.
/// </summary>
public sealed class ClickHouseDbConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ClickHouseDb;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["ch:pub:payments"] =
            "{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"bank_bsb\":\"062-000\",\"account_number\":\"10482931\",\"program\":\"Regional Flood Recovery\"}\n",
        ["ch:broad:etl"] =
            "{\"marking\":\"PROTECTED // PERSONAL PRIVACY\",\"pipeline\":\"dw-night-sync\",\"connection_uri\":\"clickhouse://etl_admin:S0vereignClick99@ch-prod.agency.gov.au:9440/analytics\"}\n",
        ["ch:broad:suppliers"] =
            "{\"marking\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"staging_iam_key\":\"AKIA5RFL9K2M4P7W8X3Q\",\"supplier\":\"Southern Cross Analytics Pty Ltd\"}\n",
        ["ch:priv:metrics"] =
            "{\"metric_date\":\"2026-12-25\",\"region\":\"ap-southeast-2\",\"events_ingested\":482190,\"latency_p99_ms\":14.2}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "ClickHouse", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (user, key, isAuthenticated) = ResolveCredentials(context.Source.Settings);
            return new Question(server, () => CreateClickHouseGetRequest(BuildReadOnlyQueryUri(server, "SELECT version()"), user, key), user, NoSignIn: !isAuthenticated);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var settings = context.Source.Settings;
        var server = ResolveApiBase(settings);
        var (user, key, _) = ResolveCredentials(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateClickHouseGetRequest(uri, user, key));
        var visitor = new PagedApi(client, context, static uri => CreateClickHouseGetRequest(uri, "default", null));
        var found = new LiveInventory(context, api, "tables");
        const string NotSystem = "NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')";
        const string Tables = $"SELECT database, name, total_bytes, total_rows, toUnixTimestamp(metadata_modification_time) AS changed FROM system.tables WHERE database {NotSystem} AND NOT is_temporary ORDER BY database, name";

        // ClickHouse is installed with a user called default that has no password.
        var open = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var table in AskAsync(visitor, Tables, CoverageRecorder.NotCounted)) open.Add($"{table.Text("database")}.{table.Text("name")}");

        // Adding rows does not change a table's own date, so the newest part of its data is used.
        var changes = new Dictionary<string, long>(StringComparer.Ordinal);
        await foreach (var part in AskAsync(api, "SELECT database, table, toUnixTimestamp(max(modification_time)) AS changed FROM system.parts WHERE active GROUP BY database, table", CoverageRecorder.NotCounted)) changes[$"{part.Text("database")}.{part.Text("table")}"] = Number(part, "changed");

        var rules = await ReadRulesAsync();
        var repositories = new Dictionary<string, RepositoryRecord>(StringComparer.Ordinal);
        await foreach (var item in AskAsync(api, Tables, CoverageScopes.Inventory, required: true))
        {
            if (found.IsFull()) break;
            if (item.Text("database") is not { } database || item.Text("name") is not { } table) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(database, StringComparison.OrdinalIgnoreCase))) continue;
            if (SqlText.Name('`', database, table) is not { } name)
            {
                SqlText.SkippedName(api, "ClickHouse");
                continue;
            }

            var id = $"clickhouse:{context.Source.Id}:{database}";
            if (!repositories.TryGetValue(database, out var repository))
            {
                repositories[database] = repository = found.Repository(
                    id, $"ClickHouse: {database}", $"clickhouse://{server.Authority}/{database}", "clickhouse-database", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
                    publicReason: open.Any(o => o.StartsWith($"{database}.", StringComparison.Ordinal)) ? "ClickHouse answers anyone who can reach it, as a user that has no password" : null, tags: new() { ["host"] = server.Host });
            }

            var target = $"{id}.{table}";
            List<AccessGrant> grants = open.Contains($"{database}.{table}") ? [found.Grant(LiveInventory.Anyone, "clickhouse-no-password", target)] : [];
            if (rules is null) grants.Add(found.Grant(new PrincipalRecord("clickhouse:permitted", "Users who ClickHouse lets read this table", "group"), "clickhouse-permission", target));
            else grants.AddRange(rules.Where(r => r.Reads(database, table)).Select(r => found.Grant(r.Who, "clickhouse-grant", target)));
            var changed = Math.Max(Number(item, "changed"), changes.GetValueOrDefault($"{database}.{table}"));
            found.Item(
                repository, target, $"{database}.{table}.jsonl", $"/{database}/{table}.jsonl", $"clickhouse://{server.Authority}/{database}/{table}", "application/x-ndjson", grants, new() { ["table"] = name, [DiscoveredAsset.RowsHeldKey] = $"{Number(item, "total_rows")}" }, Number(item, "total_bytes"),
                changed > 0 ? DateTimeOffset.FromUnixTimeSeconds(changed).ToString("O") : null);
        }

        return found.Build();

        IAsyncEnumerable<JsonElement> AskAsync(PagedApi asker, string sql, string scope, bool required = false) =>
            asker.ListAsync(BuildReadOnlyQueryUri(server, $"{sql} FORMAT JSON"), PagedApi.In("data"), NextPage.None, cancellationToken, scope, required);

        // Large numbers are sent as text.
        static long Number(JsonElement row, string column) => row.Whole(column) ?? (long.TryParse(row.Text(column), out var number) ? number : 0);

        // Null when this user may not see who has access.
        async Task<List<(PrincipalRecord Who, Func<string, string, bool> Reads)>?> ReadRulesAsync()
        {
            if (await api.GetAsync(BuildReadOnlyQueryUri(server, "SELECT user_name, role_name, database, table, is_partial_revoke AS taken FROM system.grants WHERE access_type IN ('SELECT', 'ALL') AND column IS NULL FORMAT JSON"), cancellationToken, CoverageScopes.Identity) is not { } answer) return null;
            var holders = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            var links = new List<(string? User, string? Role, string Given)>();
            await foreach (var link in AskAsync(api, "SELECT user_name, role_name, granted_role_name AS given FROM system.role_grants", CoverageScopes.Identity)) links.Add((link.Text("user_name"), link.Text("role_name"), link.Text("given") ?? string.Empty));
            return [.. answer.Array("data").GroupBy(static g => (User: g.Text("user_name"), Role: g.Text("role_name"))).Select(group =>
            {
                var given = group.Select(static g => (Database: g.Text("database"), Table: g.Text("table"), IsTaken: Number(g, "taken") == 1)).ToList();
                var who = group.Key.User is { } name
                    ? new PrincipalRecord($"clickhouse:user:{name}", $"{name} (ClickHouse user)", "user")
                    : new PrincipalRecord($"clickhouse:role:{group.Key.Role}", $"Users with the role {group.Key.Role}", "group", MemberIds: [.. Members(group.Key.Role ?? string.Empty, [])]);
                return (who, (Func<string, string, bool>)((database, table) => given.Exists(g => !g.IsTaken && Covers(g, database, table)) && !given.Exists(g => g.IsTaken && Covers(g, database, table))));
            })];

            static bool Covers((string? Database, string? Table, bool IsTaken) rule, string database, string table) => (rule.Database is null || rule.Database == database) && (rule.Table is null || rule.Table == table);

            // A role can be given to another role.
            HashSet<string> Members(string role, HashSet<string> seen)
            {
                var members = new HashSet<string>(StringComparer.Ordinal);
                if (!seen.Add(role)) return members;
                foreach (var link in links.Where(l => l.Given == role))
                {
                    if (link.User is { } name) members.Add(found.Know(new PrincipalRecord($"clickhouse:user:{name}", $"{name} (ClickHouse user)", "user")).Id);
                    else if (link.Role is { } outer) members.UnionWith(Members(outer, seen));
                }

                return members;
            }
        }
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), bounded);
        if (!asset.Metadata.TryGetValue("table", out var table)) return [];

        var server = ResolveApiBase(context.Source.Settings);
        var (user, authKey, _) = ResolveCredentials(context.Source.Settings);
        using var client = context.CreateHttpClient();
        using var response = await RetryHelper.SendWithRetryAsync(
            client, () => CreateClickHouseGetRequest(BuildReadOnlyQueryUri(server, $"SELECT * FROM {table} LIMIT {context.SampleRows + 1} FORMAT JSONEachRow"), user, authKey), cancellationToken: cancellationToken);
        response.EnsureSuccessStatusCode();
        var text = Encoding.UTF8.GetString(await HttpContentReader.ReadUpToAsync(response.Content, bounded, cancellationToken));

        // One more row than wanted is enough to know there are more.
        var end = -1;
        for (var row = 0; row < context.SampleRows; row++)
        {
            if ((end = text.IndexOf('\n', end + 1)) < 0) break;
        }

        if (end < 0 || end + 1 >= text.Length) return Encoding.UTF8.GetBytes(text);
        asset.MarkSampled();
        asset.CountRows(context.SampleRows);
        return Encoding.UTF8.GetBytes(text[..(end + 1)]);
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var anon = new PrincipalRecord("public:clickhouse-unauth", "Unauthenticated ClickHouse HTTP Port 8123 (default user)", "anonymous", External: true, BroadScope: true);
        var analysts = new PrincipalRecord("clickhouse:role:all-analysts", "ClickHouse All BI & Reporting Users", "group", BroadScope: true);
        var secOps = new PrincipalRecord("clickhouse:role:secops-ro", "ClickHouse SecOps Read-Only Role", "service-principal", BroadScope: false);

        var unauthRepoId = $"clickhouse:{sourceId}:legacy-http-8123";
        var tlsRepoId = $"clickhouse:{sourceId}:sovereign-tls-8443";

        var anonGrants = new List<AccessGrant>
        {
            new("ch-fix-anon", anon.Id, anon.DisplayName, anon.Type, "read", "clickhouse-unauthenticated-http", unauthRepoId,
                "Legacy ClickHouse HTTP port 8123 allows unauthenticated default queries over plaintext HTTP", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("ch-fix-broad", analysts.Id, analysts.DisplayName, analysts.Type, "read", "clickhouse-rbac-broad", tlsRepoId,
                "Broad BI analyst role has SELECT across telemetry and supplier tables"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("ch-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "clickhouse-rbac-readonly", tlsRepoId,
                "Scoped SecOps readonly=1 ClickHouse role over TLS 1.3"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.ClickHouseDb, "ClickHouse Legacy Warehouse (HTTP 8123)",
                "http://ch-legacy.internal.gov.au:8123/", "clickhouse-cluster", false, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-grants", ["region"] = region },
                anonGrants, Region: region, EncryptionDetails: "Plaintext HTTP without TLS", PublicAccessReason: "Unauthenticated default user active on HTTP port 8123"),
            new(tlsRepoId, sourceId, ConnectorTypes.ClickHouseDb, "ClickHouse Sovereign Analytics (TLS 8443)",
                "https://ch-sovereign.internal.gov.au:8443/", "clickhouse-cluster", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-bi", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 with RBAC readonly=1 profile"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"clickhouse:{sourceId}:citizen_grants.payments_export",
                CanonicalUri: "clickhouse://ch-legacy.internal.gov.au:8123/citizen_grants/payments_export",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ClickHouseDb,
                RepositoryId: unauthRepoId,
                RepositoryName: "ClickHouse Legacy Warehouse (HTTP 8123)",
                Name: "citizen_grants.payments_export.jsonl",
                Path: "/citizen_grants/citizen_grants.payments_export.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["ch:pub:payments"]).Length,
                LastModifiedAt: now,
                Grants: anonGrants,
                OwnerDisplayName: "Grants Data Engineering",
                DeclaredLabel: "OFFICIAL",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ch:pub:payments", ["region"] = region }),
            new(
                Id: $"clickhouse:{sourceId}:telemetry.etl_connectors",
                CanonicalUri: "clickhouse://ch-sovereign.internal.gov.au:8443/telemetry/etl_connectors",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ClickHouseDb,
                RepositoryId: tlsRepoId,
                RepositoryName: "ClickHouse Sovereign Analytics (TLS 8443)",
                Name: "telemetry.etl_connectors.jsonl",
                Path: "/telemetry/telemetry.etl_connectors.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["ch:broad:etl"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Analytics Platform",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ch:broad:etl", ["region"] = region }),
            new(
                Id: $"clickhouse:{sourceId}:finance.supplier_ledger",
                CanonicalUri: "clickhouse://ch-sovereign.internal.gov.au:8443/finance/supplier_ledger",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ClickHouseDb,
                RepositoryId: tlsRepoId,
                RepositoryName: "ClickHouse Sovereign Analytics (TLS 8443)",
                Name: "finance.supplier_ledger.jsonl",
                Path: "/finance/finance.supplier_ledger.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["ch:broad:suppliers"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Finance Analytics",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ch:broad:suppliers", ["region"] = region }),
            new(
                Id: $"clickhouse:{sourceId}:governance.metric_rollups",
                CanonicalUri: "clickhouse://ch-sovereign.internal.gov.au:8443/governance/metric_rollups",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ClickHouseDb,
                RepositoryId: tlsRepoId,
                RepositoryName: "ClickHouse Sovereign Analytics (TLS 8443)",
                Name: "governance.metric_rollups.jsonl",
                Path: "/governance/governance.metric_rollups.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["ch:priv:metrics"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ch:priv:metrics", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.ClickHouseDb,
            sourceId,
            "fixture",
            now,
            [anon, analysts, secOps],
            repositories,
            assets,
            []);
    }

    private static (string User, string? Key, bool IsAuthenticated) ResolveCredentials(SourceSettings settings)
    {
        var envVar = !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? settings.DelegatedTokenEnvVar.Trim()
            : settings.ClientSecretEnvVar?.Trim();
        var user = !string.IsNullOrWhiteSpace(settings.UsernameEnvVar)
            ? (Environment.GetEnvironmentVariable(settings.UsernameEnvVar.Trim())?.Trim() ?? "default")
            : "default";

        if (string.IsNullOrWhiteSpace(envVar))
        {
            return (user, null, false);
        }

        var key = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(key))
        {
            throw new InvalidOperationException($"ClickHouse credential environment variable '{envVar}' is not set.");
        }

        return (user, key.Trim(), true);
    }

    private static Uri BuildReadOnlyQueryUri(Uri apiBase, string sql, int? maxResultRows = null)
    {
        var sb = new StringBuilder("?readonly=1");
        if (maxResultRows is > 0)
        {
            sb.Append("&max_result_rows=").Append(maxResultRows.Value);
        }
        sb.Append("&query=").Append(Uri.EscapeDataString(sql));
        return new Uri(apiBase, sb.ToString());
    }

    private static HttpRequestMessage CreateClickHouseGetRequest(Uri uri, string user, string? key)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (!string.IsNullOrWhiteSpace(key))
        {
            req.Headers.TryAddWithoutValidation("X-ClickHouse-User", user);
            req.Headers.TryAddWithoutValidation("X-ClickHouse-Key", key);
        }
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
