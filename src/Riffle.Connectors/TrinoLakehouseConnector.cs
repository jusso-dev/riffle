using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Trino / Presto SQL Federated Lakehouse Inspector.
/// Uses ONLY GET /v1/info and read-only SQL statements (SHOW CATALOGS, information_schema.tables,
/// and bounded SELECT * LIMIT N) guarded by EnsureReadOnlySql and strict [A-Za-z0-9_] identifier
/// allowlisting. Converts columnar results via zero-reflection Utf8JsonWriter into cell-isolated
/// .jsonl slices; flags unauthenticated coordinators (X-Trino-User spoofing) and plaintext HTTP.
/// </summary>
public sealed class TrinoLakehouseConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.TrinoLakehouse;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["trino:unauth:grants"] =
            "{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"bank_bsb\":\"062-000\",\"account_number\":\"10482931\"}\n",
        ["trino:broad:payroll"] =
            "{\"marking\":\"PROTECTED // PERSONAL PRIVACY\",\"ndis_participant_id\":\"431 555 219\",\"export_iam_key\":\"AKIA5RFL9K2M4P7W8X3Q\"}\n",
        ["trino:broad:vendors"] =
            "{\"marking\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"erp_dsn\":\"postgresql://trino_ro:S3cur3Trino99!@pg-syd.internal:5432/erp\"}\n",
        ["trino:priv:agg"] =
            "{\"report_month\":\"2026-12\",\"region\":\"ap-southeast-2\",\"total_scans\":142,\"avg_posture\":88}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public static void EnsureReadOnlySql(string sql)
    {
        if (string.IsNullOrWhiteSpace(sql))
        {
            throw new ArgumentException("Trino SQL query cannot be empty.");
        }

        var trimmed = sql.TrimStart();
        if (!(trimmed.StartsWith("SELECT ", StringComparison.OrdinalIgnoreCase) ||
              trimmed.StartsWith("SHOW ", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Trino connector permits strictly read-only SELECT and SHOW queries only.");
        }

        if (trimmed.Contains(';') || trimmed.Contains("--", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Multi-statement or commented SQL is forbidden in Trino read-only mode.");
        }
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Trino", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (user, signIn, isAuthenticated) = ResolveCredentials(context.Source.Settings);
            return new Question(
                server, () => CreateTrinoStatementRequest(new Uri(server, "v1/statement"), user, signIn, "SELECT 1"), user, NoSignIn: !isAuthenticated,
                Problem: static answer => answer.Object("error")?.Text("message") is { } problem ? $"Trino refused. {problem}" : null);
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
        var (user, authHeader, _) = ResolveCredentials(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateTrinoGetRequest(uri, user, authHeader));
        var found = new LiveInventory(context, api, "tables");

        // Without a way to sign in, Trino believes any name it is given.
        var visitor = new PagedApi(client, context, uri => CreateTrinoGetRequest(uri, user, null));
        var isOpen = await AskAsync(visitor, server, user, null, "SELECT 1", CoverageRecorder.NotCounted, cancellationToken) is not null;

        var catalogs = await AskAsync(api, server, user, authHeader, "SHOW CATALOGS", CoverageScopes.Inventory, cancellationToken) ?? throw new HttpRequestException("Trino did not list its catalogues.");
        foreach (var catalog in catalogs.Rows.Select(static row => row[0].ToString()))
        {
            if (found.IsFull()) break;

            // These two describe Trino itself.
            if (catalog is "system" or "jmx" || !IsWanted(catalog, null)) continue;
            if (SqlText.Name('"', catalog) is not { } quoted)
            {
                SqlText.SkippedName(api, "Trino");
                continue;
            }

            var id = $"trino:{context.Source.Id}:{catalog}";
            var repository = found.Repository(
                id, $"Trino: {catalog}", $"trino://{server.Authority}/{catalog}", "trino-catalog", isOpen ? [found.Grant(LiveInventory.Anyone, "trino-no-sign-in", id)] : [], encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "Trino answers anyone who can reach it, under any name they give" : null, tags: new() { ["host"] = server.Host });

            // Only some kinds of storage keep a list of who can read each table.
            var stated = await AskAsync(api, server, user, authHeader, $"SELECT table_schema, table_name, grantee, grantee_type FROM {quoted}.information_schema.table_privileges WHERE privilege_type = 'SELECT'", CoverageRecorder.NotCounted, cancellationToken);
            var readers = (stated?.Rows ?? []).ToLookup(static r => $"{r[0]}.{r[1]}", static r => (Name: r[2].ToString(), Kind: r[3].ToString()));
            var tables = await AskAsync(api, server, user, authHeader, $"SELECT table_schema, table_name FROM {quoted}.information_schema.tables WHERE table_schema <> 'information_schema'", CoverageScopes.Inventory, cancellationToken);
            foreach (var row in tables?.Rows ?? [])
            {
                if (found.IsFull()) break;
                var (schema, table) = (row[0].ToString(), row[1].ToString());
                if (!IsWanted(catalog, schema)) continue;
                if (SqlText.Name('"', catalog, schema, table) is not { } name)
                {
                    SqlText.SkippedName(api, "Trino");
                    continue;
                }

                var target = $"{id}.{schema}.{table}";
                var grants = readers[$"{schema}.{table}"].Select(r => found.Grant(Reader(r.Name, r.Kind), "trino-table-grant", target)).ToList();
                if (grants.Count == 0 && !isOpen) grants.Add(found.Grant(new PrincipalRecord("trino:permitted", "People who Trino lets read this table", "group"), "trino-permission", target));
                found.Item(repository, target, $"{catalog}.{schema}.{table}.jsonl", $"/{catalog}/{schema}/{table}.jsonl", $"trino://{server.Authority}/{catalog}/{schema}/{table}", "application/x-ndjson", grants, new() { ["table"] = name });
            }
        }

        return found.Build();

        bool IsWanted(string catalog, string? schema) => settings.IncludeSites is not { Count: > 0 } wanted || wanted.Select(static w => w.Trim()).Any(w =>
            w.Equals(catalog, StringComparison.OrdinalIgnoreCase) || (schema is null ? !w.Contains('.', StringComparison.Ordinal) || w.StartsWith($"{catalog}.", StringComparison.OrdinalIgnoreCase) : w.Equals(schema, StringComparison.OrdinalIgnoreCase) || w.Equals($"{catalog}.{schema}", StringComparison.OrdinalIgnoreCase)));

        static PrincipalRecord Reader(string name, string kind) => kind == "ROLE"
            ? new PrincipalRecord($"trino:role:{name}", name.Equals("public", StringComparison.OrdinalIgnoreCase) ? "Everyone who can use Trino" : $"People with the role {name}", "group", BroadScope: name.Equals("public", StringComparison.OrdinalIgnoreCase) || PrincipalNaming.LooksOrganisationWide(name))
            : new PrincipalRecord($"trino:user:{name}", name, "user");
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
        var (user, authHeader, _) = ResolveCredentials(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateTrinoGetRequest(uri, user, authHeader));
        var answer = await AskAsync(api, server, user, authHeader, $"SELECT * FROM {table} LIMIT {context.SampleRows + 1}", CoverageScopes.Content, cancellationToken) ?? throw new HttpRequestException("Trino did not return the rows of the table.");
        if (answer.Rows.Count > context.SampleRows) asset.MarkSampled();
        var text = new StringBuilder();
        foreach (var row in answer.Rows.Take(context.SampleRows))
        {
            SqlText.AppendRow(text, answer.Columns, row);
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private sealed record Answer(List<string> Columns, List<List<JsonElement>> Rows);

    /// <summary>Asks a question that only reads, and follows the answer to its end. Returns null when Trino would not answer.</summary>
    private static async Task<Answer?> AskAsync(PagedApi api, Uri server, string user, AuthenticationHeaderValue? auth, string sql, string scope, CancellationToken ct)
    {
        EnsureReadOnlySql(sql);
        var answer = new Answer([], []);
        var isAnswered = false;
        await foreach (var page in api.QueryAsync(
            new Uri(server, "v1/statement"), sql, (uri, body) => body.Length > 0 ? CreateTrinoStatementRequest(uri, user, auth, body) : CreateTrinoGetRequest(uri, user, auth), static root => [root],
            root => root.Text("nextUri") is { Length: > 0 } next && Uri.TryCreate(next, UriKind.Absolute, out var address) ? (PagedApi.OnThisServer(server, address), string.Empty) : null, ct, scope))
        {
            if (page.Object("error") is { } error)
            {
                if (scope != CoverageRecorder.NotCounted) api.Missed(scope, $"Trino could not answer a question ({error.Text("errorName") ?? "no reason given"})");
                return null;
            }

            isAnswered = true;
            if (answer.Columns.Count == 0) answer.Columns.AddRange(page.Array("columns").Select(static c => c.Text("name") ?? string.Empty));
            answer.Rows.AddRange(page.Array("data").Select(static row => row.EnumerateArray().ToList()));
        }

        return isAnswered ? answer : null;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var anon = new PrincipalRecord("public:trino-unauth", "Unauthenticated Trino Coordinator HTTP 8080 (X-Trino-User spoofing)", "anonymous", External: true, BroadScope: true);
        var analysts = new PrincipalRecord("trino:role:lakehouse-analysts", "Trino All Data Lakehouse Analysts", "group", BroadScope: true);
        var secOps = new PrincipalRecord("trino:role:secops-ro", "Trino SecOps Read-Only Role", "service-principal", BroadScope: false);

        var unauthRepoId = $"trino:{sourceId}:legacy-http-8080";
        var tlsRepoId = $"trino:{sourceId}:sovereign-tls-8443";

        var anonGrants = new List<AccessGrant>
        {
            new("trino-fix-anon", anon.Id, anon.DisplayName, anon.Type, "read", "trino-unauthenticated-http", unauthRepoId,
                "Legacy Trino HTTP 8080 coordinator permits unauthenticated X-Trino-User header queries", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("trino-fix-broad", analysts.Id, analysts.DisplayName, analysts.Type, "read", "trino-catalog-broad", tlsRepoId,
                "Broad lakehouse analyst role has unmasked SELECT across HR payroll and procurement catalogues"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("trino-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "trino-rbac-scoped", tlsRepoId,
                "Scoped SecOps OIDC/JWT Trino role over TLS 1.3"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.TrinoLakehouse, "Trino Legacy Coordinator (HTTP 8080)",
                "http://trino-legacy.internal.gov.au:8080/", "trino-coordinator", false, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-lakehouse", ["region"] = region },
                anonGrants, Region: region, EncryptionDetails: "Plaintext HTTP without TLS", PublicAccessReason: "Unauthenticated X-Trino-User access enabled on HTTP port 8080"),
            new(tlsRepoId, sourceId, ConnectorTypes.TrinoLakehouse, "Trino Sovereign Lakehouse (TLS 8443)",
                "https://trino-sovereign.internal.gov.au:8443/", "trino-coordinator", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-lakehouse", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 with JWT/OPA fine-grained access control"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"trino:{sourceId}:iceberg.citizen_grants.applications",
                CanonicalUri: "trino://trino-legacy.internal.gov.au:8080/iceberg/citizen_grants/applications",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TrinoLakehouse,
                RepositoryId: unauthRepoId,
                RepositoryName: "Trino Legacy Coordinator (HTTP 8080)",
                Name: "iceberg.citizen_grants.applications.jsonl",
                Path: "/iceberg/citizen_grants/iceberg.citizen_grants.applications.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["trino:unauth:grants"]).Length,
                LastModifiedAt: now,
                Grants: anonGrants,
                OwnerDisplayName: "Lakehouse Engineering",
                DeclaredLabel: "OFFICIAL",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "trino:unauth:grants", ["region"] = region }),
            new(
                Id: $"trino:{sourceId}:delta.hr_warehouse.payroll_summary",
                CanonicalUri: "trino://trino-sovereign.internal.gov.au:8443/delta/hr_warehouse/payroll_summary",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TrinoLakehouse,
                RepositoryId: tlsRepoId,
                RepositoryName: "Trino Sovereign Lakehouse (TLS 8443)",
                Name: "delta.hr_warehouse.payroll_summary.jsonl",
                Path: "/delta/hr_warehouse/delta.hr_warehouse.payroll_summary.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["trino:broad:payroll"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "HR Data Platform",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "trino:broad:payroll", ["region"] = region }),
            new(
                Id: $"trino:{sourceId}:postgres.procurement.vendor_master",
                CanonicalUri: "trino://trino-sovereign.internal.gov.au:8443/postgres/procurement/vendor_master",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TrinoLakehouse,
                RepositoryId: tlsRepoId,
                RepositoryName: "Trino Sovereign Lakehouse (TLS 8443)",
                Name: "postgres.procurement.vendor_master.jsonl",
                Path: "/postgres/procurement/postgres.procurement.vendor_master.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["trino:broad:vendors"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Procurement Analytics",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "trino:broad:vendors", ["region"] = region }),
            new(
                Id: $"trino:{sourceId}:iceberg.secops.posture_aggregates",
                CanonicalUri: "trino://trino-sovereign.internal.gov.au:8443/iceberg/secops/posture_aggregates",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.TrinoLakehouse,
                RepositoryId: tlsRepoId,
                RepositoryName: "Trino Sovereign Lakehouse (TLS 8443)",
                Name: "iceberg.secops.posture_aggregates.jsonl",
                Path: "/iceberg/secops/iceberg.secops.posture_aggregates.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["trino:priv:agg"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "trino:priv:agg", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.TrinoLakehouse,
            sourceId,
            "fixture",
            now,
            [anon, analysts, secOps],
            repositories,
            assets,
            []);
    }

    private static (string User, AuthenticationHeaderValue? AuthHeader, bool IsAuthenticated) ResolveCredentials(SourceSettings settings)
    {
        // Trino wants to know who is asking as well as proof of it.
        var user = settings.UsernameEnvVar?.Trim() is { Length: > 0 } variable
            ? Environment.GetEnvironmentVariable(variable)?.Trim() is { Length: > 0 } name ? name : throw new InvalidOperationException($"The environment variable '{variable}' is not set.")
            : "riffle";
        var (header, _) = SignIn.Read(settings with { UsernameEnvVar = null });
        if (header?.Scheme == "Basic") user = Encoding.UTF8.GetString(Convert.FromBase64String(header.Parameter!)).Split(':')[0];
        return (user, header, header is not null);
    }

    private static HttpRequestMessage CreateTrinoGetRequest(Uri uri, string user, AuthenticationHeaderValue? authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.TryAddWithoutValidation("X-Trino-User", user);
        if (authHeader is not null) req.Headers.Authorization = authHeader;
        return req;
    }

    private static HttpRequestMessage CreateTrinoStatementRequest(Uri uri, string user, AuthenticationHeaderValue? authHeader, string sql)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.TryAddWithoutValidation("X-Trino-User", user);
        if (authHeader is not null) req.Headers.Authorization = authHeader;
        req.Content = new StringContent(sql, Encoding.UTF8, "text/plain");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
