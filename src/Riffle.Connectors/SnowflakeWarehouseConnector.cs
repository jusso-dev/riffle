using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Snowflake SQL REST API v2 Warehouse Sampler.
/// Uses ONLY POST /api/v2/statements guarded by TrinoLakehouseConnector.EnsureReadOnlySql and strict
/// [A-Za-z0-9_] identifier allowlists (SHOW / SELECT ... LIMIT N). Never executes DDL/DML mutations.
/// Converts sampled rows into row-isolated .jsonl via zero-reflection Utf8JsonWriter, normalises
/// Snowflake cloud regions (e.g. AWS_AP_SOUTHEAST_2 -> ap-southeast-2, AWS_US_WEST_2 -> us-west-2)
/// so offshore accounts trigger Privacy Act APP 8.1 alerts, and flags broad PUBLIC / ANALYST grants.
/// </summary>
public sealed class SnowflakeWarehouseConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SnowflakeWarehouse;
    public bool ObservesLocation => true;
    public bool SharesAccounts => false;

    private static readonly HashSet<string> SystemDatabases = new(StringComparer.OrdinalIgnoreCase)
    {
        "SNOWFLAKE", "SNOWFLAKE_SAMPLE_DATA",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["sf:offshore:grants"] =
            "{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"grant_status\":\"pending\"}\n",
        ["sf:broad:payroll"] =
            "{\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"payroll_bsb\":\"062-000\",\"payroll_account\":\"10482931\",\"sync_dsn\":\"postgresql://sf_etl:S3cur3Snow99!@pg-syd.internal:5432/payroll\"}\n",
        ["sf:broad:suppliers"] =
            "{\"classification\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"stage_aws_key\":\"AKIA5RFL9K2M4P7W8X3Q\"}\n",
        ["sf:clean:secops"] =
            "{\"metric_date\":\"2026-12-25\",\"region\":\"ap-southeast-2\",\"masking_policy\":\"AU_PII_SHA256_MASK\",\"records_audited\":4820}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public static string NormaliseSnowflakeRegion(string? rawRegion)
    {
        // Some accounts put a group in front, as in PUBLIC.AWS_AP_SOUTHEAST_2.
        var norm = (rawRegion ?? string.Empty).Trim().ToUpperInvariant().Split('.')[^1];
        if (norm.StartsWith("AWS_", StringComparison.Ordinal)) norm = norm["AWS_".Length..];
        else if (norm.StartsWith("AZURE_", StringComparison.Ordinal)) norm = norm["AZURE_".Length..];
        else if (norm.StartsWith("GCP_", StringComparison.Ordinal)) norm = norm["GCP_".Length..];
        return norm.Replace('_', '-').ToLowerInvariant();
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "Snowflake", async client =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var sql = new Statements(client, new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri)), server, context.Source.Settings);
            if (await sql.AskAsync("SELECT CURRENT_REGION(), CURRENT_ROLE()", CoverageScopes.Posture, cancellationToken) is not { } answer)
            {
                HttpStatusCode? refused = sql.LastStatus is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden ? sql.LastStatus : null;
                throw new HttpRequestException($"Snowflake did not answer a simple question (HTTP {(int)sql.LastStatus}). Check that the role can use a warehouse.", null, refused);
            }

            return answer.Rows is [[_, { } role, ..], ..] ? $"Snowflake at {server.Host}, with the role {role}" : $"Snowflake at {server.Host}";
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
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var sql = new Statements(client, api, server, settings);
        var found = new LiveInventory(context, api, "tables");
        var roles = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);

        // Snowflake says where it keeps the account's data, and which role is looking.
        var about = await sql.AskAsync("SELECT CURRENT_REGION(), CURRENT_ROLE()", CoverageScopes.Posture, cancellationToken);
        var region = about?.Rows.FirstOrDefault() is [{ Length: > 0 } stated, ..] ? NormaliseSnowflakeRegion(stated) : settings.Region;
        if (about?.Rows.FirstOrDefault() is [_, "ACCOUNTADMIN" or "SECURITYADMIN", ..]) found.Warnings.Add("Riffle is signed in to Snowflake as an account administrator. Give it a role that can only read.");

        var databases = await sql.AskAsync("SHOW TERSE DATABASES", CoverageScopes.Inventory, cancellationToken) ?? throw new HttpRequestException("Snowflake did not list its databases.");
        foreach (var database in databases.Rows.Select(row => databases.Value(row, "name")).OfType<string>())
        {
            if (found.IsFull()) break;
            if (SystemDatabases.Contains(database)) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(database, StringComparison.OrdinalIgnoreCase) || w.Trim().StartsWith($"{database}.", StringComparison.OrdinalIgnoreCase))) continue;
            if (SqlText.Name('"', database) is not { } quoted)
            {
                SqlText.SkippedName(api, "Snowflake");
                continue;
            }

            var id = $"sf:{context.Source.Id}:{database}";
            var repository = found.Repository(id, $"Snowflake: {database}", $"snowflake://{server.Host}/{database}", "snowflake-database", [], tags: new() { ["host"] = server.Host }, region: region);
            var readers = await ReadersAsync(quoted);
            const string Utc = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
            var tables = await sql.AskAsync(
                $"SELECT table_schema, table_name, bytes, row_count, TO_VARCHAR(CONVERT_TIMEZONE('UTC', last_altered), {Utc}), TO_VARCHAR(CONVERT_TIMEZONE('UTC', created), {Utc}), table_owner FROM {quoted}.INFORMATION_SCHEMA.TABLES WHERE table_schema <> 'INFORMATION_SCHEMA'",
                CoverageScopes.Inventory, cancellationToken);
            foreach (var row in tables?.Rows ?? [])
            {
                if (found.IsFull()) break;
                if (row is not [{ } schema, { } table, var size, var held, var changed, var created, var owner]) continue;
                if (settings.IncludeSites is { Count: > 0 } sites && !sites.Any(w => w.Trim().Equals(database, StringComparison.OrdinalIgnoreCase) || w.Trim().Equals($"{database}.{schema}", StringComparison.OrdinalIgnoreCase))) continue;
                if (SqlText.Name('"', database, schema, table) is not { } name)
                {
                    SqlText.SkippedName(api, "Snowflake");
                    continue;
                }

                var target = $"{id}.{schema}.{table}";
                var grants = new List<AccessGrant>();
                foreach (var (role, permission) in readers.GetValueOrDefault((schema, table)) ?? []) grants.Add(found.Grant(await RoleAsync(role), "snowflake-role", target, permission));
                found.Item(
                    repository, target, $"{database}.{schema}.{table}.jsonl", $"/{database}/{schema}/{table}.jsonl", $"snowflake://{server.Host}/{database}/{schema}/{table}", "application/x-ndjson", grants,
                    new() { ["table"] = name, [DiscoveredAsset.RowsHeldKey] = held ?? string.Empty }, long.TryParse(size, out var bytes) ? bytes : 0, changed, created, owner);
            }
        }

        return found.Build();

        // Which roles can read each table. Owning a table includes reading it.
        async Task<Dictionary<(string Schema, string Table), Dictionary<string, string>>> ReadersAsync(string database)
        {
            var all = new Dictionary<(string, string), Dictionary<string, string>>();
            var answer = await sql.AskAsync($"SELECT table_schema, table_name, grantee, privilege_type FROM {database}.INFORMATION_SCHEMA.TABLE_PRIVILEGES WHERE privilege_type IN ('SELECT', 'OWNERSHIP')", CoverageScopes.Identity, cancellationToken);
            foreach (var row in answer?.Rows ?? [])
            {
                if (row is not [{ } schema, { } table, { } role, { } privilege]) continue;
                if (!all.TryGetValue((schema, table), out var roles)) all[(schema, table)] = roles = new(StringComparer.Ordinal);
                if (privilege == "OWNERSHIP" || !roles.ContainsKey(role)) roles[role] = privilege == "OWNERSHIP" ? "admin" : "read";
            }

            return all;
        }

        // Everyone given a role, or given another role that includes it.
        async Task<PrincipalRecord> RoleAsync(string role)
        {
            if (roles.TryGetValue(role, out var known)) return known;
            if (role == "PUBLIC") return roles[role] = new PrincipalRecord("sf:role:PUBLIC", "Everyone in the Snowflake account", "group", BroadScope: true);

            // Kept before looking further, so that roles which include each other do not go round for ever.
            roles[role] = new PrincipalRecord($"sf:role:{role}", $"People with the Snowflake role {role}", "group", BroadScope: PrincipalNaming.LooksOrganisationWide(role));
            if (SqlText.Name('"', role) is not { } quoted || await sql.AskAsync($"SHOW GRANTS OF ROLE {quoted}", CoverageScopes.Identity, cancellationToken) is not { } answer) return roles[role];
            var members = new HashSet<string>(StringComparer.Ordinal);
            foreach (var row in answer.Rows)
            {
                if (answer.Value(row, "grantee_name") is not { Length: > 0 } name) continue;
                if (answer.Value(row, "granted_to") == "USER") members.Add(found.Know(new PrincipalRecord($"sf:user:{name}", name, "user")).Id);
                else if (answer.Value(row, "granted_to") == "ROLE") members.UnionWith((await RoleAsync(name)).MemberIds ?? []);
            }

            return roles[role] = roles[role] with { MemberIds = [.. members], MemberCount = members.Count };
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

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var sql = new Statements(client, api, ResolveApiBase(context.Source.Settings), context.Source.Settings);
        var answer = await sql.AskAsync($"SELECT * FROM {table} LIMIT {context.SampleRows + 1}", CoverageScopes.Content, cancellationToken) ?? throw new HttpRequestException("Snowflake did not return the rows of the table.");
        if (answer.Rows.Count > context.SampleRows)
        {
            asset.MarkSampled();
            asset.CountRows(context.SampleRows);
        }

        var text = new StringBuilder();
        foreach (var row in answer.Rows.Take(context.SampleRows))
        {
            SqlText.AppendRow(text, answer.Columns, row);
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private sealed record Answer(List<string> Columns, List<List<string?>> Rows)
    {
        public string? Value(List<string?> row, string column)
        {
            var index = Columns.FindIndex(c => c.Equals(column, StringComparison.OrdinalIgnoreCase));
            return index >= 0 && index < row.Count ? row[index] : null;
        }
    }

    /// <summary>Asks Snowflake questions that only read, and waits for the whole answer.</summary>
    private sealed class Statements(HttpClient client, PagedApi api, Uri server, SourceSettings settings)
    {
        private readonly (string Token, string Type, string Identity) _signIn = ResolveRequiredToken(settings);

        public HttpStatusCode LastStatus { get; private set; }

        /// <summary>Returns null when Snowflake would not answer, which is recorded.</summary>
        public async Task<Answer?> AskAsync(string sql, string scope, CancellationToken ct)
        {
            TrinoLakehouseConnector.EnsureReadOnlySql(sql);
            var root = await SendAsync(new Uri(server, "api/v2/statements"), BuildStatementPayload(sql), scope, ct);

            // A slow question is answered later, at an address of its own.
            while (root is { } waiting && !waiting.Has("resultSetMetaData") && waiting.Text("statementStatusUrl") is { Length: > 0 } later)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), ct);
                root = await SendAsync(PagedApi.OnThisServer(server, new Uri(later, UriKind.RelativeOrAbsolute)), null, scope, ct);
            }

            if (root?.Object("resultSetMetaData") is not { } about) return null;
            var rows = new List<List<string?>>();
            AddRows(root.Value);

            // Long answers come in parts, and the first part says how many there are.
            var parts = about.Array("partitionInfo").Count();
            for (var part = 1; part < parts && root?.Text("statementHandle") is { } handle; part++)
            {
                if (await SendAsync(new Uri(server, $"api/v2/statements/{handle}?partition={part}"), null, scope, ct) is not { } more)
                {
                    api.Missed(scope, "Part of an answer from Snowflake could not be read, so some of it is missing");
                    break;
                }

                AddRows(more);
            }

            return new Answer([.. about.Array("rowType").Select(static c => c.Text("name") ?? string.Empty)], rows);

            void AddRows(JsonElement answer) => rows.AddRange(answer.Array("data").Select(static row => row.EnumerateArray().Select(static cell => cell.ValueKind == JsonValueKind.Null ? null : cell.ToString()).ToList()));
        }

        private async Task<JsonElement?> SendAsync(Uri uri, string? body, string scope, CancellationToken ct)
        {
            using var response = await RetryHelper.SendWithRetryAsync(
                client,
                () =>
                {
                    var request = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, uri).ForCoverage(scope);
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _signIn.Token);
                    request.Headers.TryAddWithoutValidation("X-Snowflake-Authorization-Token-Type", _signIn.Type);
                    if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, "application/json");
                    return request;
                },
                cancellationToken: ct);
            LastStatus = response.StatusCode;
            if (!response.IsSuccessStatusCode) return null;

            // Every part after the first is compressed.
            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            await using var plain = response.Content.Headers.ContentEncoding.Contains("gzip") ? new GZipStream(stream, CompressionMode.Decompress) : stream;
            using var doc = await JsonDocument.ParseAsync(plain, cancellationToken: ct);
            return doc.RootElement.Clone();
        }
    }

    private static string BuildStatementPayload(string sql)
    {
        using var ms = new MemoryStream(256);
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("statement", sql);
            w.WriteNumber("timeout", 30);
            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static (string Token, string TokenType, string Identity) ResolveRequiredToken(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_SNOWFLAKE_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Snowflake token environment variable '{envVar}' is not set.");
        }

        var token = raw.Trim();
        var tokenType = token.StartsWith("eyJ", StringComparison.Ordinal) && token.Count(static c => c == '.') == 2
            ? "KEYPAIR_JWT"
            : "OAUTH";
        return (token, tokenType, $"snowflake-token-env:{envVar} ({tokenType})");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var onshoreRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var biUser = new PrincipalRecord("sf:user:claire.nguyen", "Claire Nguyen (BI Analyst)", "user", Email: "claire.nguyen@agency.gov.au");
        var publicRole = new PrincipalRecord("sf:role:PUBLIC", "Snowflake PUBLIC Role (All Account Users)", "group", MemberIds: [biUser.Id], BroadScope: true);
        var analystRole = new PrincipalRecord("sf:role:ANALYST_ALL", "Snowflake ANALYST_ALL Role", "group", MemberIds: [biUser.Id], BroadScope: true);
        var secOpsRole = new PrincipalRecord("sf:role:SECOPS_RO", "Snowflake Scoped SecOps Read-Only Role", "service-principal", BroadScope: false);

        var offshoreRepoId = $"sf:{sourceId}:offshore-us-west-2";
        var sydRepoId = $"sf:{sourceId}:sovereign-sydney";

        var publicGrants = new List<AccessGrant>
        {
            new("sf-fix-pub", publicRole.Id, publicRole.DisplayName, publicRole.Type, "read", "snowflake-public-schema", offshoreRepoId,
                "Offshore US staging replica grants SELECT on STAGING.PUBLIC.GRANTS_APPLICANTS to PUBLIC role"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("sf-fix-broad", analystRole.Id, analystRole.DisplayName, analystRole.Type, "read", "snowflake-analyst-grant", sydRepoId,
                "Broad ANALYST_ALL role can query unmasked payroll and supplier tables"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("sf-fix-sec", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "read", "snowflake-masked-scoped", sydRepoId,
                "Scoped SecOps role reading masked audit metrics with Dynamic Data Masking active"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(offshoreRepoId, sourceId, ConnectorTypes.SnowflakeWarehouse, "Snowflake Staging Account (AWS us-west-2 Offshore)",
                "https://agencyau-staging.us-west-2.snowflakecomputing.com/", "snowflake-warehouse", true, false, false,
                new Dictionary<string, string> { ["account"] = "agencyau-staging", ["region"] = "us-west-2" },
                publicGrants, Region: "us-west-2", EncryptionDetails: "AES-256 Tri-Secret Secure (US West Oregon)"),
            new(sydRepoId, sourceId, ConnectorTypes.SnowflakeWarehouse, "Snowflake Sovereign Warehouse (AWS Sydney ap-southeast-2)",
                "https://agencyau-syd.ap-southeast-2.snowflakecomputing.com/", "snowflake-warehouse", true, false, true,
                new Dictionary<string, string> { ["account"] = "agencyau-syd", ["region"] = onshoreRegion },
                secGrants, Region: onshoreRegion, EncryptionDetails: "AES-256 Tri-Secret Secure (AWS Sydney KMS)"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"sf:{sourceId}:staging-grants",
                CanonicalUri: "snowflake://agencyau-staging.us-west-2.snowflakecomputing.com/STAGING/PUBLIC/GRANTS_APPLICANTS",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SnowflakeWarehouse,
                RepositoryId: offshoreRepoId,
                RepositoryName: repositories[0].Name,
                Name: "staging-public-grants.jsonl",
                Path: "/STAGING/PUBLIC/staging-public-grants.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sf:offshore:grants"]).Length,
                LastModifiedAt: now,
                Grants: publicGrants,
                OwnerDisplayName: "Snowflake Schema: STAGING.PUBLIC",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sf:offshore:grants", ["region"] = "us-west-2" }),
            new(
                Id: $"sf:{sourceId}:prod-payroll",
                CanonicalUri: "snowflake://agencyau-syd.ap-southeast-2.snowflakecomputing.com/PROD_HR/PAYROLL/STAFF_BANKING",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SnowflakeWarehouse,
                RepositoryId: sydRepoId,
                RepositoryName: repositories[1].Name,
                Name: "prod-hr-payroll.jsonl",
                Path: "/PROD_HR/PAYROLL/prod-hr-payroll.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sf:broad:payroll"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Snowflake Schema: PROD_HR.PAYROLL",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sf:broad:payroll", ["region"] = onshoreRegion }),
            new(
                Id: $"sf:{sourceId}:prod-suppliers",
                CanonicalUri: "snowflake://agencyau-syd.ap-southeast-2.snowflakecomputing.com/PROD_FIN/AP/SUPPLIERS",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SnowflakeWarehouse,
                RepositoryId: sydRepoId,
                RepositoryName: repositories[1].Name,
                Name: "prod-finance-suppliers.jsonl",
                Path: "/PROD_FIN/AP/prod-finance-suppliers.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sf:broad:suppliers"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Snowflake Schema: PROD_FIN.AP",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sf:broad:suppliers", ["region"] = onshoreRegion }),
            new(
                Id: $"sf:{sourceId}:prod-secops-masked",
                CanonicalUri: "snowflake://agencyau-syd.ap-southeast-2.snowflakecomputing.com/SECOPS/AUDIT/MASKED_METRICS",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SnowflakeWarehouse,
                RepositoryId: sydRepoId,
                RepositoryName: repositories[1].Name,
                Name: "prod-secops-masked.jsonl",
                Path: "/SECOPS/AUDIT/prod-secops-masked.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sf:clean:secops"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "Snowflake Schema: SECOPS.AUDIT",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sf:clean:secops", ["region"] = onshoreRegion }),
        };

        return new ConnectorInventory(
            ConnectorTypes.SnowflakeWarehouse,
            sourceId,
            "fixture",
            now,
            [biUser, publicRole, analystRole, secOpsRole],
            repositories,
            assets,
            [
                "Snowflake Staging Account (AWS us-west-2) hosts unmasked Australian citizen TFNs and Medicare numbers outside approved sovereign regions (APP 8.1).",
            ]);
    }
}
