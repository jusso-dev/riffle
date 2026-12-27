using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Hasura GraphQL Engine Metadata &amp; Role Permissions Inspector.
/// Uses ONLY GET /v1/version and read-only POST /v1/metadata {"type":"export_metadata","args":{}}
/// (NEVER executing GraphQL mutations, SQL writes, or metadata modifications). Detects tables exposed
/// to 'anonymous'/'public' roles or unfiltered 'user' roles (filter: {}), plus hardcoded plaintext
/// database_url and remote_schema/event_trigger headers while skipping from_env/value_from_env references.
/// </summary>
public sealed class HasuraGraphqlConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.HasuraGraphql;

    private const string ExportMetadataBody = "{\"type\":\"export_metadata\",\"args\":{}}";

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["hasura:anon:grants"] =
            "# Hasura Source: grants_pg (table public.grants_applicants select_permissions role=anonymous filter={})\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "SOURCE_GRANTS_DATABASE_URL=postgresql://hasura_grants:S3cur3Hasura99!@pg-syd.internal:5432/grants\n",
        ["hasura:broad:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n" +
            "AWS_SECRET_ACCESS_KEY=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\n",
        ["hasura:ext:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "EVENT_TRIGGER_SIGNING_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\n",
        ["hasura:clean:secops"] =
            "# Scoped Hasura Metadata (from_env DSN, allowlist enabled, X-Hasura-User-Id row filter)\n" +
            "HASURA_GRAPHQL_ENABLE_ALLOWLIST=true\n" +
            "DATABASE_URL_MODE=from_env\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Hasura", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveOptionalAdminSecret(context.Source.Settings);
            return new Question(server, () => CreateExportMetadataRequest(new Uri(server, "v1/metadata"), signIn), identity, NoSignIn: signIn is null);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var server = ResolveApiBase(context.Source.Settings);
        var (secret, _) = ResolveOptionalAdminSecret(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreatePost(uri, secret, "{}"));
        var found = new LiveInventory(context, api, "settings and tables");
        var settings = new Uri(server, "v1/metadata");
        if (await AskAsync(api, settings, secret, ExportMetadataBody, CoverageScopes.Inventory, cancellationToken, required: true) is not { } metadata) return found.Build();

        // Both are tested as a visitor: the settings of the server, and then each table.
        var settingsAreOpen = secret is null || (await AskAsync(api, settings, null, ExportMetadataBody, CoverageRecorder.NotCounted, cancellationToken))?.Has("sources") == true;
        var visitorsGetIn = await AskAsync(api, new Uri(server, "v1/graphql"), null, Question("{ __typename }"), CoverageRecorder.NotCounted, cancellationToken) is { } hello && !hello.Has("errors");
        var id = $"hasura:{context.Source.Id}";
        var keeper = settingsAreOpen ? LiveInventory.Anyone : new PrincipalRecord("hasura:admin-secret", "Whoever has the Hasura admin secret", "group");
        var repository = found.Repository(
            id, $"Hasura: {server.Host}", server.AbsoluteUri, "hasura-graphql-engine", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: settingsAreOpen ? "Hasura gives anyone its settings, and full control, because it has no admin secret" : null, tags: new() { ["host"] = server.Host });

        foreach (var (name, text) in DescribeSettings(metadata))
        {
            if (found.IsFull()) break;
            found.Text(repository, $"{id}:{name}", $"{name}.env", $"/settings/{name}.env", new Uri(server, "console/settings").AbsoluteUri, "text/plain", [found.Grant(keeper, settingsAreOpen ? "hasura-no-secret" : "hasura-admin-secret", $"{id}:{name}", "admin")], text);
        }

        foreach (var source in metadata.Array("sources"))
        {
            foreach (var table in source.Array("tables"))
            {
                if (found.IsFull()) break;
                var name = ExtractTableName(table);
                var target = $"{id}:{source.Text("name")}:{name}";
                var (type, field) = NamesOf(table);
                var isOpen = settingsAreOpen || (visitorsGetIn && table.Array("select_permissions").Any() && await CanVisitorReadAsync(field));
                List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, settingsAreOpen ? "hasura-no-secret" : "hasura-visitor-role", target)] : [];
                foreach (var permission in table.Array("select_permissions"))
                {
                    if (permission.Text("role") is not { Length: > 0 } role) continue;

                    // An empty filter means every row. These two names are what Hasura's guides call everyone who has signed in.
                    var seesAll = permission.Object("permission")?.Object("filter") is { } filter && !filter.EnumerateObject().Any();
                    grants.Add(found.Grant(new PrincipalRecord($"hasura:role:{role}", $"People with the Hasura role {role}", "group", BroadScope: seesAll && role is "user" or "authenticated"), "hasura-role", target, summary: $"The role {role} can read {(seesAll ? "every row" : "some rows")} of {name}"));
                }

                grants.Add(found.Grant(keeper, settingsAreOpen ? "hasura-no-secret" : "hasura-admin-secret", target, "admin"));
                found.Item(repository, target, $"{name}.jsonl", $"/{source.Text("name")}/{name}.jsonl", new Uri(server, "console/data").AbsoluteUri, "application/x-ndjson", [.. grants.Distinct()], new() { ["type"] = type, ["field"] = field });
            }
        }

        return found.Build();

        async Task<bool> CanVisitorReadAsync(string field) =>
            await AskAsync(api, new Uri(server, "v1/graphql"), null, Question($"{{ rows: {field}(limit: 1) {{ __typename }} }}"), CoverageRecorder.NotCounted, cancellationToken) is { } answer && answer.Object("data")?.Has("rows") == true;
    }

    /// <summary>What Hasura calls the type of a table, and the question that lists its rows.</summary>
    private static (string Type, string Field) NamesOf(JsonElement table)
    {
        var place = table.Object("table");
        var name = place?.Text("name") ?? table.Text("table") ?? "table";
        var configuration = table.Object("configuration");
        var type = configuration?.Text("custom_name") is { Length: > 0 } custom ? custom : place?.Text("schema") is { } schema and not ("public" or "dbo") ? $"{schema}_{name}" : name;
        var select = configuration?.Object("custom_root_fields");
        return (type, select?.Text("select") ?? select?.Object("select")?.Text("name") ?? type);
    }

    private static string Question(string query) => $"{{\"query\":\"{JsonEncodedText.Encode(query)}\"}}";

    private static HttpRequestMessage CreatePost(Uri uri, string? secret, string body)
    {
        var request = CreateExportMetadataRequest(uri, secret);
        request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        return request;
    }

    private static async Task<JsonElement?> AskAsync(PagedApi api, Uri uri, string? secret, string body, string scope, CancellationToken ct, bool required = false)
    {
        await foreach (var answer in api.QueryAsync(uri, body, (to, text) => CreatePost(to, secret, text), static root => [root], static _ => null, ct, scope, required)) return answer;
        return null;
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (LiveInventory.ListedText(asset, bounded) is { } listed) return listed;
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var fKey) && FixtureContentMap.TryGetValue(fKey, out var fixtureBody)) return LiveInventory.Cut(FixturePayloads.Utf8(fixtureBody), bounded);
        if (!asset.Metadata.TryGetValue("type", out var type) || !asset.Metadata.TryGetValue("field", out var field)) return [];

        var (secret, _) = ResolveOptionalAdminSecret(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreatePost(uri, secret, "{}"));
        var graphql = new Uri(ResolveApiBase(context.Source.Settings), "v1/graphql");

        // Columns are plain values. Everything else on a table is a link to another table.
        var shape = await AskAsync(api, graphql, secret, Question($"{{ __type(name: \"{type}\") {{ fields {{ name type {{ kind ofType {{ kind }} }} }} }} }}"), CoverageScopes.Content, cancellationToken);
        var columns = (shape?.Object("data")?.Object("__type")?.Array("fields") ?? [])
            .Where(static f => (f.Object("type")?.Text("kind") == "NON_NULL" ? f.Object("type")?.Object("ofType") : f.Object("type"))?.Text("kind") is "SCALAR" or "ENUM").Select(static f => f.Text("name")).ToList();
        if (columns.Count == 0) throw new InvalidOperationException($"Hasura did not say which columns {type} has.");

        var answer = await AskAsync(api, graphql, secret, Question($"{{ rows: {field}(limit: {context.SampleRows + 1}) {{ {string.Join(' ', columns)} }} }}"), CoverageScopes.Content, cancellationToken);
        if (answer?.Has("errors") != false) throw new InvalidOperationException($"Hasura could not read {type}.");
        var rows = answer.Value.Object("data")?.Array("rows").ToList() ?? [];
        if (rows.Count > context.SampleRows) asset.MarkSampled();
        return LiveInventory.Cut(Encoding.UTF8.GetBytes(string.Concat(rows.Take(context.SampleRows).Select(static r => $"{r.GetRawText().ReplaceLineEndings(" ")}\n"))), bounded);
    }

    /// <summary>
    /// Everything in the settings that holds a value of its own: addresses of databases, headers sent
    /// to other services, and what timers send. A value kept in an environment variable is only named.
    /// </summary>
    internal static List<(string Name, string Text)> DescribeSettings(JsonElement metadata)
    {
        var all = new List<(string, string)>();
        foreach (var source in metadata.Array("sources"))
        {
            var text = new StringBuilder();
            if (source.Object("configuration")?.Object("connection_info")?.Text("database_url") is { Length: > 0 } address) text.Append("SOURCE_DATABASE_URL=").Append(address).Append('\n');
            foreach (var trigger in source.Array("tables").SelectMany(static t => t.Array("event_triggers")))
            {
                if (trigger.Text("webhook") is { Length: > 0 } webhook) text.Append("WEBHOOK=").Append(webhook).Append('\n');
                ExtractPlaintextHeaders(trigger, "headers", text);
            }

            Add("source", source, text);
        }

        foreach (var (list, kind) in new[] { ("remote_schemas", "remote"), ("actions", "action"), ("cron_triggers", "timer") })
        {
            foreach (var item in metadata.Array(list))
            {
                var definition = item.Object("definition") ?? item;
                var text = new StringBuilder();
                foreach (var part in new[] { "url", "handler", "webhook" })
                {
                    if (definition.Text(part) is { Length: > 0 } address) text.Append(part.ToUpperInvariant()).Append('=').Append(address).Append('\n');
                }

                ExtractPlaintextHeaders(definition, "headers", text);
                if (item.Has("payload")) text.Append("PAYLOAD=").Append(item.GetProperty("payload").GetRawText().ReplaceLineEndings(" ")).Append('\n');
                Add(kind, item, text);
            }
        }

        return all;

        void Add(string kind, JsonElement item, StringBuilder text)
        {
            if (text.Length > 0) all.Add(($"hasura-{kind}-{item.Text("name") ?? "unnamed"}", $"# Hasura {kind}: {item.Text("name")}\n{text}"));
        }
    }

    private static bool ExtractPlaintextHeaders(JsonElement parent, string propName, StringBuilder sb)
    {
        if (!parent.TryGetProperty(propName, out var headersEl) || headersEl.ValueKind != JsonValueKind.Array) return false;
        var added = false;
        foreach (var hdr in headersEl.EnumerateArray())
        {
            // Skip value_from_env references cleanly.
            if (hdr.TryGetProperty("value_from_env", out _)) continue;
            var name = hdr.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString()?.Trim() : null;
            var val = hdr.TryGetProperty("value", out var vEl) && vEl.ValueKind == JsonValueKind.String ? vEl.GetString()?.Trim() : null;
            if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(val))
            {
                sb.Append(name.Replace('-', '_')).Append('=').AppendLine(val.Replace('\n', ' '));
                added = true;
            }
        }

        return added;
    }

    private static string ExtractTableName(JsonElement tblEl)
    {
        if (tblEl.TryGetProperty("table", out var t))
        {
            if (t.ValueKind == JsonValueKind.String) return t.GetString() ?? "table";
            if (t.ValueKind == JsonValueKind.Object)
            {
                var sch = t.TryGetProperty("schema", out var sEl) && sEl.ValueKind == JsonValueKind.String ? sEl.GetString() : "public";
                var nm = t.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString() : "table";
                return $"{sch}.{nm}";
            }
        }

        return "table";
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var staleAt = DateTimeOffset.UtcNow.AddDays(-220).ToString("O");

        var anonRole = new PrincipalRecord("hasura:role:anonymous", "Hasura GraphQL 'anonymous' Role (Unauthenticated)", "anonymous", External: true, BroadScope: true);
        var userRole = new PrincipalRecord("hasura:role:user", "Hasura GraphQL 'user' Role (Unfiltered filter:{})", "group", BroadScope: true);
        var extPartner = new PrincipalRecord("hasura:ext:webhook", "External Billing Event Consumer (hooks@partner.example.com)", "external-guest", Email: "hooks@partner.example.com", External: true);
        var secOpsRole = new PrincipalRecord("hasura:role:secops_ro", "Hasura Scoped SecOps Role (Allowlist + Row Filter)", "service-principal", BroadScope: false);

        var repoAnonId = $"hasura:{source.Id}:grants-anon";
        var repoPayrollId = $"hasura:{source.Id}:payroll-broad";
        var repoBillingId = $"hasura:{source.Id}:billing-ext";
        var repoSecOpsId = $"hasura:{source.Id}:secops-clean";

        var repos = new List<RepositoryRecord>
        {
            new(
                Id: repoAnonId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.HasuraGraphql,
                Name: "Hasura Engine: grants-api (Anonymous Role & Plaintext HTTP)",
                Location: "http://hasura-grants.agency.internal:8080/v1/graphql",
                Kind: "hasura-graphql-engine",
                Encrypted: false,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["anonymousRole"] = "enabled", ["tls"] = "disabled" },
                Grants:
                [
                    new AccessGrant("hasura-fix-anon", anonRole.Id, anonRole.DisplayName, anonRole.Type, "SELECT", "hasura-anonymous-select", repoAnonId,
                        "Hasura grants 'anonymous' role unfiltered SELECT on grants_applicants with plaintext database_url", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "Plaintext HTTP port 8080 without TLS termination",
                PublicAccessReason: "Hasura select_permissions grants anonymous role unrestricted row access"),

            new(
                Id: repoPayrollId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.HasuraGraphql,
                Name: "Hasura Engine: payroll-graphql (Unfiltered 'user' Role)",
                Location: "https://payroll-gql.agency.internal/v1/graphql",
                Kind: "hasura-graphql-engine",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["filterMode"] = "unfiltered" },
                Grants:
                [
                    new AccessGrant("hasura-fix-user", userRole.Id, userRole.DisplayName, userRole.Type, "SELECT", "hasura-unfiltered-user-role", repoPayrollId,
                        "Broad 'user' role holds empty filter:{} across payroll remote schema metadata", LinkScope: "organization"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 gateway"),

            new(
                Id: repoBillingId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.HasuraGraphql,
                Name: "Hasura Engine: billing-events (External Event Trigger)",
                Location: "https://billing-gql.agency.internal/v1/graphql",
                Kind: "hasura-graphql-engine",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["eventTrigger"] = "external" },
                Grants:
                [
                    new AccessGrant("hasura-fix-ext", extPartner.Id, extPartner.DisplayName, extPartner.Type, "WEBHOOK_RECEIVE", "hasura-external-trigger", repoBillingId,
                        "Event trigger sends billing payloads to external partner with inline webhook secret", External: true, LinkScope: "external"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 gateway"),

            new(
                Id: repoSecOpsId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.HasuraGraphql,
                Name: "Hasura Engine: secops-allowlist (from_env & Row Filters)",
                Location: "https://secops-gql.agency.internal/v1/graphql",
                Kind: "hasura-graphql-engine",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["allowlist"] = "enabled", ["fromEnv"] = "true" },
                Grants:
                [
                    new AccessGrant("hasura-fix-ro", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "SELECT", "hasura-scoped-ro", repoSecOpsId,
                        "Scoped secops_ro role with X-Hasura-User-Id row filter and allowlist"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 + HASURA_GRAPHQL_ENABLE_ALLOWLIST=true"),
        };

        var assets = new List<DiscoveredAsset>
        {
            BuildFixtureAsset(source.Id, repoAnonId, repos[0].Name, "hasura-source-grants-anon.env", "/metadata/hasura-source-grants-anon.env", "http://hasura-grants.agency.internal:8080/v1/metadata#grants", "hasura:anon:grants", now, encrypted: false,
            [
                new AccessGrant("hasura-a1", anonRole.Id, anonRole.DisplayName, anonRole.Type, "SELECT", "hasura-anonymous-select", $"hasura:{source.Id}:grants",
                    "Anonymous role SELECT without row filter", External: true, Anonymous: true, LinkScope: "anonymous"),
            ]),
            BuildFixtureAsset(source.Id, repoPayrollId, repos[1].Name, "hasura-remote-payroll-schema.env", "/metadata/hasura-remote-payroll-schema.env", "https://payroll-gql.agency.internal/v1/metadata#payroll", "hasura:broad:payroll", staleAt, encrypted: true,
            [
                new AccessGrant("hasura-a2", userRole.Id, userRole.DisplayName, userRole.Type, "SELECT", "hasura-unfiltered-user-role", $"hasura:{source.Id}:payroll",
                    "Unfiltered 'user' role metadata", LinkScope: "organization"),
            ]),
            BuildFixtureAsset(source.Id, repoBillingId, repos[2].Name, "hasura-webhook-billing-trigger.env", "/metadata/hasura-webhook-billing-trigger.env", "https://billing-gql.agency.internal/v1/metadata#billing", "hasura:ext:billing", now, encrypted: true,
            [
                new AccessGrant("hasura-a3", extPartner.Id, extPartner.DisplayName, extPartner.Type, "WEBHOOK_RECEIVE", "hasura-external-trigger", $"hasura:{source.Id}:billing",
                    "External billing webhook trigger", External: true, LinkScope: "external"),
            ]),
            BuildFixtureAsset(source.Id, repoSecOpsId, repos[3].Name, "hasura-secops-from-env.env", "/metadata/hasura-secops-from-env.env", "https://secops-gql.agency.internal/v1/metadata#secops", "hasura:clean:secops", now, encrypted: true,
            [
                new AccessGrant("hasura-a4", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "SELECT", "hasura-scoped-ro", $"hasura:{source.Id}:secops",
                    "Scoped Hasura allowlist metadata"),
            ]),
        };

        return new ConnectorInventory(
            ConnectorTypes.HasuraGraphql,
            source.Id,
            "fixture",
            now,
            [anonRole, userRole, extPartner, secOpsRole],
            repos,
            assets,
            []);
    }

    private static DiscoveredAsset BuildFixtureAsset(
        string sourceId,
        string repoId,
        string repoName,
        string name,
        string path,
        string uri,
        string fixtureKey,
        string modifiedAt,
        bool encrypted,
        IReadOnlyList<AccessGrant> grants)
    {
        return new DiscoveredAsset(
            Id: $"hasura:{sourceId}:{fixtureKey}",
            CanonicalUri: uri,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.HasuraGraphql,
            RepositoryId: repoId,
            RepositoryName: repoName,
            Name: name,
            Path: path,
            MimeType: "text/plain",
            SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap[fixtureKey]),
            LastModifiedAt: modifiedAt,
            Grants: grants,
            OwnerDisplayName: "Hasura Metadata",
            Encrypted: encrypted,
            Metadata: new Dictionary<string, string>
            {
                ["fixtureKey"] = fixtureKey,
                ["region"] = "ap-southeast-2",
            });
    }

    private static HttpRequestMessage CreateExportMetadataRequest(Uri uri, string? adminSecret)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(ExportMetadataBody, Encoding.UTF8, "application/json"),
        };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(adminSecret))
        {
            req.Headers.TryAddWithoutValidation("X-Hasura-Admin-Secret", adminSecret);
        }

        return req;
    }

    private static (string? Secret, string Identity) ResolveOptionalAdminSecret(SourceSettings settings)
    {
        var envVar = !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? settings.DelegatedTokenEnvVar.Trim()
            : !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)
                ? settings.ClientSecretEnvVar.Trim()
                : "RIFFLE_HASURA_ADMIN_SECRET";

        var token = Environment.GetEnvironmentVariable(envVar)?.Trim();
        if (string.IsNullOrWhiteSpace(token) && (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar) || !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar))) throw new InvalidOperationException($"Hasura admin secret environment variable '{envVar}' is not set.");
        return string.IsNullOrWhiteSpace(token)
            ? (null, "hasura-unauthenticated-probe")
            : (token, $"hasura-admin-secret ({envVar})");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
