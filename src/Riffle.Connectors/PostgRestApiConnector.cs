using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only PostgreSQL / Supabase PostgREST API Sampler.
/// Uses ONLY HTTP GET requests (GET / OpenAPI schema and bounded GET /{table}?limit=N),
/// NEVER invoking RPC functions or write verbs. Detects tables exposed to unauthenticated callers
/// or the Supabase 'anon' role (disabled PostgreSQL Row-Level Security) and converts sampled rows
/// into row-isolated .jsonl for Australian PII, PSPF, and credential classification.
/// </summary>
public sealed partial class PostgRestApiConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.PostgRestApi;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["pgrest:anon:grants"] =
            "{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"rls_enabled\":false}\n",
        ["pgrest:broad:payroll"] =
            "{\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"payroll_bsb\":\"062-000\",\"payroll_account\":\"10482931\",\"sync_dsn\":\"postgresql://pgrst_sync:S3cur3Pg99!@pg-syd.internal:5432/payroll\"}\n",
        ["pgrest:ext:vendors"] =
            "{\"classification\":\"OFFICIAL: Sensitive\",\"vendor_abn\":\"51 824 753 556\",\"export_aws_key\":\"AKIA5RFL9K2M4P7W8X3Q\"}\n",
        ["pgrest:clean:metrics"] =
            "{\"metric_date\":\"2026-12-26\",\"rls_enabled\":true,\"anon_select_revoked\":true,\"rows_audited\":18420}\n",
    };

    public static bool IsSafeTableName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && SafeTableRegex().IsMatch(name.Trim());

    public static bool IsSupabaseAnonJwt(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;
        var parts = token.Trim().Split('.');
        if (parts.Length != 3) return false;
        try
        {
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            var pad = payload.Length % 4;
            if (pad == 2) payload += "==";
            else if (pad == 3) payload += "=";
            else if (pad != 0) return false;

            var bytes = Convert.FromBase64String(payload);
            using var doc = JsonDocument.Parse(bytes);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("role", out var roleEl) &&
                roleEl.ValueKind == JsonValueKind.String)
            {
                var role = roleEl.GetString();
                return string.Equals(role, "anon", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(role, "web_anon", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch
        {
            // Malformed or opaque non-JWT token; treat as non-anon bearer.
        }

        return false;
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "PostgREST", _ =>
        {
            var server = WebDavStoreConnector.ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (token, identity) = ResolveOptionalToken(context.Source.Settings);
            var schema = ResolveSchema(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "/"), token, schema, openApi: true), identity, NoSignIn: string.IsNullOrWhiteSpace(token) || IsSupabaseAnonJwt(token));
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
        var server = WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (token, _) = ResolveOptionalToken(settings);
        var schema = ResolveSchema(settings);
        var wanted = settings.TableAllowlist is { Count: > 0 } ? settings.TableAllowlist : settings.IncludeSites;
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token, schema, openApi: uri == server));

        // Supabase hands its "anon" key to every visitor, so what that key can read, anyone can.
        var visitor = new PagedApi(client, context, uri => CreateGetRequest(uri, IsSupabaseAnonJwt(token) ? token : null, schema, openApi: false));
        var found = new LiveInventory(context, api, "tables");
        var tables = ParseOpenApiTables((await api.GetAsync(server, cancellationToken))?.GetRawText() ?? "{}");

        var open = new HashSet<string>(StringComparer.Ordinal);
        foreach (var table in tables)
        {
            // A table that is protected row by row answers a visitor too, but with nothing in it.
            await foreach (var _ in visitor.ListAsync(new Uri(server, $"{Uri.EscapeDataString(table)}?limit=1"), PagedApi.Array, NextPage.None, cancellationToken, CoverageRecorder.NotCounted)) open.Add(table);
        }

        var id = $"pgrest:{context.Source.Id}:{schema}";
        var repository = found.Repository(
            id, $"PostgREST: {server.Host}/{schema}", server.AbsoluteUri, "postgrest-schema", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: tables.Count > 0 && open.Count == tables.Count ? "Every table can be read by anyone, without signing in" : null, tags: new() { ["host"] = server.Host, ["schema"] = schema });
        foreach (var table in tables)
        {
            if (found.IsFull()) break;
            if (wanted is { Count: > 0 } && !wanted.Any(w => w.Trim().Equals(table, StringComparison.OrdinalIgnoreCase))) continue;
            var target = $"{id}.{table}";
            List<AccessGrant> grants = open.Contains(table) ? [found.Grant(LiveInventory.Anyone, "postgrest-anonymous-read", target)] : [];
            grants.Add(found.Grant(new PrincipalRecord("pgrest:permitted", "Database roles that may read this table", "group"), "postgrest-role", target));
            found.Item(repository, target, $"{table}.jsonl", $"/{schema}/{table}.jsonl", new Uri(server, Uri.EscapeDataString(table)).AbsoluteUri, "application/x-ndjson", grants, new() { ["table"] = table });
        }

        return found.Build();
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

        var settings = context.Source.Settings;
        var server = WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (token, _) = ResolveOptionalToken(settings);
        using var client = context.CreateHttpClient();
        // One more row than wanted is enough to know there are more. The count is the database's own estimate, which costs nothing.
        using var response = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = CreateGetRequest(new Uri(server, $"{Uri.EscapeDataString(table)}?limit={context.SampleRows + 1}"), token, ResolveSchema(settings), openApi: false).ForCoverage(CoverageScopes.Content);
                request.Headers.TryAddWithoutValidation("Prefer", "count=estimated");
                return request;
            },
            cancellationToken: cancellationToken);
        response.EnsureSuccessStatusCode();
        using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var text = new StringBuilder();
        var rows = 0;
        foreach (var row in PagedApi.Array(answer.RootElement))
        {
            if (++rows > context.SampleRows)
            {
                // "0-200/3572000", or "0-200/*" when it does not know.
                var range = response.Content.Headers.NonValidated.TryGetValues("Content-Range", out var given) ? given.ToString() : string.Empty;
                asset.MarkSampled();
                asset.CountRows(context.SampleRows, long.TryParse(range[(range.LastIndexOf('/') + 1)..], out var held) ? held : null);
                break;
            }

            text.Append(row.GetRawText().ReplaceLineEndings(" ")).Append('\n');
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    public static List<string> ParseOpenApiTables(string openApiJson)
    {
        var tables = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(openApiJson);
            if (!doc.RootElement.TryGetProperty("paths", out var pathsEl) || pathsEl.ValueKind != JsonValueKind.Object)
            {
                return tables;
            }

            foreach (var prop in pathsEl.EnumerateObject())
            {
                var path = prop.Name;
                if (string.IsNullOrWhiteSpace(path) || path == "/" || path.StartsWith("/rpc/", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // Only include paths that expose a GET operation.
                if (prop.Value.ValueKind == JsonValueKind.Object && !prop.Value.TryGetProperty("get", out _))
                {
                    continue;
                }

                var candidate = path.TrimStart('/');
                if (!candidate.Contains('/', StringComparison.Ordinal))
                {
                    tables.Add(candidate);
                }
            }
        }
        catch (JsonException)
        {
            // Non-JSON or malformed OpenAPI root.
        }

        return tables;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var staleAt = DateTimeOffset.UtcNow.AddDays(-230).ToString("O");

        var anonRole = new PrincipalRecord("pgrest:role:anon", "Supabase anon / Unauthenticated PostgREST Role", "anonymous", External: true, BroadScope: true);
        var authRole = new PrincipalRecord("pgrest:role:authenticated", "Supabase authenticated Role (All Users)", "group", BroadScope: true);
        var extContractor = new PrincipalRecord("pgrest:role:contractor_ext", "External Analytics Partner (partner@vendor.example.com)", "external-guest", Email: "partner@vendor.example.com", External: true);
        var secOpsRole = new PrincipalRecord("pgrest:role:secops_ro", "PostgreSQL Scoped SecOps Auditor", "service-principal", BroadScope: false);

        var repoAnonId = $"pgrest:{source.Id}:public-anon";
        var repoPayrollId = $"pgrest:{source.Id}:public-payroll";
        var repoFinanceId = $"pgrest:{source.Id}:finance-ext";
        var repoAuditId = $"pgrest:{source.Id}:audit-hardened";

        var repos = new List<RepositoryRecord>
        {
            new(
                Id: repoAnonId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.PostgRestApi,
                Name: "PostgREST Schema: public (RLS Disabled / anon Exposed)",
                Location: "https://api-syd.agency.internal/rest/v1/public",
                Kind: "postgrest-schema",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["schema"] = "public", ["rls"] = "disabled" },
                Grants:
                [
                    new AccessGrant("pgrest-fix-anon", anonRole.Id, anonRole.DisplayName, anonRole.Type, "SELECT", "postgrest-anon-rls-disabled", repoAnonId,
                        "Table 'public.grants_applications' allows SELECT via Supabase anon key with PostgreSQL RLS disabled", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 gateway",
                PublicAccessReason: "PostgreSQL Row-Level Security disabled on public.grants_applications; anon role holds SELECT"),

            new(
                Id: repoPayrollId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.PostgRestApi,
                Name: "PostgREST Schema: payroll_staging (Plaintext HTTP & Broad Role)",
                Location: "http://pgrst-payroll.agency.internal:3000/payroll_staging",
                Kind: "postgrest-schema",
                Encrypted: false,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["schema"] = "payroll_staging", ["tls"] = "disabled" },
                Grants:
                [
                    new AccessGrant("pgrest-fix-broad", authRole.Id, authRole.DisplayName, authRole.Type, "SELECT", "postgrest-broad-authenticated", repoPayrollId,
                        "All authenticated users can query payroll_exports without row-owner RLS policy", LinkScope: "organization"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "Plaintext HTTP port 3000 without TLS termination"),

            new(
                Id: repoFinanceId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.PostgRestApi,
                Name: "PostgREST Schema: finance (External Partner Read)",
                Location: "https://api-syd.agency.internal/rest/v1/finance",
                Kind: "postgrest-schema",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["schema"] = "finance" },
                Grants:
                [
                    new AccessGrant("pgrest-fix-ext", extContractor.Id, extContractor.DisplayName, extContractor.Type, "SELECT", "postgrest-external-role", repoFinanceId,
                        "External contractor JWT role granted SELECT on finance.vendor_invoices", External: true, LinkScope: "external"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 gateway"),

            new(
                Id: repoAuditId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.PostgRestApi,
                Name: "PostgREST Schema: audit (RLS Enforced & Scoped)",
                Location: "https://api-syd.agency.internal/rest/v1/audit",
                Kind: "postgrest-schema",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["schema"] = "audit", ["rls"] = "enforced" },
                Grants:
                [
                    new AccessGrant("pgrest-fix-ro", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "SELECT", "postgrest-scoped-rls", repoAuditId,
                        "Scoped secops_ro role with FORCE ROW LEVEL SECURITY"),
                ],
                Region: "ap-southeast-2",
                EncryptionDetails: "HTTPS TLS 1.3 + PostgreSQL FORCE ROW LEVEL SECURITY"),
        };

        var assets = new List<DiscoveredAsset>
        {
            BuildFixtureAsset(source.Id, repoAnonId, repos[0].Name, "grants_applications.jsonl", "/public/grants_applications.jsonl", "https://api-syd.agency.internal/rest/v1/grants_applications", "pgrest:anon:grants", now, "public", encrypted: true,
            [
                new AccessGrant("pgrest-a1", anonRole.Id, anonRole.DisplayName, anonRole.Type, "SELECT", "postgrest-anon-rls-disabled", $"pgrest:{source.Id}:grants",
                    "Anonymous / Supabase anon role readable without RLS", External: true, Anonymous: true, LinkScope: "anonymous"),
            ]),
            BuildFixtureAsset(source.Id, repoPayrollId, repos[1].Name, "payroll_exports.jsonl", "/payroll_staging/payroll_exports.jsonl", "http://pgrst-payroll.agency.internal:3000/payroll_exports", "pgrest:broad:payroll", staleAt, "payroll_staging", encrypted: false,
            [
                new AccessGrant("pgrest-a2", authRole.Id, authRole.DisplayName, authRole.Type, "SELECT", "postgrest-broad-authenticated", $"pgrest:{source.Id}:payroll",
                    "All signed-in users can read payroll_exports rows", LinkScope: "organization"),
            ]),
            BuildFixtureAsset(source.Id, repoFinanceId, repos[2].Name, "vendor_invoices.jsonl", "/finance/vendor_invoices.jsonl", "https://api-syd.agency.internal/rest/v1/vendor_invoices", "pgrest:ext:vendors", now, "finance", encrypted: true,
            [
                new AccessGrant("pgrest-a3", extContractor.Id, extContractor.DisplayName, extContractor.Type, "SELECT", "postgrest-external-role", $"pgrest:{source.Id}:vendors",
                    "External contractor role granted SELECT", External: true, LinkScope: "external"),
            ]),
            BuildFixtureAsset(source.Id, repoAuditId, repos[3].Name, "rls_health_metrics.jsonl", "/audit/rls_health_metrics.jsonl", "https://api-syd.agency.internal/rest/v1/rls_health_metrics", "pgrest:clean:metrics", now, "audit", encrypted: true,
            [
                new AccessGrant("pgrest-a4", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "SELECT", "postgrest-scoped-rls", $"pgrest:{source.Id}:metrics",
                    "Scoped RLS-protected metrics table"),
            ]),
        };

        return new ConnectorInventory(
            ConnectorTypes.PostgRestApi,
            source.Id,
            "fixture",
            now,
            [anonRole, authRole, extContractor, secOpsRole],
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
        string schema,
        bool encrypted,
        IReadOnlyList<AccessGrant> grants)
    {
        return new DiscoveredAsset(
            Id: $"pgrest:{sourceId}:{fixtureKey}",
            CanonicalUri: uri,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.PostgRestApi,
            RepositoryId: repoId,
            RepositoryName: repoName,
            Name: name,
            Path: path,
            MimeType: "application/x-ndjson",
            SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap[fixtureKey]),
            LastModifiedAt: modifiedAt,
            Grants: grants,
            OwnerDisplayName: $"PostgREST Schema: {schema}",
            Encrypted: encrypted,
            Metadata: new Dictionary<string, string>
            {
                ["fixtureKey"] = fixtureKey,
                ["schema"] = schema,
                ["region"] = "ap-southeast-2",
            });
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? token, string schema, bool openApi)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(openApi ? "application/openapi+json" : "application/json"));
        if (!string.IsNullOrWhiteSpace(schema) && !schema.Equals("public", StringComparison.OrdinalIgnoreCase))
        {
            req.Headers.TryAddWithoutValidation("Accept-Profile", schema);
        }

        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            // Supabase gateways expect the same key in the apikey header alongside Authorization.
            req.Headers.TryAddWithoutValidation("apikey", token);
        }

        return req;
    }

    private static string ResolveSchema(SourceSettings settings)
    {
        var raw = !string.IsNullOrWhiteSpace(settings.ProjectId) ? settings.ProjectId.Trim() : "public";
        return IsSafeTableName(raw) ? raw : "public";
    }

    private static (string? Token, string Identity) ResolveOptionalToken(SourceSettings settings)
    {
        var envVar = !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? settings.DelegatedTokenEnvVar.Trim()
            : !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)
                ? settings.ClientSecretEnvVar.Trim()
                : "RIFFLE_POSTGREST_TOKEN";

        var token = Environment.GetEnvironmentVariable(envVar)?.Trim();
        if (string.IsNullOrWhiteSpace(token))
        {
            if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar) || !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)) throw new InvalidOperationException($"PostgREST token environment variable '{envVar}' is not set.");
            return (null, "unauthenticated-anon-probe");
        }

        return (token, IsSupabaseAnonJwt(token) ? $"supabase-anon-jwt ({envVar})" : $"postgrest-bearer-token ({envVar})");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeTableRegex();
}
