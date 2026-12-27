using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Neo4j Graph Database HTTP Cypher Sampler.
/// Uses ONLY Neo4j HTTP Discovery (<c>GET /</c>) and strictly read-only <c>MATCH ... RETURN ... LIMIT</c>
/// queries via <c>POST /db/{database}/tx/commit</c> guarded by <see cref="EnsureReadOnlyCypher"/> and strict
/// <c>[A-Za-z_][A-Za-z0-9_]*</c> identifier validation. Never invokes <c>CREATE</c>, <c>MERGE</c>, <c>SET</c>,
/// <c>DELETE</c>, <c>REMOVE</c>, <c>DROP</c>, <c>LOAD CSV</c>, or <c>CALL</c>.
/// Samples node properties into row-isolated <c>.jsonl</c> for zero-FP Australian PII/secret classification.
/// </summary>
public sealed partial class Neo4jGraphConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.Neo4jGraph;

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["neo4j:anon:grants"] =
                "{\"label\":\"GrantsApplicant\",\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"fallback_dsn\":\"postgresql://neo4j_grants:S3cur3Graph99!@pg-syd.internal:5432/grants\"}\n" +
                "{\"label\":\"GrantsApplicant\",\"order_id\":\"865 414 088\",\"status\":\"verified\",\"state\":\"NSW\"}\n",
            ["neo4j:broad:payroll"] =
                "{\"label\":\"PayrollEmployee\",\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"bsb\":\"062-000\",\"bank_account\":\"10482931\",\"aws_access_key_id\":\"AKIA3X9Q7M2N4P8R6T1W\"}\n",
            ["neo4j:ext:suppliers"] =
                "{\"label\":\"SupplierEntity\",\"classification\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"webhook_secret\":\"whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\"}\n",
            ["neo4j:clean:topology"] =
                "{\"label\":\"AuditTopology\",\"node_id\":\"topo-au-01\",\"region\":\"ap-southeast-2\",\"tls_required\":true}\n",
        };

    public static Uri ResolveEndpoint(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    private const string Labels = "CALL db.labels() YIELD label RETURN label";
    private const string Links = "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType";
    private const string Databases = "SHOW DATABASES YIELD name RETURN name";
    private const string Users = "SHOW USERS YIELD user, roles RETURN user, roles";
    private const string Rules = "SHOW PRIVILEGES YIELD access, action, graph, segment, role RETURN access, action, graph, segment, role";

    /// <summary>Questions about what is there and who can see it, which are the only ones sent that do not start with MATCH.</summary>
    private static readonly HashSet<string> Catalogue = new(StringComparer.Ordinal) { Labels, Links, Databases, Users, Rules };

    public static void EnsureReadOnlyCypher(string cypher)
    {
        if (string.IsNullOrWhiteSpace(cypher))
        {
            throw new ArgumentException("Cypher statement cannot be empty.");
        }

        var trimmed = cypher.Trim();
        if (Catalogue.Contains(trimmed)) return;
        if (!trimmed.StartsWith("MATCH ", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Only read-only MATCH Cypher queries are permitted.");
        }

        if (trimmed.Contains(';') || trimmed.Contains("--", StringComparison.Ordinal) || trimmed.Contains("/*", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Multi-statement or commented Cypher statements are forbidden.");
        }

        // A quoted name can be any word, such as `Grant`.
        if (ForbiddenCypherKeywordRegex().IsMatch(QuotedNameRegex().Replace(trimmed, "``")))
        {
            throw new InvalidOperationException("Mutating, administrative, or procedure-call Cypher clause rejected by read-only guard.");
        }
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Neo4j", _ =>
        {
            var server = ResolveEndpoint(context.Source.Settings);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            var database = context.Source.Settings.ProjectId?.Trim() is { Length: > 0 } chosen ? chosen : "neo4j";
            return new Question(
                server, () => CreateRequest(HttpMethod.Post, new Uri(server, $"db/{Uri.EscapeDataString(database)}/tx/commit"), signIn, BuildCypherRequestJson("MATCH (n) RETURN 1 LIMIT 1")), identity, NoSignIn: signIn is null,
                Problem: static answer => answer.Array("errors").FirstOrDefault().Text("message") is { } problem ? $"Neo4j refused. {problem}" : null);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        var settings = context.Source.Settings;
        var mode = SourceModes.IsSample(settings.Mode) ? SourceModes.Sample : SourceModes.Live;
        if (mode == "fixture")
        {
            return BuildFixtureInventory(context.Source);
        }

        var server = ResolveEndpoint(settings);
        var (authHeader, _) = ResolveAuthHeader(settings);
        using var client = CreateHttpClient(context);
        var api = new PagedApi(client, context, uri => CreateRequest(HttpMethod.Get, uri, authHeader, null));
        var found = new LiveInventory(context, api, "kinds of nodes and links");
        var wanted = (settings.TableAllowlist ?? settings.IncludeSites ?? []).Select(static w => w.Trim()).Where(static w => w.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var isCommunity = (await api.GetAsync(server, cancellationToken, CoverageRecorder.NotCounted))?.Text("neo4j_edition") == "community";
        var readers = await ReadReadersAsync();

        // Only the larger edition has more than one database.
        var databases = settings.ProjectId?.Trim() is { Length: > 0 } chosen
            ? [chosen]
            : (await AskAsync(api, server, authHeader, "system", Databases, CoverageRecorder.NotCounted, cancellationToken))?.Select(static row => row[0].ToString()).Where(static name => name != "system").ToList() ?? ["neo4j"];
        foreach (var database in databases)
        {
            var isOpen = await AskAsync(api, server, null, database, "MATCH (n) RETURN 1 LIMIT 1", CoverageRecorder.NotCounted, cancellationToken) is not null;
            var id = $"neo4j:{context.Source.Id}:{database}";
            var repository = found.Repository(
                id, $"Neo4j: {database}", $"neo4j://{server.Authority}/{database}", "neo4j-graph", isOpen ? [found.Grant(LiveInventory.Anyone, "neo4j-no-sign-in", id)] : [], encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "Neo4j answers anyone who can reach it, because its sign-in is switched off" : null, tags: new() { ["host"] = server.Host });

            // Links between nodes can hold values of their own, such as the amount of a payment.
            foreach (var (question, kind) in new[] { (Labels, "NODE"), (Links, "RELATIONSHIP") })
            {
                foreach (var row in await AskAsync(api, server, authHeader, database, question, CoverageScopes.Inventory, cancellationToken) ?? [])
                {
                    if (found.IsFull()) return found.Build();
                    if (row[0].ToString() is not { Length: > 0 } name || (wanted.Count > 0 && !wanted.Contains(name))) continue;
                    if (SqlText.Name('`', name) is not { } quoted)
                    {
                        SqlText.SkippedName(api, "Neo4j");
                        continue;
                    }

                    var target = $"{id}:{kind}:{name}";
                    var grants = readers is null
                        ? isOpen ? [] : [found.Grant(new PrincipalRecord("neo4j:permitted", "People who Neo4j lets read this", "group"), "neo4j-permission", target)]
                        : readers.Where(r => r.Reads(database, kind, name)).Select(r => found.Grant(r.Who, "neo4j-role", target)).ToList();
                    var file = $"{database}.{Slugify(name)}.jsonl";
                    found.Item(
                        repository, target, file, $"/{database}/{(kind == "NODE" ? "nodes" : "links")}/{file}", $"neo4j://{server.Authority}/{database}/{name}", "application/x-ndjson", grants,
                        new() { ["database"] = database, ["label"] = name, ["match"] = kind == "NODE" ? $"MATCH (x:{quoted})" : $"MATCH ()-[x:{quoted}]->()" });
                }
            }
        }

        return found.Build();

        // Null when this account may not see who has access.
        async Task<List<(PrincipalRecord Who, Func<string, string, string, bool> Reads)>?> ReadReadersAsync()
        {
            if (await AskAsync(api, server, authHeader, "system", Users, CoverageScopes.Identity, cancellationToken) is not { } users) return null;
            var people = users.Select(static row => (Who: new PrincipalRecord($"neo4j:user:{row[0]}", row[0].ToString(), "user"), Roles: row[1].ValueKind == JsonValueKind.Array ? row[1].EnumerateArray().Select(static r => r.ToString()).ToList() : [])).ToList();
            foreach (var (who, _) in people) found.Know(who);

            // The smaller edition has no roles, so every account can do everything.
            if (isCommunity) return [(new PrincipalRecord("neo4j:signed-in", "Everyone with an account in Neo4j", "group", MemberIds: [.. people.Select(static p => p.Who.Id)], MemberCount: people.Count, BroadScope: true), static (_, _, _) => true)];
            if (await AskAsync(api, server, authHeader, "system", Rules, CoverageScopes.Identity, cancellationToken) is not { } rules) return null;
            return [.. rules.Where(static r => r[1].ToString() is "read" or "match").GroupBy(static r => r[4].ToString()).Select(role =>
            {
                var given = role.Select(static r => (IsDenied: r[0].ToString() == "DENIED", Graph: r[2].ToString(), Segment: r[3].ToString())).ToList();
                var members = role.Key == "PUBLIC" ? people : people.Where(p => p.Roles.Contains(role.Key)).ToList();
                return (
                    new PrincipalRecord($"neo4j:role:{role.Key}", role.Key == "PUBLIC" ? "Everyone with an account in Neo4j" : $"People with the role {role.Key}", "group", MemberIds: [.. members.Select(static m => m.Who.Id)], MemberCount: members.Count, BroadScope: role.Key == "PUBLIC"),
                    (Func<string, string, string, bool>)((database, kind, name) =>
                    {
                        var rules = given.Where(g => (g.Graph is "*" || g.Graph == database) && (g.Segment == $"{kind}(*)" || g.Segment == $"{kind}({name})")).ToList();
                        return rules.Exists(static r => !r.IsDenied) && !rules.Exists(static r => r.IsDenied);
                    }));
            })];
        }
    }

    /// <summary>Asks one question that only reads. Returns null when Neo4j would not answer.</summary>
    private static async Task<List<List<JsonElement>>?> AskAsync(PagedApi api, Uri server, AuthenticationHeaderValue? auth, string database, string cypher, string scope, CancellationToken ct)
    {
        EnsureReadOnlyCypher(cypher);
        await foreach (var answer in api.QueryAsync(
            new Uri(server, $"db/{Uri.EscapeDataString(database)}/tx/commit"), BuildCypherRequestJson(cypher), (uri, body) =>
            {
                var request = CreateRequest(HttpMethod.Post, uri, auth, body);
                request.Headers.TryAddWithoutValidation("access-mode", "READ");
                return request;
            }, static root => [root], static _ => null, ct, scope))
        {
            // A refusal comes inside an answer that otherwise looks successful.
            if (answer.Array("errors").Any())
            {
                if (scope != CoverageRecorder.NotCounted) api.Missed(scope, $"Neo4j could not answer a question about {database} ({answer.Array("errors").First().Text("code") ?? "no reason given"})");
                return null;
            }

            return [.. answer.Array("results").SelectMany(static r => r.Array("data")).Select(static d => d.Array("row").ToList()).Where(static row => row.Count > 0)];
        }

        return null;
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
        if (!asset.Metadata.TryGetValue("match", out var match)) return [];

        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = CreateHttpClient(context);
        var api = new PagedApi(client, context, uri => CreateRequest(HttpMethod.Get, uri, authHeader, null));
        var rows = await AskAsync(api, ResolveEndpoint(context.Source.Settings), authHeader, asset.Metadata["database"], $"{match} RETURN properties(x) AS props LIMIT {context.SampleRows + 1}", CoverageScopes.Content, cancellationToken)
            ?? throw new HttpRequestException("Neo4j did not return the values.");
        if (rows.Count > context.SampleRows) asset.MarkSampled();
        var text = new StringBuilder();
        foreach (var row in rows.Take(context.SampleRows))
        {
            text.Append(row[0].GetRawText().ReplaceLineEndings(" ")).Append('\n');
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private static string BuildCypherRequestJson(string statement)
    {
        using var ms = new MemoryStream(256);
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteStartArray("statements");
            w.WriteStartObject();
            w.WriteString("statement", statement);
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static (AuthenticationHeaderValue? Header, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envName = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_NEO4J_AUTH"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envName);
        if (string.IsNullOrWhiteSpace(raw))
        {
            if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)) throw new InvalidOperationException($"Neo4j sign-in environment variable '{envName}' is not set.");
            return (null, "unauthenticated");
        }

        var trimmed = raw.Trim();
        if (trimmed.Contains(':'))
        {
            var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmed));
            return (new AuthenticationHeaderValue("Basic", b64), $"basic:{envName}");
        }

        return (new AuthenticationHeaderValue("Bearer", trimmed), $"bearer:{envName}");
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, Uri uri, AuthenticationHeaderValue? auth, string? jsonBody)
    {
        var req = new HttpRequestMessage(method, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null)
        {
            req.Headers.Authorization = auth;
        }
        if (jsonBody is not null)
        {
            req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        }
        return req;
    }

    private static string Slugify(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (char.IsLetterOrDigit(ch)) sb.Append(char.ToLowerInvariant(ch));
            else if (sb.Length > 0 && sb[^1] != '_') sb.Append('_');
        }
        var res = sb.ToString().Trim('_');
        return string.IsNullOrEmpty(res) ? "label" : res;
    }

    private static HttpClient CreateHttpClient(ConnectorContext context)
    {
        var client = context.CreateHttpClient(allowAutoRedirect: false);
        client.Timeout = TimeSpan.FromSeconds(20);
        return client;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-1).ToString("O");
        var stale = now.AddDays(-195).ToString("O");
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "ap-southeast-2" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("neo4j:principal:unauth", "Unauthenticated Neo4j HTTP 7474 (auth_enabled=false)", "anonymous", External: true, BroadScope: true),
            new("neo4j:role:broad-reader", "Neo4j Role: PUBLIC / reader (35 Data Analysts)", "group", External: false, BroadScope: true, MemberCount: 35),
            new("neo4j:role:partner-ext", "External Partner Graph Service Account (Read-Only)", "group", External: true, BroadScope: false, MemberCount: 8),
            new("neo4j:role:secops-tls", "Neo4j Role: secops_audit_reader (TLS + RBAC Scoped)", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "neo4j:neo4j:grants_applicant";
        const string payrollRepoId = "neo4j:neo4j:payroll_employee";
        const string supplierRepoId = "neo4j:neo4j:supplier_entity";
        const string topoRepoId = "neo4j:neo4j:audit_topology";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                Name: "neo4j://graph-staging.internal:7474/neo4j/GrantsApplicant",
                Location: "http://graph-staging.internal:7474/db/neo4j (:GrantsApplicant)",
                Kind: "neo4j-graph",
                Encrypted: false,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["database"] = "neo4j", ["label"] = "GrantsApplicant", ["tls"] = "http" },
                Grants:
                [
                    new("neo4j-f1", "neo4j:principal:unauth", "Unauthenticated Neo4j HTTP 7474 (auth_enabled=false)", "anonymous", "read", "unauthenticated-http", grantsRepoId, "Neo4j staging cluster accepts unauthenticated plaintext HTTP 7474 Cypher requests", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: region,
                EncryptionDetails: "Plaintext HTTP port 7474 (Bolt/HTTPS TLS disabled)",
                PublicAccessReason: "dbms.security.auth_enabled=false on port 7474",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                Name: "neo4j://graph-prod.internal:7473/neo4j/PayrollEmployee",
                Location: "https://graph-prod.internal:7473/db/neo4j (:PayrollEmployee)",
                Kind: "neo4j-graph",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["database"] = "neo4j", ["label"] = "PayrollEmployee", ["tls"] = "https" },
                Grants:
                [
                    new("neo4j-f2", "neo4j:role:broad-reader", "Neo4j Role: PUBLIC / reader (35 Data Analysts)", "group", "read", "broad-graph-role", payrollRepoId, "Broad 35-member reader role can traverse all PayrollEmployee nodes without DENY rules"),
                ],
                Region: region,
                EncryptionDetails: "HTTPS TLS 1.3 transport",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: supplierRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                Name: "neo4j://graph-prod.internal:7473/neo4j/SupplierEntity",
                Location: "https://graph-prod.internal:7473/db/neo4j (:SupplierEntity)",
                Kind: "neo4j-graph",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["database"] = "neo4j", ["label"] = "SupplierEntity", ["tls"] = "https" },
                Grants:
                [
                    new("neo4j-f3", "neo4j:role:partner-ext", "External Partner Graph Service Account (Read-Only)", "group", "read", "external-graph-role", supplierRepoId, "External supplier analytics role granted read traversal", External: true),
                ],
                Region: region,
                EncryptionDetails: "HTTPS TLS 1.3 transport",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: topoRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                Name: "neo4j://graph-secops.internal:7473/neo4j/AuditTopology",
                Location: "https://graph-secops.internal:7473/db/neo4j (:AuditTopology)",
                Kind: "neo4j-graph",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["database"] = "neo4j", ["label"] = "AuditTopology", ["tls"] = "https" },
                Grants:
                [
                    new("neo4j-f4", "neo4j:role:secops-tls", "Neo4j Role: secops_audit_reader (TLS + RBAC Scoped)", "service-principal", "read", "cypher-readonly-match", topoRepoId, "Scoped TLS-required SecOps topology role"),
                ],
                Region: region,
                EncryptionDetails: "HTTPS TLS 1.3 + Bolt TLS REQUIRED",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "neo4j:asset:grants_applicant",
                CanonicalUri: "neo4j://graph-staging.internal:7474/neo4j/GrantsApplicant/neo4j.grants_applicant.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                RepositoryId: grantsRepoId,
                RepositoryName: "neo4j://graph-staging.internal:7474/neo4j/GrantsApplicant",
                Name: "neo4j.grants_applicant.jsonl",
                Path: "neo4j/GrantsApplicant/neo4j.grants_applicant.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["neo4j:anon:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "neo4j:asset:grants_applicant" }).ToList(),
                OwnerDisplayName: "Grants Graph Staging",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "neo4j:anon:grants", ["region"] = region }),
            new(
                Id: "neo4j:asset:payroll_employee",
                CanonicalUri: "neo4j://graph-prod.internal:7473/neo4j/PayrollEmployee/neo4j.payroll_employee.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                RepositoryId: payrollRepoId,
                RepositoryName: "neo4j://graph-prod.internal:7473/neo4j/PayrollEmployee",
                Name: "neo4j.payroll_employee.jsonl",
                Path: "neo4j/PayrollEmployee/neo4j.payroll_employee.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["neo4j:broad:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "neo4j:asset:payroll_employee" }).ToList(),
                OwnerDisplayName: "People Analytics Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "neo4j:broad:payroll", ["region"] = region }),
            new(
                Id: "neo4j:asset:supplier_entity",
                CanonicalUri: "neo4j://graph-prod.internal:7473/neo4j/SupplierEntity/neo4j.supplier_entity.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                RepositoryId: supplierRepoId,
                RepositoryName: "neo4j://graph-prod.internal:7473/neo4j/SupplierEntity",
                Name: "neo4j.supplier_entity.jsonl",
                Path: "neo4j/SupplierEntity/neo4j.supplier_entity.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["neo4j:ext:suppliers"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "neo4j:asset:supplier_entity" }).ToList(),
                OwnerDisplayName: "Finance Analytics Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "neo4j:ext:suppliers", ["region"] = region }),
            new(
                Id: "neo4j:asset:audit_topology",
                CanonicalUri: "neo4j://graph-secops.internal:7473/neo4j/AuditTopology/neo4j.audit_topology.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.Neo4jGraph,
                RepositoryId: topoRepoId,
                RepositoryName: "neo4j://graph-secops.internal:7473/neo4j/AuditTopology",
                Name: "neo4j.audit_topology.jsonl",
                Path: "neo4j/AuditTopology/neo4j.audit_topology.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["neo4j:clean:topology"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "neo4j:asset:audit_topology" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "neo4j:clean:topology", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.Neo4jGraph,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }

    [GeneratedRegex("`[^`]*`", RegexOptions.CultureInvariant)]
    private static partial Regex QuotedNameRegex();

    [GeneratedRegex(@"\b(?:CREATE|MERGE|SET|DELETE|DETACH|REMOVE|DROP|LOAD|CALL|FOREACH|ALTER|GRANT|REVOKE|DENY|SHOW|TERMINATE)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForbiddenCypherKeywordRegex();
}
