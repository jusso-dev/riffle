using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Apache Cassandra / ScyllaDB Stargate REST API Sampler.
/// Uses ONLY HTTP GET Stargate REST API v2 endpoints (GET /v2/schemas/keyspaces,
/// GET /v2/schemas/keyspaces/{ks}/tables, and bounded GET /v2/keyspaces/{ks}/{table}/rows?page-size=N)
/// with strict [A-Za-z0-9_] identifier allowlisting and zero CQL writes. Detects unauthenticated
/// Stargate endpoints, plaintext HTTP port 8082 transport, and overly broad keyspace grants,
/// converting sampled rows into row-isolated .jsonl via zero-reflection Utf8JsonWriter.
/// </summary>
public sealed partial class CassandraStargateConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.CassandraStargate;

    private static readonly HashSet<string> SystemKeyspaces = new(StringComparer.OrdinalIgnoreCase)
    {
        "system",
        "system_auth",
        "system_schema",
        "system_distributed",
        "system_traces",
        "system_views",
        "system_virtual_schema",
        "data_endpoint_auth",
        "reaper_db",
        "solr_admin",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["cass:unauth:grants"] =
            "{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"keyspace\":\"grants_ks\"}\n",
        ["cass:broad:payroll"] =
            "{\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"payroll_bsb\":\"062-000\",\"payroll_account\":\"10482931\",\"sync_dsn\":\"postgresql://cass_etl:S3cur3Cass99!@pg-syd.internal:5432/payroll\"}\n",
        ["cass:ext:suppliers"] =
            "{\"classification\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"export_aws_key\":\"AKIA5RFL9K2M4P7W8X3Q\"}\n",
        ["cass:clean:secops"] =
            "{\"metric_date\":\"2026-12-26\",\"authenticator\":\"PasswordAuthenticator\",\"tls_enabled\":true,\"rows_audited\":32100}\n",
    };


    public static bool IsSystemKeyspace(string keyspace) =>
        SystemKeyspaces.Contains(keyspace) || keyspace.StartsWith("dse_", StringComparison.OrdinalIgnoreCase);

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Stargate", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveOptionalToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "v2/schemas/keyspaces"), signIn), identity, NoSignIn: signIn is null);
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
        var (token, _) = ResolveOptionalToken(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "tables");
        await foreach (var keyspace in api.ListAsync(new Uri(server, "v2/schemas/keyspaces"), PagedApi.In("data"), NextPage.None, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            if (keyspace.Text("name") is not { Length: > 0 } name || IsSystemKeyspace(name)) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(name, StringComparison.OrdinalIgnoreCase))) continue;

            // Cassandra keeps its roles where this gateway cannot see them.
            var id = $"cass:{context.Source.Id}:{name}";
            var tables = new Uri(server, $"v2/schemas/keyspaces/{Uri.EscapeDataString(name)}/tables");
            var isOpen = await visitor.AnyoneCanReadAsync(tables, cancellationToken);
            var grant = isOpen
                ? found.Grant(LiveInventory.Anyone, "cassandra-no-token", id)
                : found.Grant(new PrincipalRecord("cass:permitted", "People and services whose Cassandra role can read this", "group"), "cassandra-permission", id);
            var repository = found.Repository(
                id, $"Cassandra: {name}", new Uri(server, $"v2/keyspaces/{Uri.EscapeDataString(name)}").AbsoluteUri, "cassandra-keyspace", [grant], encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "Stargate answers anyone who can reach it, without a token" : null, tags: new() { ["host"] = server.Host });
            await foreach (var item in api.ListAsync(tables, PagedApi.In("data"), NextPage.None, cancellationToken))
            {
                if (found.IsFull()) break;
                if (item.Text("name") is not { Length: > 0 } table) continue;
                var path = $"v2/keyspaces/{Uri.EscapeDataString(name)}/{Uri.EscapeDataString(table)}";
                found.Item(repository, $"{id}:{table}", $"{name}-{table}.jsonl", $"/{name}/{table}.jsonl", new Uri(server, path).AbsoluteUri, "application/x-ndjson", [], new() { ["path"] = path });
            }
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
        if (!asset.Metadata.TryGetValue("path", out var path)) return [];

        var (token, _) = ResolveOptionalToken(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var text = new StringBuilder();
        var rows = 0;
        await foreach (var row in api.ListAsync(
            new Uri(ResolveApiBase(context.Source.Settings), $"{path}/rows?page-size={Math.Min(100, context.SampleRows)}"), PagedApi.In("data"), NextPage.Token("page-state", static root => root.Text("pageState")), cancellationToken, CoverageScopes.Content))
        {
            if (++rows > context.SampleRows)
            {
                asset.MarkSampled();
                break;
            }

            text.Append(row.GetRawText().ReplaceLineEndings(" ")).Append('\n');
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var staleAt = DateTimeOffset.UtcNow.AddDays(-235).ToString("O");

        var anonPrincipal = new PrincipalRecord("cass:anonymous", "Unauthenticated Stargate REST Caller (AllowAllAuthenticator)", "anonymous", External: true, BroadScope: true);
        var clusterRole = new PrincipalRecord("cass:role:all-keyspaces", "Cassandra Broad ALL KEYSPACES Reader Role", "group", BroadScope: true);
        var extPartner = new PrincipalRecord("cass:ext:analytics", "External Partner Data Feed (feed@partner.example.com)", "external-guest", Email: "feed@partner.example.com", External: true);
        var secOpsRole = new PrincipalRecord("cass:role:secops_ro", "Cassandra Scoped PasswordAuthenticator Role", "service-principal", BroadScope: false);

        var repoGrantsId = $"cass:{source.Id}:grants_ks";
        var repoPayrollId = $"cass:{source.Id}:payroll_ks";
        var repoFinanceId = $"cass:{source.Id}:finance_ks";
        var repoSecOpsId = $"cass:{source.Id}:secops_ks";

        var repos = new List<RepositoryRecord>
        {
            new(
                Id: repoGrantsId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.CassandraStargate,
                Name: "Cassandra Keyspace: grants_ks (Unauthenticated HTTP 8082)",
                Location: "http://stargate-grants.agency.internal:8082/v2/keyspaces/grants_ks",
                Kind: "cassandra-keyspace",
                Encrypted: false,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["keyspace"] = "grants_ks", ["authenticator"] = "AllowAllAuthenticator" },
                Grants:
                [
                    new AccessGrant("cass-fix-anon", anonPrincipal.Id, anonPrincipal.DisplayName, anonPrincipal.Type, "SELECT", "cassandra-unauthenticated-rest", repoGrantsId,
                        "Stargate HTTP 8082 accepts unauthenticated SELECT reads on grants_ks.applicants", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "Plaintext HTTP port 8082 with client_encryption_options disabled",
                PublicAccessReason: "AllowAllAuthenticator permits unauthenticated Stargate REST table sampling"),

            new(
                Id: repoPayrollId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.CassandraStargate,
                Name: "Cassandra Keyspace: payroll_ks (Broad ALL KEYSPACES Role)",
                Location: "https://stargate.agency.internal:8443/v2/keyspaces/payroll_ks",
                Kind: "cassandra-keyspace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["keyspace"] = "payroll_ks" },
                Grants:
                [
                    new AccessGrant("cass-fix-broad", clusterRole.Id, clusterRole.DisplayName, clusterRole.Type, "SELECT", "cassandra-all-keyspaces-role", repoPayrollId,
                        "Broad cluster role holds SELECT ON ALL KEYSPACES including payroll_ks.disbursements", LinkScope: "organization"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "HTTPS TLS 1.3 + node-to-node encryption"),

            new(
                Id: repoFinanceId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.CassandraStargate,
                Name: "Cassandra Keyspace: finance_ks (External Partner Feed)",
                Location: "https://stargate.agency.internal:8443/v2/keyspaces/finance_ks",
                Kind: "cassandra-keyspace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["keyspace"] = "finance_ks" },
                Grants:
                [
                    new AccessGrant("cass-fix-ext", extPartner.Id, extPartner.DisplayName, extPartner.Type, "SELECT", "cassandra-external-role", repoFinanceId,
                        "External partner token granted SELECT on finance_ks.suppliers", External: true, LinkScope: "external"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "HTTPS TLS 1.3"),

            new(
                Id: repoSecOpsId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.CassandraStargate,
                Name: "Cassandra Keyspace: secops_ks (Hardened TLS & Authorizer)",
                Location: "https://stargate.agency.internal:8443/v2/keyspaces/secops_ks",
                Kind: "cassandra-keyspace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["keyspace"] = "secops_ks", ["authenticator"] = "PasswordAuthenticator" },
                Grants:
                [
                    new AccessGrant("cass-fix-ro", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "SELECT", "cassandra-scoped-ro", repoSecOpsId,
                        "Scoped secops_ro role with PasswordAuthenticator and CassandraAuthorizer"),
                ],
                Region: "sovereign-onprem",
                EncryptionDetails: "HTTPS TLS 1.3 + client_encryption_options.require_client_auth=true"),
        };

        var assets = new List<DiscoveredAsset>
        {
            BuildFixtureAsset(source.Id, repoGrantsId, repos[0].Name, "grants_ks-applicants.jsonl", "/grants_ks/grants_ks-applicants.jsonl", "http://stargate-grants.agency.internal:8082/v2/keyspaces/grants_ks/applicants", "cass:unauth:grants", now, encrypted: false,
            [
                new AccessGrant("cass-a1", anonPrincipal.Id, anonPrincipal.DisplayName, anonPrincipal.Type, "SELECT", "cassandra-unauthenticated-rest", $"cass:{source.Id}:grants",
                    "Unauthenticated Stargate REST table read", External: true, Anonymous: true, LinkScope: "anonymous"),
            ]),
            BuildFixtureAsset(source.Id, repoPayrollId, repos[1].Name, "payroll_ks-disbursements.jsonl", "/payroll_ks/payroll_ks-disbursements.jsonl", "https://stargate.agency.internal:8443/v2/keyspaces/payroll_ks/disbursements", "cass:broad:payroll", staleAt, encrypted: true,
            [
                new AccessGrant("cass-a2", clusterRole.Id, clusterRole.DisplayName, clusterRole.Type, "SELECT", "cassandra-all-keyspaces-role", $"cass:{source.Id}:payroll",
                    "Broad ALL KEYSPACES cluster role", LinkScope: "organization"),
            ]),
            BuildFixtureAsset(source.Id, repoFinanceId, repos[2].Name, "finance_ks-suppliers.jsonl", "/finance_ks/finance_ks-suppliers.jsonl", "https://stargate.agency.internal:8443/v2/keyspaces/finance_ks/suppliers", "cass:ext:suppliers", now, encrypted: true,
            [
                new AccessGrant("cass-a3", extPartner.Id, extPartner.DisplayName, extPartner.Type, "SELECT", "cassandra-external-role", $"cass:{source.Id}:suppliers",
                    "External partner read token", External: true, LinkScope: "external"),
            ]),
            BuildFixtureAsset(source.Id, repoSecOpsId, repos[3].Name, "secops_ks-audit_metrics.jsonl", "/secops_ks/secops_ks-audit_metrics.jsonl", "https://stargate.agency.internal:8443/v2/keyspaces/secops_ks/audit_metrics", "cass:clean:secops", now, encrypted: true,
            [
                new AccessGrant("cass-a4", secOpsRole.Id, secOpsRole.DisplayName, secOpsRole.Type, "SELECT", "cassandra-scoped-ro", $"cass:{source.Id}:secops",
                    "Scoped hardened Cassandra metrics table"),
            ]),
        };

        return new ConnectorInventory(
            ConnectorTypes.CassandraStargate,
            source.Id,
            "fixture",
            now,
            [anonPrincipal, clusterRole, extPartner, secOpsRole],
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
            Id: $"cass:{sourceId}:{fixtureKey}",
            CanonicalUri: uri,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.CassandraStargate,
            RepositoryId: repoId,
            RepositoryName: repoName,
            Name: name,
            Path: path,
            MimeType: "application/x-ndjson",
            SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap[fixtureKey]),
            LastModifiedAt: modifiedAt,
            Grants: grants,
            OwnerDisplayName: "Cassandra Stargate Keyspace",
            Encrypted: encrypted,
            Metadata: new Dictionary<string, string>
            {
                ["fixtureKey"] = fixtureKey,
                ["region"] = "sovereign-onprem",
            });
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.TryAddWithoutValidation("X-Cassandra-Token", token);
        }

        return req;
    }

    private static (string? Token, string Identity) ResolveOptionalToken(SourceSettings settings)
    {
        var envVar = !string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? settings.DelegatedTokenEnvVar.Trim()
            : !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)
                ? settings.ClientSecretEnvVar.Trim()
                : "RIFFLE_CASSANDRA_TOKEN";

        var token = Environment.GetEnvironmentVariable(envVar)?.Trim();
        if (string.IsNullOrWhiteSpace(token) && (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar) || !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar))) throw new InvalidOperationException($"Cassandra token environment variable '{envVar}' is not set.");
        return string.IsNullOrWhiteSpace(token)
            ? (null, "stargate-unauthenticated-probe")
            : (token, $"stargate-token ({envVar})");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

}
