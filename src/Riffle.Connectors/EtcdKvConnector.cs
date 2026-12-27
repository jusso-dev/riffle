using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only etcd v3 Key-Value Cluster Posture Inspector.
/// Uses ONLY read-only etcd v3 gRPC-Gateway RPCs (POST /v3/maintenance/status, POST /v3/auth/status,
/// and POST /v3/kv/range) and NEVER invokes /v3/kv/put or /v3/kv/deleterange. Base64-decodes UTF-8
/// keys and values grouped by top-level prefix into line-isolated .env segments, flagging auth-disabled
/// clusters (anonymous-link) and plaintext HTTP listeners (unencrypted-storage).
/// </summary>
public sealed class EtcdKvConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.EtcdKv;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["etcd:unauth:grants"] =
            "ORDER_ID=865 414 088\n" +
            "APPLICANT_TFN=123 456 782\n" +
            "MEDICARE_NUMBER=2428 77910 1\n" +
            "GRANTS_DB_URL=postgresql://etcd_grants:S3cur3Etcd99!@pg-syd.internal:5432/grants\n",
        ["etcd:broad:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n",
        ["etcd:broad:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "CACHE_REDIS_URL=rediss://default:S3cur3Red1s99!@redis-syd.internal:6380/0\n",
        ["etcd:priv:flags"] =
            "FEATURE_SOVEREIGN_AUDIT=true\n" +
            "DEPLOYMENT_REGION=ap-southeast-2\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "etcd", async client =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var token = await SignInAsync(client, server, context.Source.Settings, cancellationToken);
            return new Question(server, () => CreateEtcdRpcRequest(new Uri(server, "v3/kv/range"), token, "{\"key\":\"AA==\",\"range_end\":\"AA==\",\"limit\":1,\"keys_only\":true}"), NoSignIn: token is null);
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
        var token = await SignInAsync(client, server, settings, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateEtcdRpcRequest(uri, token, "{}"));
        var found = new LiveInventory(context, api, "folders of keys");

        // With sign-in switched off, etcd answers anyone who can reach it.
        var isOpen = false;
        await foreach (var _ in RangeAsync(api, server, null, [0], [0], keysOnly: true, 1, CoverageRecorder.NotCounted, cancellationToken))
        {
            isOpen = true;
            break;
        }

        var folders = new SortedSet<string>(StringComparer.Ordinal);
        var prefixes = (settings.IncludeSites ?? []).Select(static s => s.Trim()).Where(static s => s.Length > 0).DefaultIfEmpty(string.Empty);
        foreach (var prefix in prefixes)
        {
            var from = prefix.Length == 0 ? [0] : Encoding.UTF8.GetBytes(prefix);
            await foreach (var item in RangeAsync(api, server, token, from, prefix.Length == 0 ? [0] : EndOf(from), keysOnly: true, 1_000, CoverageScopes.Inventory, cancellationToken, required: true))
            {
                if (TryDecodeUtf8Base64(item.Text("key")) is { Length: > 0 } key) folders.Add(FolderOf(key));
            }
        }

        if (folders.Contains("/registry/")) found.Warnings.Add("This etcd belongs to a Kubernetes cluster, which stores its objects in a form Riffle does not read here. Add the cluster as a source as well.");
        var roles = isOpen ? [] : await ReadRolesAsync();
        var repository = found.Repository(
            $"etcd:{context.Source.Id}:cluster", $"etcd: {server.Host}", server.AbsoluteUri, "etcd-cluster", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: isOpen ? "etcd answers anyone who can reach it, because its sign-in is switched off" : null, tags: new() { ["host"] = server.Host });
        foreach (var folder in folders)
        {
            if (found.IsFull()) break;
            var id = $"etcd:{context.Source.Id}:prefix:{folder}";
            var from = Encoding.UTF8.GetBytes(folder);
            var to = folder.EndsWith('/') ? EndOf(from) : [.. from, 0];
            List<AccessGrant> grants = isOpen
                ? [found.Grant(LiveInventory.Anyone, "etcd-auth-disabled", id)]
                : roles is null
                    ? [found.Grant(new PrincipalRecord("etcd:permitted", "etcd users who are allowed to read this", "group"), "etcd-permission", id)]
                    : [.. roles.Where(r => r.Reads.Exists(range => Compare(range.From, to) < 0 && (range.To is [0] || Compare(from, range.To) < 0))).Select(r => found.Grant(r.Who, "etcd-role", id))];
            var file = $"prefix-{SanitisePrefixName(folder)}.env";
            found.Item(repository, id, file, $"{(folder.StartsWith('/') ? string.Empty : "/")}{folder}{(folder.EndsWith('/') ? string.Empty : "/")}{file}", $"etcd://{server.Authority}/{folder.TrimStart('/')}", "text/plain", grants, new() { ["etcdPrefix"] = folder });
        }

        return found.Build();

        // Null when etcd will not say, which it only does for its root user.
        async Task<List<(PrincipalRecord Who, List<(byte[] From, byte[] To)> Reads)>?> ReadRolesAsync()
        {
            if (await AskAsync("role/list", "{}") is not { } names) return null;
            var members = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var user in (await AskAsync("user/list", "{}"))?.Strings("users") ?? [])
            {
                var who = found.Know(new PrincipalRecord($"etcd:user:{user}", user, "user")).Id;
                foreach (var role in (await AskAsync("user/get", $"{{\"name\":\"{JsonEncodedText.Encode(user)}\"}}"))?.Strings("roles") ?? [])
                {
                    if (!members.TryGetValue(role, out var list)) members[role] = list = [];
                    list.Add(who);
                }
            }

            var all = new List<(PrincipalRecord, List<(byte[], byte[])>)>();
            foreach (var role in names.Strings("roles"))
            {
                // Reading is the default kind of permission, so etcd leaves it out. A missing end means one key.
                var reads = role == "root"
                    ? [([0], [0])]
                    : ((await AskAsync("role/get", $"{{\"role\":\"{JsonEncodedText.Encode(role)}\"}}"))?.Array("perm") ?? [])
                        .Where(static p => p.Text("permType") is null or "READ" or "READWRITE")
                        .Select(static p => (Bytes(p.Text("key")), p.Text("range_end") is { Length: > 0 } end ? Bytes(end) : [.. Bytes(p.Text("key")), 0])).ToList();
                var people = members.GetValueOrDefault(role) ?? [];
                all.Add((new PrincipalRecord($"etcd:role:{role}", $"etcd users with the role {role}", "group", MemberIds: people, MemberCount: people.Count), reads));
            }

            return all;
        }

        async Task<JsonElement?> AskAsync(string question, string body)
        {
            await foreach (var answer in api.QueryAsync(new Uri(server, $"v3/auth/{question}"), body, (uri, text) => CreateEtcdRpcRequest(uri, token, text), static root => [root], static _ => null, cancellationToken, CoverageScopes.Identity)) return answer;
            return null;
        }
    }

    private static byte[] Bytes(string? encoded) => Convert.FromBase64String(encoded ?? string.Empty);

    private static int Compare(byte[] a, byte[] b) => a.AsSpan().SequenceCompareTo(b);

    /// <summary>The first key after everything that starts this way.</summary>
    private static byte[] EndOf(byte[] prefix)
    {
        var last = Array.FindLastIndex(prefix, static b => b < 0xFF);
        return last < 0 ? [0] : [.. prefix[..last], (byte)(prefix[last] + 1)];
    }

    /// <summary>
    /// Keys are grouped by their first folder. One that is in no folder is on its own. An end of a
    /// single zero byte means every key from the start on.
    /// </summary>
    private static string FolderOf(string key)
    {
        var slash = key.IndexOf('/', key.StartsWith('/') ? 1 : 0);
        return slash < 0 ? key : key[..(slash + 1)];
    }

    private static IAsyncEnumerable<JsonElement> RangeAsync(PagedApi api, Uri server, string? token, byte[] from, byte[] to, bool keysOnly, int limit, string scope, CancellationToken ct, bool required = false)
    {
        var address = new Uri(server, "v3/kv/range");
        return api.QueryAsync(
            address, Body(from), (uri, body) => CreateEtcdRpcRequest(uri, token, body), PagedApi.In("kvs"),
            root => root.Flag("more") == true && root.Array("kvs").LastOrDefault().Text("key") is { } last ? (address, Body([.. Bytes(last), 0])) : null, ct, scope, required);

        string Body(byte[] start) => $"{{\"key\":\"{Convert.ToBase64String(start)}\",\"range_end\":\"{Convert.ToBase64String(to)}\",\"keys_only\":{(keysOnly ? "true" : "false")},\"limit\":{limit}}}";
    }

    /// <summary>Swaps a user and password for the short-lived token etcd wants. A token is used as it is.</summary>
    private static async Task<string?> SignInAsync(HttpClient client, Uri server, SourceSettings settings, CancellationToken ct)
    {
        var (credential, _) = ResolveOptionalToken(settings);
        if (credential?.Split(':', 2) is not [var name, var password]) return credential;
        using var response = await RetryHelper.SendWithRetryAsync(
            client, () => CreateEtcdRpcRequest(new Uri(server, "v3/auth/authenticate"), null, $"{{\"name\":\"{JsonEncodedText.Encode(name)}\",\"password\":\"{JsonEncodedText.Encode(password)}\"}}"), cancellationToken: ct);
        if (!response.IsSuccessStatusCode) throw new HttpRequestException($"etcd did not accept the user name and password (HTTP {(int)response.StatusCode}).", null, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return doc.RootElement.Text("token");
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (IsFixtureMode(context.Source.Settings)) return FixtureContentMap.TryGetValue(asset.Metadata.GetValueOrDefault("fixtureKey") ?? string.Empty, out var content) ? LiveInventory.Cut(FixturePayloads.Utf8(content), bounded) : [];
        if (!asset.Metadata.TryGetValue("etcdPrefix", out var folder)) return [];

        var server = ResolveApiBase(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var token = await SignInAsync(client, server, context.Source.Settings, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateEtcdRpcRequest(uri, token, "{}"));
        var from = Encoding.UTF8.GetBytes(folder);
        var text = new StringBuilder();
        await foreach (var item in RangeAsync(api, server, token, from, folder.EndsWith('/') ? EndOf(from) : [.. from, 0], keysOnly: false, 100, CoverageScopes.Content, cancellationToken))
        {
            if (TryDecodeUtf8Base64(item.Text("key")) is not { } key || TryDecodeUtf8Base64(item.Text("value")) is not { } value)
            {
                asset.MarkSampled(); // Not text, so it was not read.
                continue;
            }

            text.Append(SanitiseEnvKey(key)).Append('=').Append(value.Replace('\r', ' ').Replace('\n', ' ').Trim()).Append('\n');
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private static string? TryDecodeUtf8Base64(string? b64)
    {
        if (string.IsNullOrWhiteSpace(b64)) return null;
        try
        {
            var raw = Convert.FromBase64String(b64);
            foreach (var b in raw)
            {
                if (b == 0) return null; // Skip binary protobuf values
            }
            return Encoding.UTF8.GetString(raw);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string SanitisePrefixName(string prefix)
    {
        var sb = new StringBuilder();
        foreach (var ch in prefix.Trim('/'))
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_') sb.Append(ch);
            else sb.Append('-');
        }
        var clean = sb.ToString().Trim('-');
        return string.IsNullOrWhiteSpace(clean) ? "root" : clean;
    }

    private static string SanitiseEnvKey(string key)
    {
        var sb = new StringBuilder(key.Length);
        foreach (var ch in key.Trim('/'))
        {
            if (char.IsLetterOrDigit(ch)) sb.Append(char.ToUpperInvariant(ch));
            else sb.Append('_');
        }
        return sb.ToString().Trim('_');
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var anon = new PrincipalRecord("public:etcd-unauth", "Unauthenticated etcd v3 Client Port 2379 (auth disabled)", "anonymous", External: true, BroadScope: true);
        var clusterRole = new PrincipalRecord("etcd:role:all-workloads", "etcd All Cluster Workloads Role", "group", BroadScope: true);
        var secOps = new PrincipalRecord("etcd:role:secops-ro", "etcd SecOps RBAC Read-Only Role", "service-principal", BroadScope: false);

        var unauthRepoId = $"etcd:{sourceId}:legacy-unauth-2379";
        var tlsRepoId = $"etcd:{sourceId}:sovereign-mtls-2379";

        var anonGrants = new List<AccessGrant>
        {
            new("etcd-fix-anon", anon.Id, anon.DisplayName, anon.Type, "read", "etcd-auth-disabled", unauthRepoId,
                "Legacy etcd cluster serves plaintext HTTP on port 2379 with RBAC auth disabled", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("etcd-fix-broad", clusterRole.Id, clusterRole.DisplayName, clusterRole.Type, "read", "etcd-rbac-broad", tlsRepoId,
                "Overly broad cluster workload role can read payroll and billing KV prefixes"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("etcd-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "etcd-rbac-scoped", tlsRepoId,
                "Scoped SecOps mTLS read-only prefix grant"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.EtcdKv, "etcd v3 Legacy Cluster (Plaintext 2379)",
                "http://etcd-legacy.internal.gov.au:2379/", "etcd-cluster", false, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-k8s", ["region"] = region },
                anonGrants, Region: region, EncryptionDetails: "Plaintext HTTP without client mTLS", PublicAccessReason: "etcd RBAC authentication disabled on client port 2379"),
            new(tlsRepoId, sourceId, ConnectorTypes.EtcdKv, "etcd v3 Sovereign Cluster (mTLS 2379)",
                "https://etcd-sovereign.internal.gov.au:2379/", "etcd-cluster", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-enclave", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "mTLS 1.3 with RBAC prefix isolation"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"etcd:{sourceId}:grants-config",
                CanonicalUri: "etcd://etcd-legacy.internal.gov.au:2379/grants/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.EtcdKv,
                RepositoryId: unauthRepoId,
                RepositoryName: "etcd v3 Legacy Cluster (Plaintext 2379)",
                Name: "prefix-grants-config.env",
                Path: "/grants/prefix-grants-config.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["etcd:unauth:grants"]).Length,
                LastModifiedAt: now,
                Grants: anonGrants,
                OwnerDisplayName: "Platform SRE",
                DeclaredLabel: "OFFICIAL",
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "etcd:unauth:grants", ["region"] = region }),
            new(
                Id: $"etcd:{sourceId}:payroll-secrets",
                CanonicalUri: "etcd://etcd-sovereign.internal.gov.au:2379/payroll/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.EtcdKv,
                RepositoryId: tlsRepoId,
                RepositoryName: "etcd v3 Sovereign Cluster (mTLS 2379)",
                Name: "prefix-payroll-secrets.env",
                Path: "/payroll/prefix-payroll-secrets.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["etcd:broad:payroll"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Payroll Platform",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "etcd:broad:payroll", ["region"] = region }),
            new(
                Id: $"etcd:{sourceId}:billing-endpoints",
                CanonicalUri: "etcd://etcd-sovereign.internal.gov.au:2379/billing/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.EtcdKv,
                RepositoryId: tlsRepoId,
                RepositoryName: "etcd v3 Sovereign Cluster (mTLS 2379)",
                Name: "prefix-billing-endpoints.env",
                Path: "/billing/prefix-billing-endpoints.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["etcd:broad:billing"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Billing SRE",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "etcd:broad:billing", ["region"] = region }),
            new(
                Id: $"etcd:{sourceId}:secops-flags",
                CanonicalUri: "etcd://etcd-sovereign.internal.gov.au:2379/secops/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.EtcdKv,
                RepositoryId: tlsRepoId,
                RepositoryName: "etcd v3 Sovereign Cluster (mTLS 2379)",
                Name: "prefix-secops-flags.env",
                Path: "/secops/prefix-secops-flags.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["etcd:priv:flags"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "etcd:priv:flags", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.EtcdKv,
            sourceId,
            "fixture",
            now,
            [anon, clusterRole, secOps],
            repositories,
            assets,
            []);
    }

    private static (string? Token, string Identity) ResolveOptionalToken(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            return (null, "etcd-unauthenticated");
        }

        var envVar = settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"etcd token environment variable '{envVar}' is not set.");
        }

        return (raw.Trim(), $"etcd-token-env:{envVar}");
    }

    private static HttpRequestMessage CreateEtcdRpcRequest(Uri uri, string? token, string jsonBody)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.TryAddWithoutValidation("Authorization", token);
        }
        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
