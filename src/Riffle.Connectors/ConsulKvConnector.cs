using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only HashiCorp Consul KV configuration store connector
/// (HTTP API v1: GET /v1/status/leader and GET /v1/kv/{prefix}?recurse=true).
/// Groups keys by service namespace, Base64-decodes KV values into row-isolated .env
/// segments for zero-bleed classification, flags ACL-disabled unauthenticated clusters,
/// blocks SSRF metadata targets, reads tokens strictly from environment variables, and
/// ships with made-up Australian Consul KV fixtures.
/// </summary>
public sealed partial class ConsulKvConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ConsulKv;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["consul:services/payroll"] =
            "# OFFICIAL: Sensitive - Consul KV Namespace: services/payroll\n" +
            "order_id=865 414 088\n" +
            "employee_tfn=123 456 782\n" +
            "db_connection_string=postgresql://payroll_svc:S3cur3C0nsul99!@pg-canberra.internal:5432/payroll\n" +
            "vault_batch_token=hvb." + "AAAAAQJ3aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\n",
        ["consul:services/citizen-portal"] =
            "# Consul KV Namespace: services/citizen-portal\n" +
            "amqp_broker_uri=amqps://portal_mq:S3cur3MqC0nsul99!@mq-sydney.internal:5671/portal\n" +
            "sentry_dsn=https://9f3c7e1a5b2d8046e1c9a3f7d5b20846@o450123.ingest.sentry.io/7654321\n",
        ["consul:platform/routing"] =
            "# OFFICIAL - Consul KV Namespace: platform/routing\n" +
            "feature_canary_percent=10\n" +
            "upstream_region=ap-southeast-2\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Consul", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveConsulToken(context.Source.Settings);
            // Consul answers "not found" when it holds no keys.
            return new Question(server, () => CreateGetRequest(new Uri(server, "v1/kv/?keys=true&separator=/"), signIn), identity, NoSignIn: signIn is null, NoneIsFine: true);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "ap-southeast-2");
        }

        return await DiscoverLiveAsync(context, cancellationToken);
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            if (asset.Metadata is not null &&
                asset.Metadata.TryGetValue("fixtureKey", out var key) &&
                FixtureContentMap.TryGetValue(key, out var content))
            {
                var bytes = FixturePayloads.Utf8(content);
                return LiveInventory.Cut(bytes, maxBytes);
            }

            return [];
        }

        if (asset.Metadata?.TryGetValue("folder", out var folder) != true) return [];
        var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (token, _) = ResolveConsulToken(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));

        // Keys outside any folder have to be asked for one at a time.
        var questions = folder!.Length > 0 ? [$"v1/kv/{EscapeKvPath(folder)}/?recurse=true"] : asset.Metadata["keys"].Split('\n').Select(static key => $"v1/kv/{EscapeKvPath(key)}");
        var text = new StringBuilder($"# Consul keys: {folder}\n");
        foreach (var question in questions)
        {
            await foreach (var entry in api.ListAsync(new Uri(server, question), PagedApi.Array, NextPage.None, cancellationToken, CoverageScopes.Content))
            {
                if (entry.Text("Key") is not { Length: > 0 } key || key.EndsWith('/') || FolderOf(key) != folder || entry.Text("Value") is not { Length: > 0 } encoded) continue;
                if (TryDecodeUtf8Base64(encoded) is not { } value)
                {
                    asset.MarkSampled(); // Not text, so it was not read.
                    continue;
                }

                // A private key only makes sense with its lines.
                text.Append(key[(key.LastIndexOf('/') + 1)..]).Append('=').Append(value.Contains("-----BEGIN ", StringComparison.Ordinal) ? value : value.Replace('\r', ' ').Replace('\n', ' ')).Append('\n');
            }

            if (text.Length >= maxBytes) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), maxBytes);
    }

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    private async Task<ConnectorInventory> DiscoverLiveAsync(
        ConnectorContext context,
        CancellationToken cancellationToken)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (token, _) = ResolveConsulToken(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "folders of keys");

        var folders = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        var open = new HashSet<string>(StringComparer.Ordinal);
        var prefixes = (settings.IncludeSites ?? []).Select(static s => s.Trim().Trim('/')).Where(static s => s.Length > 0).DefaultIfEmpty(string.Empty);
        foreach (var prefix in prefixes)
        {
            // Consul answers 404 when there are no keys.
            var names = new Uri(server, $"v1/kv/{EscapeKvPath(prefix)}?keys=true");
            foreach (var key in Keys(await api.GetAsync(names, cancellationToken)))
            {
                if (!folders.TryGetValue(FolderOf(key), out var keys)) folders[FolderOf(key)] = keys = [];
                if (!keys.Contains(key)) keys.Add(key);
            }

            open.UnionWith(Keys(await visitor.GetAsync(names, cancellationToken, CoverageRecorder.NotCounted)));
        }

        var policies = await ReadPoliciesAsync();
        var repository = found.Repository($"consul:{context.Source.Id}:cluster", $"Consul: {server.Host}", server.AbsoluteUri, "consul-kv-cluster", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });
        foreach (var (folder, keys) in folders)
        {
            if (found.IsFull()) break;
            var id = $"consul:{context.Source.Id}:ns:{folder}";

            // Consul can list the names of keys to someone who may not read them.
            var sample = keys.Find(open.Contains);
            var isOpen = sample is not null && await visitor.AnyoneCanReadAsync(new Uri(server, $"v1/kv/{EscapeKvPath(sample)}"), cancellationToken);
            List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "consul-anonymous-read", id)] : [];
            if (policies is not null) grants.AddRange(policies.Where(p => keys.Exists(key => Reads(p.Rules, key))).Select(p => found.Grant(p.Holders, "consul-policy", id)));
            else if (!isOpen) grants.Add(found.Grant(new PrincipalRecord("consul:permitted", "Whoever holds a Consul token that can read this", "group"), "consul-permission", id));

            var file = folder.Length > 0 ? $"{folder.Replace('/', '_')}.env" : "keys-outside-folders.env";
            var metadata = new Dictionary<string, string> { ["folder"] = folder };
            if (folder.Length == 0) metadata["keys"] = string.Join('\n', keys);
            found.Item(repository, id, file, $"kv/{folder}/{file}".Replace("//", "/", StringComparison.Ordinal), new Uri(server, $"ui/dc1/kv/{EscapeKvPath(folder)}/").AbsoluteUri, "text/plain", grants, metadata);
        }

        return found.Build();

        static IEnumerable<string> Keys(JsonElement? answer) => answer is { } list ? PagedApi.Array(list).Select(static k => k.ToString()).Where(static k => k.Length > 0 && !k.EndsWith('/')) : [];

        // Null when Consul will not say. It has nothing to say when its access rules are switched off.
        async Task<List<(PrincipalRecord Holders, List<(bool IsPrefix, string Path, string Level)> Rules)>?> ReadPoliciesAsync()
        {
            if (await api.GetAsync(new Uri(server, "v1/acl/policies"), cancellationToken, open.Count > 0 ? CoverageRecorder.NotCounted : CoverageScopes.Identity) is not { } answer) return null;
            var roles = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            await foreach (var role in api.ListAsync(new Uri(server, "v1/acl/roles"), PagedApi.Array, NextPage.None, cancellationToken, CoverageScopes.Identity)) roles[role.Text("ID") ?? string.Empty] = PoliciesOf(role);
            var holders = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            await foreach (var holder in api.ListAsync(new Uri(server, "v1/acl/tokens"), PagedApi.Array, NextPage.None, cancellationToken, CoverageScopes.Identity))
            {
                // What the anonymous token can read was tested above.
                if (holder.Text("AccessorID") is not { } accessor || accessor == "00000000-0000-0000-0000-000000000002") continue;
                var who = found.Know(new PrincipalRecord($"consul:token:{accessor}", $"{(holder.Text("Description") is { Length: > 0 } about ? about : accessor)} (Consul token)", "service-principal")).Id;
                foreach (var policy in PoliciesOf(holder).Concat(holder.Array("Roles").SelectMany(r => roles.GetValueOrDefault(r.Text("ID") ?? string.Empty) ?? [])).Distinct())
                {
                    if (!holders.TryGetValue(policy, out var list)) holders[policy] = list = [];
                    list.Add(who);
                }
            }

            var all = new List<(PrincipalRecord, List<(bool, string, string)>)>();
            foreach (var item in PagedApi.Array(answer))
            {
                if (item.Text("ID") is not { } policyId || await api.GetAsync(new Uri(server, $"v1/acl/policy/{Uri.EscapeDataString(policyId)}"), cancellationToken, CoverageScopes.Identity) is not { } policy) continue;
                var name = policy.Text("Name") ?? policyId;
                var tokens = holders.GetValueOrDefault(policyId) ?? [];
                all.Add((new PrincipalRecord($"consul:policy:{policyId}", $"Tokens with the policy {name}", "group", MemberIds: tokens, MemberCount: tokens.Count), ReadRules(policy.Text("Rules") ?? string.Empty)));
            }

            return all;
        }

        static List<string> PoliciesOf(JsonElement item) => [.. item.Array("Policies").Select(static p => p.Text("ID")).OfType<string>()];
    }

    /// <summary>Reads the rules about keys, which are written like <c>key_prefix "services/" { policy = "read" }</c>.</summary>
    internal static List<(bool IsPrefix, string Path, string Level)> ReadRules(string rules)
    {
        if (!rules.TrimStart().StartsWith('{')) return [.. KeyRule().Matches(rules).Select(static m => (m.Groups[1].Value == "key_prefix", m.Groups[2].Value, m.Groups[3].Value))];

        // The same rules can be written as JSON.
        using var doc = JsonDocument.Parse(rules);
        var found = new List<(bool, string, string)>();
        foreach (var kind in new[] { "key", "key_prefix" })
        {
            foreach (var rule in doc.RootElement.Object(kind)?.EnumerateObject() ?? default) found.Add((kind == "key_prefix", rule.Name, rule.Value.Text("policy") ?? string.Empty));
        }

        return found;
    }

    /// <summary>A rule for the key itself decides, and otherwise the rule with the longest matching start.</summary>
    internal static bool Reads(List<(bool IsPrefix, string Path, string Level)> rules, string key)
    {
        (bool IsPrefix, string Path, string Level)? best = null;
        foreach (var rule in rules)
        {
            if (!rule.IsPrefix && rule.Path == key) return rule.Level is "read" or "write";
            if (rule.IsPrefix && key.StartsWith(rule.Path, StringComparison.Ordinal) && (best is null || rule.Path.Length > best.Value.Path.Length)) best = rule;
        }

        return best?.Level is "read" or "write";
    }

    [GeneratedRegex(@"\b(key|key_prefix)\s+""([^""]*)""\s*\{[^}]*?\bpolicy\s*=\s*""(\w+)""")]
    private static partial Regex KeyRule();

    private ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");

        var repoId = $"consul:{sourceId}:sovereign-cluster";
        var repoName = "consul://consul.sovereign-agency.gov.au";

        var anonPrincipal = new PrincipalRecord("principal:consul:anonymous-kv", "Anonymous Consul KV Read (ACLs Disabled)", "anonymous-link", External: true, BroadScope: true);
        var clusterRole = new PrincipalRecord("principal:consul:all-cluster-services", "All Microservice Nodes (Shared KV Read)", "group", MemberCount: 165, BroadScope: true);
        var platformOps = new PrincipalRecord("principal:consul:platform-routing", "Platform Routing Operators", "group", MemberCount: 5, BroadScope: false);

        var anonGrant = new AccessGrant($"grant:{repoId}:anon", anonPrincipal.Id, anonPrincipal.DisplayName, "anonymous-link", "read", "anonymous-link", repoId, "Consul KV prefix services/payroll readable without an ACL token", External: true, Anonymous: true, LinkScope: "anonymous");
        var broadGrant = new AccessGrant($"grant:{repoId}:broad", clusterRole.Id, clusterRole.DisplayName, "group", "read", "group-acl", repoId, "Shared cluster KV read token permits all workloads to read services/citizen-portal");
        var opsGrant = new AccessGrant($"grant:{repoId}:ops", platformOps.Id, platformOps.DisplayName, "group", "read", "group-acl", repoId, "Scoped platform routing ACL policy");

        var repositories = new List<RepositoryRecord>
        {
            new(repoId, sourceId, ConnectorType, repoName, "https://consul.sovereign-agency.gov.au/v1/kv/", "consul-kv-cluster", Encrypted: true, PublicAccessEnabled: true, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["datacentre"] = "au-canberra-1" }, Grants: [anonGrant, broadGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3 (KV values unencrypted plaintext)", PublicAccessReason: "Anonymous ACL policy permits unauthenticated read on services/payroll"),
        };

        var payrollId = $"consul:{sourceId}:ns:services/payroll";
        var portalId = $"consul:{sourceId}:ns:services/citizen-portal";
        var routingId = $"consul:{sourceId}:ns:platform/routing";

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: payrollId,
                CanonicalUri: "https://consul.sovereign-agency.gov.au/v1/kv/services/payroll?recurse=true",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: "services_payroll.env",
                Path: "kv/services/payroll/services_payroll.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["consul:services/payroll"]).Length,
                LastModifiedAt: now.AddHours(-2).ToString("O"),
                Grants: [anonGrant with { Id = $"grant:{payrollId}:anon", TargetResourceId = payrollId }],
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "consul:services/payroll" }),
            new(
                Id: portalId,
                CanonicalUri: "https://consul.sovereign-agency.gov.au/v1/kv/services/citizen-portal?recurse=true",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: "services_citizen-portal.env",
                Path: "kv/services/citizen-portal/services_citizen-portal.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["consul:services/citizen-portal"]).Length,
                LastModifiedAt: now.AddHours(-1).ToString("O"),
                Grants: [broadGrant with { Id = $"grant:{portalId}:broad", TargetResourceId = portalId }],
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "consul:services/citizen-portal" }),
            new(
                Id: routingId,
                CanonicalUri: "https://consul.sovereign-agency.gov.au/v1/kv/platform/routing?recurse=true",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: "platform_routing.env",
                Path: "kv/platform/routing/platform_routing.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["consul:platform/routing"]).Length,
                LastModifiedAt: now.AddMinutes(-20).ToString("O"),
                Grants: [opsGrant with { Id = $"grant:{routingId}:ops", TargetResourceId = routingId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "consul:platform/routing" }),
        };

        return new ConnectorInventory(ConnectorType, sourceId, "fixture", nowIso, [anonPrincipal, clusterRole, platformOps], repositories, assets, []);
    }

    /// <summary>Keys are grouped by their first two folders, or by none when they are in none.</summary>
    private static string FolderOf(string fullKey)
    {
        var parts = fullKey.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length <= 1) return string.Empty;
        if (parts.Length == 2) return parts[0];
        return $"{parts[0]}/{parts[1]}";
    }

    private static string? TryDecodeUtf8Base64(string b64)
    {
        try
        {
            var raw = Convert.FromBase64String(b64);
            if (raw.Length == 0) return null;
            foreach (var b in raw)
            {
                if (b == 0) return null;
            }

            return Encoding.UTF8.GetString(raw);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string EscapeKvPath(string path) =>
        string.Join('/', path.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.EscapeDataString));

    private static (string? Token, string Identity) ResolveConsulToken(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar.Trim());
            if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException($"Consul token environment variable '{settings.DelegatedTokenEnvVar.Trim()}' is not set.");
            return (token.Trim(), $"env:{settings.DelegatedTokenEnvVar.Trim()}");
        }

        return (null, "anonymous (no X-Consul-Token)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri url, string? consulToken)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (!string.IsNullOrEmpty(consulToken))
        {
            req.Headers.TryAddWithoutValidation("X-Consul-Token", consulToken);
        }

        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
