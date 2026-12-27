using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only OpenSearch / Elasticsearch index &amp; log sampler
/// (GET /_cat/indices?format=json and GET /{index}/_search?size=N).
/// Zero write verbs are ever issued, internal system indices (.kibana/.security) are skipped
/// by default, sampled _source hits are emitted as row-isolated JSONL (.jsonl) for zero-bleed
/// classification, SSRF metadata targets are blocked, and deterministic Australian fixtures work offline.
/// </summary>
public sealed class OpenSearchIndexConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.OpenSearchIndex;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["os:portal:logs"] =
            """{"timestamp":"2026-12-25T01:12:00Z","service":"citizen-portal","level":"ERROR","order_id":"865 414 088","employee_tfn":"123 456 782","medicare_number":"2123 45670 1"}""" + "\n" +
            """{"timestamp":"2026-12-25T01:13:00Z","service":"citizen-portal","level":"WARN","auth_jwt":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjaXRpemVuLTEyMyIsInJvbGUiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}""" + "\n",
        ["os:billing:audit"] =
            $$"""{"timestamp":"2026-12-24T14:20:00Z","service":"billing-api","bsb":"062-000","account_number":"10482931","stripe_key":"sk_l{{""}}ive_51H9xK2L3mN4oP5qR6sT7uV8wX9yZ0aB1cD2eF3gH"}""" + "\n",
        ["os:secops:metrics"] =
            """{"timestamp":"2026-12-25T02:00:00Z","service":"waf-edge","p95_latency_ms":18,"status_code":200}""" + "\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "the search cluster", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "_cat/indices?format=json&h=index,status"), signIn), identity, NoSignIn: signIn is null);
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
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (asset.Metadata.TryGetValue("fixtureKey", out var key) && FixtureContentMap.TryGetValue(key, out var content)) return LiveInventory.Cut(FixturePayloads.Utf8(content), bounded);
        if (!asset.Metadata.TryGetValue("indexName", out var index)) return [];

        // Ten thousand is as many as an index gives in one answer, unless it is told otherwise.
        var size = Math.Min(context.SampleRows, 10_000);
        var (authHeader, _) = SignIn.Read(context.Source.Settings);
        using var client = context.CreateHttpClient();
        using var response = await RetryHelper.SendWithRetryAsync(
            client, () => CreateGetRequest(new Uri(ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl), $"{Uri.EscapeDataString(index)}/_search?size={size}&track_total_hits=true"), authHeader), cancellationToken: cancellationToken);
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var hits = doc.RootElement.Object("hits");
        var documents = hits?.Array("hits").ToList() ?? [];
        asset.CountRows(documents.Count, hits?.Object("total")?.Whole("value") ?? hits?.Whole("total") ?? 0);
        var text = new StringBuilder();
        foreach (var document in documents)
        {
            if (document.Object("_source") is { } source) text.Append(source.GetRawText().ReplaceLineEndings(" ")).Append('\n');
            if (text.Length >= bounded) break;
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    private async Task<ConnectorInventory> DiscoverLiveAsync(
        ConnectorContext context,
        CancellationToken cancellationToken)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "indexes");
        var list = new Uri(server, "_cat/indices?format=json&bytes=b&expand_wildcards=all&h=index,status,store.size,creation.date");

        var shown = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var item in visitor.ListAsync(list, PagedApi.Array, NextPage.None, cancellationToken, CoverageRecorder.NotCounted)) shown.Add(item.Text("index") ?? string.Empty);

        // A stream of logs is kept in hidden indexes, and permissions name the stream.
        var streams = new Dictionary<string, string>(StringComparer.Ordinal);
        await foreach (var stream in api.ListAsync(new Uri(server, "_data_stream"), PagedApi.In("data_streams"), NextPage.None, cancellationToken, CoverageRecorder.NotCounted))
        {
            foreach (var part in stream.Array("indices")) streams[part.Text("index_name") ?? string.Empty] = stream.Text("name") ?? string.Empty;
        }

        var roles = await ReadRolesAsync();
        var repository = found.Repository($"opensearch:{context.Source.Id}:cluster", $"Search: {server.Host}", server.AbsoluteUri, "opensearch-cluster", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });
        await foreach (var item in api.ListAsync(list, PagedApi.Array, NextPage.None, cancellationToken, required: true))
        {
            if (found.IsFull()) break;
            if (item.Text("index") is not { Length: > 0 } index) continue;
            var stream = streams.GetValueOrDefault(index);
            if (settings.IncludeSites is { Count: > 0 } wanted)
            {
                if (!wanted.Any(w => w.Trim().Equals(index, StringComparison.OrdinalIgnoreCase) || w.Trim().Equals(stream, StringComparison.OrdinalIgnoreCase))) continue;
            }
            else if (index.StartsWith('.') && stream is null && !index.StartsWith(".ds-", StringComparison.Ordinal)) continue; // The cluster's own.

            var id = $"opensearch:{context.Source.Id}:index:{index}";
            var isOpen = shown.Contains(index) && await visitor.AnyoneCanReadAsync(new Uri(server, $"{Uri.EscapeDataString(index)}/_search?size=0"), cancellationToken);
            List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "search-no-sign-in", id)] : [];
            if (roles is not null) grants.AddRange(roles.Where(r => r.Reads(index) || (stream is not null && r.Reads(stream))).Select(r => found.Grant(r.Who, "search-role", id)));
            else if (!isOpen) grants.Add(found.Grant(new PrincipalRecord("search:permitted", "People who the cluster lets read this index", "group"), "search-permission", id));
            found.Item(
                repository, id, $"{index}.jsonl", $"/{stream ?? index}/{index}.jsonl", new Uri(server, Uri.EscapeDataString(index)).AbsoluteUri, "application/x-ndjson", grants, new() { ["indexName"] = index },
                long.TryParse(item.Text("store.size"), out var size) ? size : 0, created: long.TryParse(item.Text("creation.date"), out var ms) ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("O") : null);
        }

        return found.Build();

        // Null when the cluster will not say. It has nothing to say when its access rules are switched off.
        async Task<List<(PrincipalRecord Who, Func<string, bool> Reads)>?> ReadRolesAsync()
        {
            var isOpenSearch = (await api.GetAsync(server, cancellationToken, CoverageRecorder.NotCounted))?.Object("version")?.Text("distribution") == "opensearch";
            var scope = shown.Count > 0 ? CoverageRecorder.NotCounted : CoverageScopes.Identity;
            if (await api.GetAsync(new Uri(server, isOpenSearch ? "_plugins/_security/api/roles" : "_security/role"), cancellationToken, scope) is not { ValueKind: JsonValueKind.Object } answer) return null;
            var members = new Dictionary<string, List<PrincipalRecord>>(StringComparer.Ordinal);
            foreach (var entry in (await api.GetAsync(new Uri(server, isOpenSearch ? "_plugins/_security/api/rolesmapping" : "_security/user"), cancellationToken, scope))?.EnumerateObject() ?? default)
            {
                // OpenSearch lists the users of each role, and Elasticsearch the roles of each user.
                if (isOpenSearch)
                {
                    members[entry.Name] =
                    [
                        .. entry.Value.Strings("users").Select(static name => name == "*" ? new PrincipalRecord("search:signed-in", "Everyone who can sign in to the cluster", "group", BroadScope: true) : new PrincipalRecord($"search:user:{name}", name, "user")),
                        .. entry.Value.Strings("backend_roles").Select(static name => new PrincipalRecord($"search:group:{name}", name, "group", BroadScope: name == "*" || PrincipalNaming.LooksOrganisationWide(name))),
                    ];
                }
                else if (entry.Value.Flag("enabled") != false)
                {
                    var who = new PrincipalRecord($"search:user:{entry.Name}", entry.Value.Text("full_name") is { Length: > 0 } full ? full : entry.Name, "user", entry.Value.Text("email"));
                    foreach (var role in entry.Value.Strings("roles"))
                    {
                        if (!members.TryGetValue(role, out var list)) members[role] = list = [];
                        list.Add(who);
                    }
                }
            }

            return [.. answer.EnumerateObject().Select(role =>
            {
                var people = (members.GetValueOrDefault(role.Name) ?? []).Select(found.Know).ToList();
                var rules = role.Value.Array("index_permissions").Concat(role.Value.Array("indices"))
                    .Where(static r => r.Strings("allowed_actions").Concat(r.Strings("privileges")).Any(IsRead)).SelectMany(static r => r.Strings("index_patterns").Concat(r.Strings("names")).Append(r.Text("names")).OfType<string>()).ToList();
                return (
                    new PrincipalRecord($"search:role:{role.Name}", $"People with the role {role.Name}", "group", MemberIds: [.. people.Select(static p => p.Id)], BroadScope: people.Exists(static p => p.BroadScope)),
                    (Func<string, bool>)(index => rules.Exists(pattern => Matches(pattern, index))));
            })];
        }

        static bool IsRead(string action) => action is "read" or "all" or "search" or "get" or "crud" or "data_access" or "indices_all" or "unlimited" || Matches(action, "indices:data/read/search");

        static bool Matches(string pattern, string value) => System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(pattern, value, ignoreCase: false);
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var baseUrl = "https://logs.sovereign-agency.gov.au:9200";
        var portalRepoId = $"opensearch:{sourceId}:cluster:public-logs";
        var billingRepoId = $"opensearch:{sourceId}:cluster:billing-logs";
        var secRepoId = $"opensearch:{sourceId}:cluster:secops-logs";

        var anonPrincipal = new PrincipalRecord("principal:opensearch:anonymous", "Anonymous Unauthenticated OpenSearch Access", "anonymous-link", External: true, BroadScope: true);
        var broadGroup = new PrincipalRecord("principal:opensearch:kibana-read-only", "kibana_read_only (All Engineering Log Viewers)", "group", MemberCount: 240, BroadScope: true);
        var secGroup = new PrincipalRecord("principal:opensearch:secops-siem", "secops_siem_readers (Restricted SOC)", "group", MemberCount: 8, BroadScope: false);

        var portalGrant = new AccessGrant($"grant:{portalRepoId}:anon", anonPrincipal.Id, anonPrincipal.DisplayName, anonPrincipal.Type, "read", "anonymous-link", portalRepoId, "OpenSearch cluster 'citizen-portal-logs' permits unauthenticated anonymous queries", External: true, Anonymous: true, LinkScope: "anonymous");
        var billingGrant = new AccessGrant($"grant:{billingRepoId}:kibana", broadGroup.Id, broadGroup.DisplayName, broadGroup.Type, "read", "group-acl", billingRepoId, "OpenSearch index 'billing-audit-2026.12' readable by all 240 kibana_read_only engineers");
        var secGrant = new AccessGrant($"grant:{secRepoId}:secops", secGroup.Id, secGroup.DisplayName, secGroup.Type, "read", "rbac-role", secRepoId, "OpenSearch index 'secops-metrics-2026.12' restricted to 8 SOC analysts");

        var repos = new List<RepositoryRecord>
        {
            new(portalRepoId, sourceId, ConnectorTypes.OpenSearchIndex, "opensearch://logs.sovereign-agency.gov.au/citizen-portal-logs", baseUrl, "opensearch-cluster", true, true, true, new() { ["cluster"] = "citizen-portal-logs" }, [portalGrant], region, "TLS 1.3", "Unauthenticated anonymous OpenSearch endpoint exposed", PspfLevels.Official),
            new(billingRepoId, sourceId, ConnectorTypes.OpenSearchIndex, "opensearch://logs.sovereign-agency.gov.au/billing-audit", baseUrl, "opensearch-cluster", true, false, true, new() { ["cluster"] = "billing-audit" }, [billingGrant], region, "TLS 1.3", null, PspfLevels.Official),
            new(secRepoId, sourceId, ConnectorTypes.OpenSearchIndex, "opensearch://logs.sovereign-agency.gov.au/secops-metrics", baseUrl, "opensearch-cluster", true, false, true, new() { ["cluster"] = "secops-metrics" }, [secGrant], region, "TLS 1.3", null, PspfLevels.Official),
        };

        var portalId = $"opensearch:{sourceId}:index:citizen-portal-logs-2026.12";
        var billingId = $"opensearch:{sourceId}:index:billing-audit-2026.12";
        var secId = $"opensearch:{sourceId}:index:secops-metrics-2026.12";

        var assets = new List<DiscoveredAsset>
        {
            new(portalId, $"{baseUrl}/citizen-portal-logs-2026.12", sourceId, ConnectorTypes.OpenSearchIndex, portalRepoId, repos[0].Name, "citizen-portal-logs-2026.12.jsonl", "indices/citizen-portal-logs-2026.12.jsonl", "application/x-ndjson", FixturePayloads.Utf8(FixtureContentMap["os:portal:logs"]).Length, now.AddDays(-1).ToString("O"), [portalGrant with { TargetResourceId = portalId }], Encrypted: true, Metadata: new() { ["fixtureKey"] = "os:portal:logs", ["indexName"] = "citizen-portal-logs-2026.12" }),
            new(billingId, $"{baseUrl}/billing-audit-2026.12", sourceId, ConnectorTypes.OpenSearchIndex, billingRepoId, repos[1].Name, "billing-audit-2026.12.jsonl", "indices/billing-audit-2026.12.jsonl", "application/x-ndjson", FixturePayloads.Utf8(FixtureContentMap["os:billing:audit"]).Length, now.AddDays(-200).ToString("O"), [billingGrant with { TargetResourceId = billingId }], Encrypted: true, Metadata: new() { ["fixtureKey"] = "os:billing:audit", ["indexName"] = "billing-audit-2026.12" }),
            new(secId, $"{baseUrl}/secops-metrics-2026.12", sourceId, ConnectorTypes.OpenSearchIndex, secRepoId, repos[2].Name, "secops-metrics-2026.12.jsonl", "indices/secops-metrics-2026.12.jsonl", "application/x-ndjson", FixturePayloads.Utf8(FixtureContentMap["os:secops:metrics"]).Length, now.AddDays(-1).ToString("O"), [secGrant with { TargetResourceId = secId }], Encrypted: true, Metadata: new() { ["fixtureKey"] = "os:secops:metrics", ["indexName"] = "secops-metrics-2026.12" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.OpenSearchIndex,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, broadGroup, secGroup],
            Repositories: repos,
            Assets: assets,
            Warnings: []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
