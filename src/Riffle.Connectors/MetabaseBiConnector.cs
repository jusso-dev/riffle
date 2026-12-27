using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Metabase BI &amp; Saved SQL Queries REST API connector.
/// Uses ONLY HTTP GET endpoints (GET /api/user/current, GET /api/card, GET /api/card/{id}) and NEVER
/// executes live queries or modifies dashboards. Detects publicly shared Metabase cards (public_uuid != null),
/// root-collection organisation-wide SQL queries (collection_id == null), and sensitive citizen PII or
/// credentials embedded in saved native SQL definitions and descriptions.
/// </summary>
public sealed class MetabaseBiConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.MetabaseBi;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["mb:pub:grants"] =
            "# Metabase Public Question: Regional Grants Applicant Lookup\n\n" +
            "| Order ID | Applicant TFN | Medicare Number | Status |\n" +
            "| --- | --- | --- | --- |\n" +
            "| 865 414 088 | 123 456 782 | 2428 77910 1 | Approved |\n",
        ["mb:root:payroll"] =
            "# Metabase Root Question: Executive Payroll Verification\n\n" +
            "PROTECTED // PERSONAL PRIVACY\n" +
            "Clearing Account: BSB 062-000 Account 10482931\n" +
            "```sql\n" +
            "-- Source DSN: postgresql://bi_readonly:S3cur3Metabase99!@pg-syd.internal:5432/payroll\n" +
            "SELECT department, count(*) FROM payroll_runs GROUP BY department;\n" +
            "```\n",
        ["mb:root:suppliers"] =
            "# Metabase Root Question: Supplier Disbursement Audit\n\n" +
            "OFFICIAL: Sensitive\n" +
            "Primary Vendor ABN: 51 824 753 556\n" +
            "Export S3 Key: AKIA5RFL9K2M4P7W8X3Q\n",
        ["mb:priv:kpi"] =
            "# Metabase Restricted Question: SecOps SLA Rollup\n\n" +
            "```sql\n" +
            "SELECT month, posture_score FROM sovereign_metrics ORDER BY month DESC;\n" +
            "```\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Metabase", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveApiKey(context.Source.Settings);
            return new Question(server, () => CreateMetabaseGetRequest(new Uri(server, "api/collection"), signIn), identity);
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
        var (apiKey, _) = ResolveApiKey(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateMetabaseGetRequest(uri, apiKey));
        var found = new LiveInventory(context, api, "questions and dashboards");
        var next = NextPage.Offset("offset", static root => root.Whole("total"));
        var repository = found.Repository($"metabase:{context.Source.Id}:instance", $"Metabase: {server.Host}", server.AbsoluteUri, "metabase-instance", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });

        // A collection inside someone's personal collection is theirs too. Its location starts with theirs.
        var collections = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        await foreach (var collection in api.ListAsync(new Uri(server, "api/collection"), PagedApi.Array, NextPage.None, cancellationToken, CoverageScopes.Identity))
        {
            if (collection.TryGetProperty("id", out var id)) collections[id.ToString()] = collection;
        }

        var people = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        await foreach (var user in api.ListAsync(new Uri(server, "api/user?limit=100"), PagedApi.In("data"), next, cancellationToken, CoverageScopes.Identity))
        {
            if (user.Whole("id") is { } id) people[$"{id}"] = found.Know(new PrincipalRecord($"metabase:user:{id}", user.Text("common_name") ?? user.Text("email") ?? $"User {id}", "user", user.Text("email")));
        }

        var groups = await ReadGroupsAsync();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var question in new[] { "api/card", "api/card?f=archived" })
        {
            await foreach (var card in api.ListAsync(new Uri(server, question), PagedApi.Array, NextPage.None, cancellationToken, required: question == "api/card")) await AddAsync("card", "question", card);
        }

        await foreach (var dashboard in api.ListAsync(new Uri(server, "api/search?models=dashboard&limit=100"), PagedApi.In("data"), next, cancellationToken)) await AddAsync("dashboard", "dashboard", dashboard);
        return found.Build();

        async Task AddAsync(string kind, string page, JsonElement item)
        {
            if (found.IsFull() || item.Whole("id") is not { } number || !seen.Add($"{kind}:{number}")) return;
            var id = $"metabase:{context.Source.Id}:{kind}:{number}";
            var name = item.Text("name") ?? $"{kind} {number}";
            var place = item.Whole("collection_id")?.ToString() ?? item.Object("collection")?.Whole("id")?.ToString() ?? "root";
            var collection = collections.GetValueOrDefault(place);

            // Sharing can be switched off for the whole server, which leaves old links in place but dead.
            var grants = new List<AccessGrant>();
            var link = item.Text("public_uuid") ?? (kind == "dashboard" ? (await api.GetAsync(new Uri(server, $"api/dashboard/{number}"), cancellationToken, CoverageScopes.Posture))?.Text("public_uuid") : null);
            if (link is not null && await api.AnyoneCanReadAsync(new Uri(server, $"api/public/{kind}/{link}"), cancellationToken)) grants.Add(found.Grant(LiveInventory.Anyone, "metabase-public-link", id));

            var root = collection.Text("location")?.Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? place;
            if ((collections.GetValueOrDefault(root).Whole("personal_owner_id") ?? collection.Whole("personal_owner_id")) is { } owner)
            {
                grants.Add(found.Grant(people.GetValueOrDefault($"{owner}") ?? new PrincipalRecord($"metabase:user:{owner}", $"Metabase user {owner}", "user", NameUnresolved: true), "metabase-personal-collection", id, "write"));
            }
            else if (groups is null) grants.Add(found.Grant(new PrincipalRecord("metabase:permitted", "People who Metabase lets open this collection", "group"), "metabase-permission", id));
            else grants.AddRange(groups.Where(g => g.Levels.ContainsKey(place)).Select(g => found.Grant(g.Who, "metabase-permission", id, g.Levels[place])));
            if (groups?.Find(static g => g.IsAdmin) is { } admins && !grants.Exists(g => g.PrincipalId == admins.Who.Id)) grants.Add(found.Grant(admins.Who, "metabase-permission", id, "admin"));

            found.Item(
                repository, id, $"{kind}-{number}-{SanitiseFileName(name)}.md", $"/{collection.Text("name") ?? "Our analytics"}/{name}.md", new Uri(server, $"{page}/{number}").AbsoluteUri, "text/markdown", grants,
                new() { ["path"] = $"api/{kind}/{number}" }, modified: item.Text("updated_at"), created: item.Text("created_at"));
        }

        // Null when the key may not see who has access, which needs an administrator's key.
        async Task<List<Group>?> ReadGroupsAsync()
        {
            if (await api.GetAsync(new Uri(server, "api/collection/graph"), cancellationToken, CoverageScopes.Identity) is not { } graph) return null;
            var members = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var user in (await api.GetAsync(new Uri(server, "api/permissions/membership"), cancellationToken, CoverageScopes.Identity))?.EnumerateObject() ?? default)
            {
                foreach (var membership in PagedApi.Array(user.Value))
                {
                    var group = $"{membership.Whole("group_id")}";
                    if (!members.TryGetValue(group, out var list)) members[group] = list = [];
                    if (people.TryGetValue(user.Name, out var who)) list.Add(who.Id);
                }
            }

            var all = new List<Group>();
            await foreach (var group in api.ListAsync(new Uri(server, "api/permissions/group"), PagedApi.Array, NextPage.None, cancellationToken, CoverageScopes.Identity))
            {
                if (group.Whole("id") is not { } id) continue;
                var name = group.Text("name") ?? $"Group {id}";
                var isEveryone = name == "All Users" || group.Text("magic_group_type") == "all-internal-users" || PrincipalNaming.LooksOrganisationWide(name);
                var levels = (graph.Object("groups")?.Object($"{id}")?.EnumerateObject() ?? default).Where(static p => p.Value.ToString() is "read" or "write").ToDictionary(static p => p.Name, static p => p.Value.ToString(), StringComparer.Ordinal);
                all.Add(new Group(
                    new PrincipalRecord($"metabase:group:{id}", isEveryone ? "Everyone in Metabase" : $"{name} (Metabase group)", "group", MemberIds: members.GetValueOrDefault($"{id}"), MemberCount: (int?)group.Whole("member_count"), BroadScope: isEveryone),
                    name == "Administrators" || group.Text("magic_group_type") == "admin", levels));
            }

            return all;
        }
    }

    private sealed record Group(PrincipalRecord Who, bool IsAdmin, Dictionary<string, string> Levels);

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (asset.Metadata is null) return [];
        if (IsFixtureMode(context.Source.Settings)) return FixtureContentMap.TryGetValue(asset.Metadata.GetValueOrDefault("fixtureKey") ?? string.Empty, out var content) ? LiveInventory.Cut(FixturePayloads.Utf8(content), bounded) : [];
        if (!asset.Metadata.TryGetValue("path", out var path)) return [];

        var (apiKey, _) = ResolveApiKey(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateMetabaseGetRequest(uri, apiKey));
        if (await api.GetAsync(new Uri(ResolveApiBase(context.Source.Settings), path), cancellationToken, CoverageScopes.Content) is not { } item) return [];

        var text = new StringBuilder($"# {item.Text("name")}\n\n");
        if (item.Text("description") is { Length: > 0 } about) text.Append(about).Append("\n\n");
        AppendQuery(text, item);

        // A dashboard has notes of its own, and questions that only it uses.
        foreach (var tile in item.Array("dashcards").Concat(item.Array("ordered_cards")))
        {
            if (tile.Object("visualization_settings")?.Text("text") is { Length: > 0 } note) text.Append(note).Append("\n\n");
            if (tile.Object("card") is { } card) AppendQuery(text, card);
        }

        // Filters can have an example or a usual value.
        foreach (var filter in item.Array("parameters").Where(static f => f.Has("default"))) text.Append(filter.Text("name")).Append(": ").Append(filter.GetProperty("default")).Append('\n');
        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    private static void AppendQuery(StringBuilder text, JsonElement card)
    {
        if (card.Object("dataset_query") is not { } query) return;

        // Newer versions keep a list of stages. A question built without SQL is kept as it is, with its filters.
        var sql = query.Array("stages").Select(static s => s.Text("native")).Append(query.Object("native")?.Text("query")).Where(static s => !string.IsNullOrWhiteSpace(s)).ToList();
        if (sql.Count > 0) text.Append("```sql\n").AppendJoin('\n', sql).Append("\n```\n\n");
        else text.Append(query.GetRawText()).Append("\n\n");
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var pub = new PrincipalRecord("public:metabase-link", "Public Metabase Shared Link (public_uuid)", "anonymous", External: true, BroadScope: true);
        var orgAll = new PrincipalRecord("group:metabase-our-analytics", "All Metabase Users (Root 'Our Analytics')", "group", BroadScope: true);
        var secOps = new PrincipalRecord("group:metabase-secops-collection", "Metabase SecOps Restricted Collection", "group", BroadScope: false);

        var repoId = $"metabase:{sourceId}:agency-bi";
        var secRepoId = $"metabase:{sourceId}:secops-bi";

        var pubGrants = new List<AccessGrant>
        {
            new("mb-fix-pub", pub.Id, pub.DisplayName, pub.Type, "read", "metabase-public-link", repoId,
                "Public Metabase link enabled on citizen grants applicant question", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var orgGrants = new List<AccessGrant>
        {
            new("mb-fix-org", orgAll.Id, orgAll.DisplayName, orgAll.Type, "read", "metabase-root-collection", repoId,
                "Saved SQL question stored in root 'Our Analytics' visible to all agency staff", LinkScope: "organization"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("mb-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "metabase-collection-acl", secRepoId,
                "Restricted SecOps Metabase collection"),
        };
        var baseGrants = new List<AccessGrant>
        {
            new("mb-fix-base", secOps.Id, secOps.DisplayName, secOps.Type, "read", "metabase-instance-baseline", repoId,
                "Metabase instance baseline members"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(repoId, sourceId, ConnectorTypes.MetabaseBi, "Metabase BI: Agency Analytics",
                "https://bi.internal.gov.au/", "metabase-instance", true, true, true,
                new Dictionary<string, string> { ["instance"] = "agency-bi", ["region"] = region },
                baseGrants, Region: region, PublicAccessReason: "Public Metabase question link active on citizen grant dataset"),
            new(secRepoId, sourceId, ConnectorTypes.MetabaseBi, "Metabase BI: SecOps Restricted Collection",
                "https://bi.internal.gov.au/collection/secops", "metabase-collection", true, false, true,
                new Dictionary<string, string> { ["collection"] = "secops", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"metabase:{sourceId}:pub-grants",
                CanonicalUri: "https://bi.internal.gov.au/public/question/8f4c2e1b-7d30-4a9e-b1c5-6f2e9a4d8031",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.MetabaseBi,
                RepositoryId: repoId,
                RepositoryName: "Metabase BI: Agency Analytics",
                Name: "card-public-grants-export.md",
                Path: "/our-analytics/card-public-grants-export.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mb:pub:grants"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Grants BI Team",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "mb:pub:grants", ["region"] = region }),
            new(
                Id: $"metabase:{sourceId}:root-payroll",
                CanonicalUri: "https://bi.internal.gov.au/question/42",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.MetabaseBi,
                RepositoryId: repoId,
                RepositoryName: "Metabase BI: Agency Analytics",
                Name: "card-root-payroll-sql.md",
                Path: "/our-analytics/card-root-payroll-sql.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mb:root:payroll"]).Length,
                LastModifiedAt: now,
                Grants: orgGrants,
                OwnerDisplayName: "Payroll Reporting",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "mb:root:payroll", ["region"] = region }),
            new(
                Id: $"metabase:{sourceId}:root-suppliers",
                CanonicalUri: "https://bi.internal.gov.au/question/43",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.MetabaseBi,
                RepositoryId: repoId,
                RepositoryName: "Metabase BI: Agency Analytics",
                Name: "card-root-supplier-audit.md",
                Path: "/our-analytics/card-root-supplier-audit.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mb:root:suppliers"]).Length,
                LastModifiedAt: now,
                Grants: orgGrants,
                OwnerDisplayName: "Finance BI",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "mb:root:suppliers", ["region"] = region }),
            new(
                Id: $"metabase:{sourceId}:priv-kpi",
                CanonicalUri: "https://bi.internal.gov.au/question/99",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.MetabaseBi,
                RepositoryId: secRepoId,
                RepositoryName: "Metabase BI: SecOps Restricted Collection",
                Name: "card-secops-kpi-rollup.md",
                Path: "/collections/secops/card-secops-kpi-rollup.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["mb:priv:kpi"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "mb:priv:kpi", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.MetabaseBi,
            sourceId,
            "fixture",
            now,
            [pub, orgAll, secOps],
            repositories,
            assets,
            []);
    }

    private static string SanitiseFileName(string title)
    {
        var sb = new StringBuilder(title.Length);
        foreach (var ch in title)
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_') sb.Append(ch);
            else if (char.IsWhiteSpace(ch)) sb.Append('-');
        }
        var clean = sb.ToString().Trim('-');
        if (string.IsNullOrWhiteSpace(clean)) return "question";
        return clean.Length > 60 ? clean[..60] : clean;
    }

    private static (string ApiKey, string Identity) ResolveApiKey(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_METABASE_API_KEY"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Metabase API key environment variable '{envVar}' is not set.");
        }

        return (raw.Trim(), $"metabase-key-env:{envVar}");
    }

    private static HttpRequestMessage CreateMetabaseGetRequest(Uri uri, string apiKey)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.TryAddWithoutValidation("x-api-key", apiKey);
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
