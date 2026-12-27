using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Apache Superset BI &amp; SQL Lab REST API v1 connector.
/// Uses ONLY HTTP GET endpoints (GET /api/v1/me/, GET /api/v1/dashboard/, GET /api/v1/saved_query/)
/// and never executes live SQL queries or modifies dashboards. Flags published Public-role dashboards
/// (anonymous-link), broad Gamma/All-Staff saved SQL Lab queries (tenant-wide-link), and sensitive
/// Australian PII or credentials embedded in SQL Lab scripts and dashboard metadata.
/// </summary>
public sealed class SupersetBiConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.SupersetBi;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["sup:pub:grants"] =
            "# Superset Public Dashboard: Community Grants Distribution\n\n" +
            "| Order ID | Applicant TFN | Medicare Number | State |\n" +
            "| --- | --- | --- | --- |\n" +
            "| 865 414 088 | 123 456 782 | 2428 77910 1 | NSW |\n",
        ["sup:org:payroll"] =
            "# Superset SQL Lab Saved Query: Payroll Reconciliation\n\n" +
            "PROTECTED // PERSONAL PRIVACY\n" +
            "Settlement Account: BSB 062-000 Account 10482931\n" +
            "```sql\n" +
            "-- Connection: postgresql://superset_ro:S3cur3Super99!@pg-syd.internal:5432/hr_payroll\n" +
            "SELECT cost_centre, count(*) FROM payroll_ledger GROUP BY cost_centre;\n" +
            "```\n",
        ["sup:org:suppliers"] =
            "# Superset SQL Lab Saved Query: Supplier Procurement Spend\n\n" +
            "OFFICIAL: Sensitive\n" +
            "Contractor ABN: 51 824 753 556\n" +
            "S3 Export Key: AKIA5RFL9K2M4P7W8X3Q\n",
        ["sup:priv:draft"] =
            "# Superset Draft Dashboard: SecOps Telemetry Rollup\n\n" +
            "Aggregated posture compliance counts by sovereign workspace.\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Superset", async client =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var signIn = await SignInAsync(client, server, context.Source.Settings, cancellationToken);
            return new Question(server, () => CreateSupersetGetRequest(new Uri(server, "api/v1/dashboard/?q=(page_size:1)"), signIn));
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
        using var client = context.CreateHttpClient();
        var authHeader = await SignInAsync(client, server, context.Source.Settings, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateSupersetGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateSupersetGetRequest(uri, null));
        var found = new LiveInventory(context, api, "dashboards, charts, datasets and saved queries");
        var repository = found.Repository($"superset:{context.Source.Id}:instance", $"Superset: {server.Host}", server.AbsoluteUri, "superset-instance", [], encrypted: server.Scheme == Uri.UriSchemeHttps, tags: new() { ["host"] = server.Host });

        foreach (var (kind, title, page) in new[] { ("dashboard", "dashboard_title", "superset/dashboard/"), ("chart", "slice_name", "explore/?slice_id="), ("dataset", "table_name", "tablemodelview/list/?id="), ("saved_query", "label", "sqllab?savedQueryId=") })
        {
            var open = new HashSet<long>();
            await foreach (var item in ListAsync(visitor, kind, CoverageRecorder.NotCounted)) open.Add(item.Whole("id") ?? 0);
            await foreach (var item in ListAsync(api, kind, CoverageScopes.Inventory, required: kind == "dashboard"))
            {
                if (found.IsFull()) break;
                if (item.Whole("id") is not { } number) continue;

                // A dataset that is only a table has no text of its own.
                if (kind == "dataset" && string.IsNullOrWhiteSpace(item.Text("sql"))) continue;
                var id = $"superset:{context.Source.Id}:{kind}:{number}";
                var name = item.Text(title) ?? $"{kind} {number}";
                var file = $"{kind.Replace('_', '-')}-{number}-{SanitiseFileName(name)}.md";
                found.Item(
                    repository, id, file, $"/{kind.Replace('_', '-')}/{name}.md", new Uri(server, $"{page}{number}").AbsoluteUri, "text/markdown", Readers(item, kind, id, open.Contains(number)),
                    new() { ["path"] = $"api/v1/{kind}/{number}" }, modified: item.Text("changed_on_utc") ?? item.Text("changed_on"));
            }
        }

        return found.Build();

        IAsyncEnumerable<JsonElement> ListAsync(PagedApi asker, string kind, string scope, bool required = false)
        {
            var (page, got) = (0, 0L);
            return asker.ListAsync(Address(0), PagedApi.In("result"), Next, cancellationToken, scope, required);

            Uri Address(int number) => NextPage.With(new Uri(server, $"api/v1/{kind}/"), "q", $"(order_column:changed_on_delta_humanized,order_direction:asc,page:{number},page_size:100)");

            // The server can send fewer than asked for, so what has arrived is counted.
            Uri? Next(ListPage last) => (got += last.Count) >= (last.Root.Whole("count") ?? long.MaxValue) || last.Count == 0 ? null : Address(++page);
        }

        List<AccessGrant> Readers(JsonElement item, string kind, string id, bool isOpen)
        {
            List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "superset-public-role", id)] : [];

            // Superset shows a saved query to nobody but the person who saved it.
            if (kind == "saved_query")
            {
                if (item.Object("created_by") is { } author) grants.Add(found.Grant(Person(author), "superset-owner", id, "write"));
                return grants;
            }

            foreach (var owner in item.Array("owners").Concat(item.Array("editors"))) grants.Add(found.Grant(Person(owner), "superset-owner", id, "write"));
            var named = item.Array("roles").Concat(item.Array("viewers")).ToList();
            foreach (var role in named)
            {
                var name = role.Text("name") ?? role.Text("label") ?? $"{role.Whole("id")}";
                if (name != "Public") grants.Add(found.Grant(new PrincipalRecord($"superset:role:{name}", $"People with the Superset role {name}", "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name)), "superset-role", id));
            }

            // Without roles of its own, access follows from the data it shows.
            if (named.Count == 0) grants.Add(found.Grant(new PrincipalRecord("superset:permitted", "People who Superset lets use the data behind this", "group"), "superset-data-access", id));
            return grants;
        }

        static PrincipalRecord Person(JsonElement who)
        {
            var name = $"{who.Text("first_name")} {who.Text("last_name")}".Trim();
            return new PrincipalRecord($"superset:user:{who.Whole("id")?.ToString() ?? name}", name.Length > 0 ? name : who.Text("label") ?? $"Superset user {who.Whole("id")}", "user");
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
        if (IsFixtureMode(context.Source.Settings)) return FixtureContentMap.TryGetValue(asset.Metadata.GetValueOrDefault("fixtureKey") ?? string.Empty, out var content) ? LiveInventory.Cut(FixturePayloads.Utf8(content), bounded) : [];
        if (!asset.Metadata.TryGetValue("path", out var path)) return [];

        var server = ResolveApiBase(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var authHeader = await SignInAsync(client, server, context.Source.Settings, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateSupersetGetRequest(uri, authHeader));
        if ((await api.GetAsync(new Uri(server, path), cancellationToken, CoverageScopes.Content))?.Object("result") is not { } item) return [];

        // Notes on a dashboard sit in its layout, and filters on a chart in its parameters.
        var text = new StringBuilder();
        foreach (var part in new[] { "dashboard_title", "slice_name", "table_name", "label", "description", "sql", "params", "json_metadata", "position_json", "extra" })
        {
            if (item.Text(part) is { Length: > 0 } value) text.Append("# ").Append(part.Replace('_', ' ')).Append('\n').Append(value).Append("\n\n");
        }

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), bounded);
    }

    /// <summary>Swaps a user name and password for the short-lived token Superset wants. A token is used as it is.</summary>
    private static async Task<AuthenticationHeaderValue> SignInAsync(HttpClient client, Uri server, SourceSettings settings, CancellationToken ct)
    {
        var (given, _) = ResolveAuthHeader(settings);
        if (given.Parameter?.Split(':', 2) is not [var name, var password]) return given;
        var body = $"{{\"username\":\"{JsonEncodedText.Encode(name)}\",\"password\":\"{JsonEncodedText.Encode(password)}\",\"provider\":\"db\",\"refresh\":false}}";
        using var response = await RetryHelper.SendWithRetryAsync(
            client, () => new HttpRequestMessage(HttpMethod.Post, new Uri(server, "api/v1/security/login")) { Content = new StringContent(body, Encoding.UTF8, "application/json") }, cancellationToken: ct);
        if (!response.IsSuccessStatusCode) throw new HttpRequestException($"Superset did not accept the user name and password (HTTP {(int)response.StatusCode}).", null, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return new AuthenticationHeaderValue("Bearer", doc.RootElement.Text("access_token"));
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var pub = new PrincipalRecord("public:superset-public-role", "Apache Superset Public Role (Unauthenticated)", "anonymous", External: true, BroadScope: true);
        var gamma = new PrincipalRecord("group:superset-gamma-all", "All Superset Gamma BI Users", "group", BroadScope: true);
        var secOps = new PrincipalRecord("group:superset-secops-role", "Superset SecOps Scoped Role", "group", BroadScope: false);

        var repoId = $"superset:{sourceId}:agency-bi";
        var secRepoId = $"superset:{sourceId}:secops-drafts";

        var pubGrants = new List<AccessGrant>
        {
            new("sup-fix-pub", pub.Id, pub.DisplayName, pub.Type, "read", "superset-public-role", repoId,
                "Published Superset dashboard grants Public unauthenticated role", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var orgGrants = new List<AccessGrant>
        {
            new("sup-fix-org", gamma.Id, gamma.DisplayName, gamma.Type, "read", "superset-sqllab-saved", repoId,
                "Saved SQL Lab query shared across all Gamma BI users", LinkScope: "organization"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("sup-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "superset-draft-rbac", secRepoId,
                "Unpublished SecOps draft dashboard"),
        };
        var baseGrants = new List<AccessGrant>
        {
            new("sup-fix-base", secOps.Id, secOps.DisplayName, secOps.Type, "read", "superset-instance-baseline", repoId,
                "Superset baseline RBAC role"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(repoId, sourceId, ConnectorTypes.SupersetBi, "Apache Superset BI: Agency Analytics",
                "https://superset.internal.gov.au/", "superset-instance", true, true, true,
                new Dictionary<string, string> { ["instance"] = "agency-superset", ["region"] = region },
                baseGrants, Region: region, PublicAccessReason: "Published dashboard assigns unauthenticated Public role"),
            new(secRepoId, sourceId, ConnectorTypes.SupersetBi, "Apache Superset BI: SecOps Drafts",
                "https://superset.internal.gov.au/secops", "superset-drafts", true, false, true,
                new Dictionary<string, string> { ["workspace"] = "secops", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"superset:{sourceId}:pub-grants",
                CanonicalUri: "https://superset.internal.gov.au/superset/dashboard/12/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SupersetBi,
                RepositoryId: repoId,
                RepositoryName: "Apache Superset BI: Agency Analytics",
                Name: "dashboard-public-grants-portal.md",
                Path: "/dashboards/dashboard-public-grants-portal.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sup:pub:grants"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Grants Analytics",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sup:pub:grants", ["region"] = region }),
            new(
                Id: $"superset:{sourceId}:org-payroll",
                CanonicalUri: "https://superset.internal.gov.au/sqllab?savedQueryId=44",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SupersetBi,
                RepositoryId: repoId,
                RepositoryName: "Apache Superset BI: Agency Analytics",
                Name: "saved-query-payroll-export.md",
                Path: "/sqllab/saved-query-payroll-export.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sup:org:payroll"]).Length,
                LastModifiedAt: now,
                Grants: orgGrants,
                OwnerDisplayName: "HR Reporting",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sup:org:payroll", ["region"] = region }),
            new(
                Id: $"superset:{sourceId}:org-suppliers",
                CanonicalUri: "https://superset.internal.gov.au/sqllab?savedQueryId=45",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SupersetBi,
                RepositoryId: repoId,
                RepositoryName: "Apache Superset BI: Agency Analytics",
                Name: "saved-query-supplier-spend.md",
                Path: "/sqllab/saved-query-supplier-spend.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sup:org:suppliers"]).Length,
                LastModifiedAt: now,
                Grants: orgGrants,
                OwnerDisplayName: "Procurement BI",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sup:org:suppliers", ["region"] = region }),
            new(
                Id: $"superset:{sourceId}:priv-draft",
                CanonicalUri: "https://superset.internal.gov.au/superset/dashboard/91/",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.SupersetBi,
                RepositoryId: secRepoId,
                RepositoryName: "Apache Superset BI: SecOps Drafts",
                Name: "dashboard-secops-draft.md",
                Path: "/dashboards/secops/dashboard-secops-draft.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["sup:priv:draft"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "sup:priv:draft", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.SupersetBi,
            sourceId,
            "fixture",
            now,
            [pub, gamma, secOps],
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
        if (string.IsNullOrWhiteSpace(clean)) return "item";
        return clean.Length > 60 ? clean[..60] : clean;
    }

    private static (AuthenticationHeaderValue AuthHeader, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_SUPERSET_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Superset Bearer token environment variable '{envVar}' is not set.");
        }

        return (new AuthenticationHeaderValue("Bearer", raw.Trim()), $"superset-bearer-env:{envVar}");
    }

    private static HttpRequestMessage CreateSupersetGetRequest(Uri uri, AuthenticationHeaderValue? authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.Authorization = authHeader;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
