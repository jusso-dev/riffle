using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Grafana Dashboards, Datasource Metadata &amp; Alert Rules inspector
/// (HTTP GET /api/health, /api/search?type=dash-db, /api/dashboards/uid/{uid}, and /api/v1/provisioning/alert-rules).
/// Detects embedded credentials, webhook tokens, or citizen sample identifiers in dashboard SQL/PromQL panels
/// and alerting templates, as well as unauthenticated GF_AUTH_ANONYMOUS_ENABLED instances.
/// Zero write verbs are ever issued, tokens are read solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class GrafanaDashboardsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GrafanaDashboards;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["graf:public:dash"] =
            "{\n" +
            "  \"title\": \"Citizen Grants Live Operations\",\n" +
            "  \"classification\": \"OFFICIAL: Sensitive\",\n" +
            "  \"panels\": [\n" +
            "    {\n" +
            "      \"title\": \"Sample Failed Disbursements\",\n" +
            "      \"orderId\": \"865 414 088\",\n" +
            "      \"employeeTfn\": \"123 456 782\",\n" +
            "      \"rawSql\": \"SELECT * FROM dblink('postgresql://grafana_ro:S3cur3Gr4f99!@db-syd.internal:5432/grants', 'SELECT 1')\"\n" +
            "    }\n" +
            "  ]\n" +
            "}\n",
        ["graf:broad:alerts"] =
            "{\n" +
            "  \"title\": \"Provisioned Alert Contact Rules\",\n" +
            "  \"classification\": \"PROTECTED\",\n" +
            "  \"rules\": [\n" +
            "    {\n" +
            "      \"name\": \"Payroll Webhook Escalation\",\n" +
            "      \"slackWebhook\": \"https://hook" + "s.slack.com/services/T01AGENCYAU/B02PAYROLL9/aBcDeFgHiJkLmNoPqRsTuVwX\",\n" +
            "      \"grafanaToken\": \"glsa" + "_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456_9a8b7c6d\",\n" +
            "      \"sampleMedicare\": \"2428 77910 1\"\n" +
            "    }\n" +
            "  ]\n" +
            "}\n",
        ["graf:secops:clean"] =
            "{\n" +
            "  \"title\": \"SecOps Infrastructure Uptime\",\n" +
            "  \"panels\": [\n" +
            "    { \"title\": \"CPU Utilisation\", \"expr\": \"avg(rate(node_cpu_seconds_total[5m]))\" }\n" +
            "  ]\n" +
            "}\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Grafana", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/search?type=dash-db&limit=1"), signIn), identity, NoSignIn: signIn is null);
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
                return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
            }

            return [];
        }

        if (LiveInventory.ListedText(asset, maxBytes) is { } listed) return listed;
        if (asset.Metadata?.TryGetValue("path", out var path) != true) return [];
        var (authHeader, _) = SignIn.Read(context.Source.Settings);
        using var client = context.CreateHttpClient();
        using var response = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(new Uri(ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl), path!), authHeader), cancellationToken: cancellationToken);
        response.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadUpToAsync(response.Content, maxBytes, cancellationToken);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "dashboards, snapshots, alerts and data sources");
        var teams = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var folders = new Dictionary<string, List<AccessGrant>>(StringComparer.Ordinal);
        var everyone = new PrincipalRecord("grafana:role:viewer", "Everyone in the Grafana organisation", "group", BroadScope: true);
        var administrators = new PrincipalRecord("grafana:role:admin", "Grafana administrators", "group");

        // What a visitor is shown: dashboards when Grafana lets visitors in, and any that were shared by link.
        var search = new Uri(server, "api/search?type=dash-db&limit=1000");
        var open = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var dashboard in visitor.ListAsync(search, PagedApi.Array, NextPage.PageNumber("page"), ct, CoverageRecorder.NotCounted)) open.Add(dashboard.Text("uid") ?? string.Empty);
        var repository = found.Repository(
            $"grafana:{context.Source.Id}", $"Grafana: {server.Host}", server.AbsoluteUri, "grafana-instance", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: open.Count > 0 ? "Grafana lets anyone in, without signing in" : null, tags: new() { ["host"] = server.Host });
        await foreach (var shared in api.ListAsync(new Uri(server, "api/dashboards/public-dashboards"), PagedApi.In("publicDashboards"), SharedPage, ct, CoverageScopes.Posture))
        {
            if (shared.Flag("isEnabled") == true && shared.Text("dashboardUid") is { } uid && shared.Text("accessToken") is { } key && await visitor.AnyoneCanReadAsync(new Uri(server, $"api/public/dashboards/{key}"), ct)) open.Add(uid);
        }

        await foreach (var dashboard in api.ListAsync(search, PagedApi.Array, NextPage.PageNumber("page"), ct, required: true))
        {
            if (found.IsFull()) break;
            if (dashboard.Text("uid") is not { Length: > 0 } uid) continue;
            var title = dashboard.Text("title") ?? uid;
            var folder = dashboard.Text("folderTitle") ?? "General";
            if (!IsWanted(folder) && !IsWanted(title)) continue;
            var id = $"grafana:{context.Source.Id}:dashboard:{uid}";
            List<AccessGrant> grants = open.Contains(uid) ? [found.Grant(LiveInventory.Anyone, "grafana-anonymous", id)] : [];
            grants.AddRange(await ReadersAsync($"api/dashboards/uid/{Uri.EscapeDataString(uid)}/permissions", id));
            found.Item(repository, id, $"{uid}.json", $"/{folder}/{title}.json", new Uri(server, dashboard.Text("url")?.TrimStart('/') ?? $"d/{uid}").AbsoluteUri, "application/json", grants, new() { ["path"] = $"api/dashboards/uid/{Uri.EscapeDataString(uid)}" });
        }

        // A snapshot keeps a copy of the data it showed, for anyone who has its link.
        await foreach (var snapshot in api.ListAsync(new Uri(server, "api/dashboard/snapshots?limit=5000"), PagedApi.Array, NextPage.None, ct))
        {
            if (found.IsFull()) break;
            if (snapshot.Text("key") is not { Length: > 0 } key || !IsWanted(snapshot.Text("name"))) continue;
            var id = $"grafana:{context.Source.Id}:snapshot:{key}";
            var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, $"api/snapshots/{key}"), ct);
            found.Item(
                repository, id, $"{snapshot.Text("name") ?? key}.snapshot.json", $"/snapshots/{snapshot.Text("name") ?? key}.json", new Uri(server, $"dashboard/snapshot/{key}").AbsoluteUri, "application/json",
                [isOpen ? found.Grant(LiveInventory.Anyone, "grafana-snapshot-link", id) : found.Grant(everyone, "grafana-snapshot-link", id)], new() { ["path"] = $"api/snapshots/{key}" }, modified: snapshot.Text("updated"), created: snapshot.Text("created"));
        }

        await foreach (var rule in api.ListAsync(new Uri(server, "api/v1/provisioning/alert-rules"), PagedApi.Array, NextPage.None, ct))
        {
            if (found.IsFull()) break;
            if (rule.Text("uid") is not { Length: > 0 } uid || !IsWanted(rule.Text("title"))) continue;
            var folder = rule.Text("folderUID") ?? string.Empty;
            if (!folders.TryGetValue(folder, out var readers)) folders[folder] = readers = folder.Length == 0 ? [] : await ReadersAsync($"api/folders/{Uri.EscapeDataString(folder)}/permissions", $"grafana:{context.Source.Id}:folder:{folder}");
            found.Text(repository, $"grafana:{context.Source.Id}:alert:{uid}", $"{rule.Text("title") ?? uid}.alert.json", $"/alerts/{rule.Text("title") ?? uid}.json", new Uri(server, $"alerting/grafana/{uid}/view").AbsoluteUri, "application/json", readers, rule.GetRawText(), rule.Text("updated"));
        }

        foreach (var (path, kind, page) in new[] { ("api/datasources", "data source", "connections/datasources"), ("api/v1/provisioning/contact-points", "contact point", "alerting/notifications") })
        {
            await foreach (var item in api.ListAsync(new Uri(server, path), PagedApi.Array, NextPage.None, ct))
            {
                if (found.IsFull()) break;
                if ((item.Text("uid") ?? item.Text("name")) is not { Length: > 0 } key || !IsWanted(item.Text("name"))) continue;
                var id = $"grafana:{context.Source.Id}:{kind}:{key}";
                found.Text(repository, id, $"{item.Text("name") ?? key}.{kind.Replace(' ', '-')}.json", $"/{kind}s/{item.Text("name") ?? key}.json", new Uri(server, page).AbsoluteUri, "application/json", [found.Grant(administrators, "grafana-permission", id)], item.GetRawText());
            }
        }

        return found.Build();

        bool IsWanted(string? name) => settings.IncludeSites is not { Count: > 0 } wanted || wanted.Any(w => name?.Contains(w.Trim(), StringComparison.OrdinalIgnoreCase) == true);

        static Uri? SharedPage(ListPage page) => page.Root.Whole("page") * page.Root.Whole("perPage") < page.Root.Whole("totalCount") ? NextPage.PageNumber("page")(page) : null;

        async Task<List<AccessGrant>> ReadersAsync(string path, string target)
        {
            if (await api.GetAsync(new Uri(server, path), ct, CoverageScopes.Identity) is not { } answer) return [found.Grant(new PrincipalRecord("grafana:permitted", "People who Grafana lets open this", "group"), "grafana-permission", target)];
            var grants = new List<AccessGrant> { found.Grant(administrators, "grafana-permission", target, "admin") };
            foreach (var entry in PagedApi.Array(answer))
            {
                var who = entry.Text("role") is { Length: > 0 } role
                    ? role switch { "Viewer" => everyone, "Editor" => new PrincipalRecord("grafana:role:editor", "Grafana editors", "group"), _ => administrators }
                    : entry.Text("userLogin") is { Length: > 0 } login
                        ? new PrincipalRecord($"grafana:user:{login}", login, "user", entry.Text("userEmail"))
                        : entry.Whole("teamId") is { } team and > 0 ? await ReadTeamAsync(team, entry.Text("team")) : null;
                if (who is null || who == administrators) continue;
                var grant = found.Grant(who, "grafana-permission", target, entry.Whole("permission") switch { 4 => "admin", 2 => "write", _ => "read" });
                if (!grants.Contains(grant)) grants.Add(grant);
            }

            return grants;
        }

        async Task<PrincipalRecord> ReadTeamAsync(long id, string? name)
        {
            if (teams.TryGetValue($"{id}", out var known)) return known;
            var members = new List<string>();
            await foreach (var member in api.ListAsync(new Uri(server, $"api/teams/{id}/members"), PagedApi.Array, NextPage.None, ct, CoverageScopes.Identity))
            {
                if (member.Text("login") is { Length: > 0 } login) members.Add(found.Know(new PrincipalRecord($"grafana:user:{login}", member.Text("name") is { Length: > 0 } full ? full : login, "user", member.Text("email"))).Id);
            }

            return teams[$"{id}"] = new PrincipalRecord($"grafana:team:{id}", $"{name ?? $"Team {id}"} (Grafana team)", "group", MemberIds: members, MemberCount: members.Count, BroadScope: PrincipalNaming.LooksOrganisationWide(name));
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("grafana:principal:anonymous", "Grafana Anonymous Viewer (GF_AUTH_ANONYMOUS_ENABLED)", "anonymous", External: true, BroadScope: true);
        var viewers = new PrincipalRecord("grafana:group:org-viewers", "Grafana Organisation Viewers (All Staff)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("grafana:group:secops-folder-admins", "SecOps Grafana Folder Admins", "group", BroadScope: false);

        var pubRepoId = "grafana:instance:fixture:public-ops";
        var alertRepoId = "grafana:instance:fixture:alerting";
        var secRepoId = "grafana:instance:fixture:secops";

        var pubGrants = new List<AccessGrant>
        {
            new("graf-fix-pub-1", anon.Id, anon.DisplayName, anon.Type, "read", "grafana-anonymous-auth", pubRepoId,
                "GF_AUTH_ANONYMOUS_ENABLED exposes Citizen Grants dashboard JSON without login", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var broadGrants = new List<AccessGrant>
        {
            new("graf-fix-org-1", viewers.Id, viewers.DisplayName, viewers.Type, "read", "grafana-org-viewers", alertRepoId,
                "Provisioned alerting rules readable by all Grafana Organisation Viewers"),
        };

        var secGrants = new List<AccessGrant>
        {
            new("graf-fix-sec-1", secOps.Id, secOps.DisplayName, secOps.Type, "read", "grafana-folder-acl", secRepoId,
                "Restricted SecOps uptime dashboard folder"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.GrafanaDashboards, "Grafana: ops-telemetry.agency.gov.au", "https://grafana.agency.gov.au/d/grants-live", "grafana-instance", true, true, true,
                new Dictionary<string, string> { ["folder"] = "General", ["region"] = region }, pubGrants, Region: region, PublicAccessReason: "GF_AUTH_ANONYMOUS_ENABLED permits anonymous dashboard reads"),
            new(alertRepoId, sourceId, ConnectorTypes.GrafanaDashboards, "Grafana Alerting: ops-telemetry.agency.gov.au", "https://grafana.agency.gov.au/alerting/list", "grafana-alerting", true, false, true,
                new Dictionary<string, string> { ["folder"] = "Alerting", ["region"] = region }, broadGrants, Region: region),
            new(secRepoId, sourceId, ConnectorTypes.GrafanaDashboards, "Grafana SecOps: ops-telemetry.agency.gov.au", "https://grafana.agency.gov.au/d/secops-uptime", "grafana-instance", true, false, true,
                new Dictionary<string, string> { ["folder"] = "SecOps", ["region"] = region }, secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("graf:fix:dash", "https://grafana.agency.gov.au/d/grants-live", sourceId, ConnectorTypes.GrafanaDashboards, pubRepoId, "Grafana: ops-telemetry.agency.gov.au", "grants-live-ops.json", "/General/grants-live-ops.json", "application/json", FixtureContentMap["graf:public:dash"].Length, now, pubGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "graf:public:dash" }),
            new("graf:fix:alerts", "https://grafana.agency.gov.au/alerting/list", sourceId, ConnectorTypes.GrafanaDashboards, alertRepoId, "Grafana Alerting: ops-telemetry.agency.gov.au", "alert-rules.json", "/alerting/alert-rules.json", "application/json", FixtureContentMap["graf:broad:alerts"].Length, now, broadGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "graf:broad:alerts" }),
            new("graf:fix:clean", "https://grafana.agency.gov.au/d/secops-uptime", sourceId, ConnectorTypes.GrafanaDashboards, secRepoId, "Grafana SecOps: ops-telemetry.agency.gov.au", "secops-uptime.json", "/SecOps/secops-uptime.json", "application/json", FixtureContentMap["graf:secops:clean"].Length, now, secGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "graf:secops:clean" }),
        };

        return new ConnectorInventory(ConnectorTypes.GrafanaDashboards, sourceId, "fixture", now, [anon, viewers, secOps], repositories, assets, []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
