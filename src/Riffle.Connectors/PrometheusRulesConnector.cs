using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Prometheus &amp; Alertmanager Rules &amp; Runtime Config inspector
/// (HTTP GET /api/v1/status/buildinfo, /api/v1/status/config, and /api/v1/rules).
/// Detects unauthenticated Prometheus/Alertmanager endpoints exposing runtime YAML scrape credentials,
/// webhook secrets, Basic Auth headers, or sample Australian citizen PII embedded inside alert annotations.
/// Zero write verbs are ever issued, credentials are read solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class PrometheusRulesConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.PrometheusRules;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["prom:unauth:config"] =
            "# OFFICIAL: Sensitive\n" +
            "global:\n" +
            "  scrape_interval: 15s\n" +
            "scrape_configs:\n" +
            "  - job_name: grants-postgres-exporter\n" +
            "    Authorization: Basic ZGVwbG95X2JvdDpTM2N1cjNQc01vbjk5IQ==\n" +
            "    exporter_dsn: postgresql://prom_ro:S3cur3Pr0m99!@db-syd.internal:5432/grants\n" +
            "alerting:\n" +
            "  slack_webhook: https://hook" + "s.slack.com/services/T01AGENCYAU/B02ALERTS99/aBcDeFgHiJkLmNoPqRsTuVwX\n",
        ["prom:broad:rules"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "groups:\n" +
            "  - name: citizen-disbursement-alerts\n" +
            "    rules:\n" +
            "      - alert: FailedCitizenTransfer\n" +
            "        order_id: 865 414 088\n" +
            "        employee_tfn: 123 456 782\n" +
            "        medicare_number: 2428 77910 1\n" +
            "        grafana_token: glsa" + "_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456_9a8b7c6d\n",
        ["prom:secops:clean"] =
            "groups:\n" +
            "  - name: secops-uptime-baseline\n" +
            "    rules:\n" +
            "      - alert: NodeDown\n" +
            "        expr: up == 0\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Prometheus", async client =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = SignIn.Read(context.Source.Settings);
            // Alertmanager keeps its settings at another address.
            using var alertmanager = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(new Uri(server, "api/v2/status"), signIn), cancellationToken: cancellationToken);
            var page = alertmanager.IsSuccessStatusCode ? "api/v2/status" : "api/v1/status/config";
            return new Question(server, () => CreateGetRequest(new Uri(server, page), signIn), identity, NoSignIn: signIn is null);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "sovereign-onprem");
        }

        return await DiscoverLiveAsync(context, cancellationToken);
    }

    public Task<byte[]> ReadAssetSampleAsync(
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
                return Task.FromResult(bytes.Length <= maxBytes ? bytes : bytes[..maxBytes]);
            }

            return Task.FromResult<byte[]>([]);
        }

        if (LiveInventory.ListedText(asset, maxBytes) is { } listed) return Task.FromResult(listed);

        return Task.FromResult<byte[]>([]);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = SignIn.Read(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "settings and rule groups");

        // Alertmanager keeps its settings at another address, and has no rules.
        var isAlertmanager = await api.GetAsync(new Uri(server, "api/v2/status"), ct, CoverageRecorder.NotCounted) is { } status && status.Object("config") is not null;
        var settingsPage = isAlertmanager ? "api/v2/status" : "api/v1/status/config";
        var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, settingsPage), ct);
        var id = $"prometheus:{context.Source.Id}";
        var product = isAlertmanager ? "Alertmanager" : "Prometheus";

        // Neither product has accounts of its own. Whatever stands in front of it decides who gets in.
        var grant = isOpen
            ? found.Grant(LiveInventory.Anyone, "prometheus-anonymous-api", id)
            : found.Grant(new PrincipalRecord("prometheus:permitted", $"People who can sign in to {product}", "group"), "prometheus-sign-in", id);
        var repository = found.Repository(
            id, $"{product}: {server.Host}", server.AbsoluteUri, "prometheus-instance", [grant], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: isOpen ? $"{product} shows its settings to anyone, without signing in" : null, tags: new() { ["host"] = server.Host });

        var answer = await api.GetAsync(new Uri(server, settingsPage), ct);
        if ((answer?.Object("data")?.Text("yaml") ?? answer?.Object("config")?.Text("original")) is { Length: > 0 } yaml)
        {
            var file = isAlertmanager ? "alertmanager-config.yml" : "prometheus-config.yml";
            found.Text(repository, $"{id}:runtime-config", file, $"/status/{file}", new Uri(server, isAlertmanager ? "#/status" : "config").AbsoluteUri, "application/x-yaml", [], yaml);
        }

        if (isAlertmanager) return found.Build();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var group in api.ListAsync(new Uri(server, "api/v1/rules"), static root => root.Object("data")?.Array("groups") ?? [], NextPage.None, ct))
        {
            if (found.IsFull()) break;
            if (group.Text("name") is not { Length: > 0 } name) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => name.Contains(w.Trim(), StringComparison.OrdinalIgnoreCase))) continue;

            // Two rule files can each have a group of the same name.
            var key = seen.Add(name) ? name : $"{group.Text("file")}:{name}";
            found.Text(repository, $"{id}:rule-group:{key}", $"{name}.yml", $"/rules/{name}.yml", new Uri(server, "rules").AbsoluteUri, "application/x-yaml", [], RenderRuleGroupYaml(name, group));
        }

        return found.Build();
    }

    private static string RenderRuleGroupYaml(string groupName, JsonElement groupEl)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"group: {groupName}");
        if (groupEl.TryGetProperty("rules", out var rulesEl) && rulesEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in rulesEl.EnumerateArray())
            {
                if (r.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String)
                {
                    sb.AppendLine($"alert: {nEl.GetString()}");
                }

                if (r.TryGetProperty("query", out var qEl) && qEl.ValueKind == JsonValueKind.String)
                {
                    sb.AppendLine($"expr: {qEl.GetString()}");
                }

                AppendFlatMap(sb, r, "labels");
                AppendFlatMap(sb, r, "annotations");
            }
        }

        return sb.ToString();
    }

    private static void AppendFlatMap(StringBuilder sb, JsonElement parent, string propName)
    {
        if (!parent.TryGetProperty(propName, out var obj) || obj.ValueKind != JsonValueKind.Object) return;
        foreach (var kv in obj.EnumerateObject())
        {
            var val = kv.Value.ValueKind == JsonValueKind.String ? kv.Value.GetString() : kv.Value.GetRawText();
            if (!string.IsNullOrWhiteSpace(val))
            {
                sb.AppendLine($"{kv.Name}: {val.Replace('\r', ' ').Replace('\n', ' ')}");
            }
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("prometheus:principal:anonymous", "Prometheus Unauthenticated HTTP API", "anonymous", External: true, BroadScope: true);
        var ops = new PrincipalRecord("prometheus:group:observability-viewers", "Observability Platform Viewers (All Engineers)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("prometheus:group:secops-monitoring-admins", "SecOps Monitoring Admins", "group", BroadScope: false);

        const string unauthRepoId = "prometheus:fixture:unauth-prom";
        const string broadRepoId = "prometheus:fixture:alert-rules";
        const string secRepoId = "prometheus:fixture:secops-prom";

        var unauthGrants = new List<AccessGrant>
        {
            new("prom-fix-unauth", anon.Id, anon.DisplayName, anon.Type, "read", "prometheus-unauthenticated-api", unauthRepoId,
                "Prometheus /api/v1/status/config served without authentication", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var broadGrants = new List<AccessGrant>
        {
            new("prom-fix-broad", ops.Id, ops.DisplayName, ops.Type, "read", "prometheus-authenticated-viewers", broadRepoId,
                "Prometheus alert rule group readable by all engineering staff"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("prom-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "prometheus-secops-acl", secRepoId,
                "Restricted SecOps uptime rule group"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.PrometheusRules, "Prometheus: prom-syd.agency.gov.au",
                "https://prom-syd.agency.gov.au/config", "prometheus-instance", true, true, true,
                new Dictionary<string, string> { ["host"] = "prom-syd.agency.gov.au", ["region"] = region },
                unauthGrants, Region: region, PublicAccessReason: "Prometheus web.config authentication disabled"),
            new(broadRepoId, sourceId, ConnectorTypes.PrometheusRules, "Prometheus Rules: prom-syd.agency.gov.au",
                "https://prom-syd.agency.gov.au/rules", "prometheus-rules", true, false, true,
                new Dictionary<string, string> { ["host"] = "prom-syd.agency.gov.au", ["region"] = region },
                broadGrants, Region: region),
            new(secRepoId, sourceId, ConnectorTypes.PrometheusRules, "Prometheus SecOps: prom-syd.agency.gov.au",
                "https://prom-syd.agency.gov.au/rules#secops", "prometheus-rules", true, false, true,
                new Dictionary<string, string> { ["host"] = "prom-syd.agency.gov.au", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"prometheus:{sourceId}:config",
                CanonicalUri: "https://prom-syd.agency.gov.au/api/v1/status/config",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.PrometheusRules,
                RepositoryId: unauthRepoId,
                RepositoryName: "Prometheus: prom-syd.agency.gov.au",
                Name: "prometheus-config.yml",
                Path: "/status/prometheus-config.yml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["prom:unauth:config"]).Length,
                LastModifiedAt: now,
                Grants: unauthGrants,
                OwnerDisplayName: "Platform Observability",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "prom:unauth:config", ["region"] = region }),
            new(
                Id: $"prometheus:{sourceId}:citizen-rules",
                CanonicalUri: "https://prom-syd.agency.gov.au/rules#citizen-disbursement-alerts",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.PrometheusRules,
                RepositoryId: broadRepoId,
                RepositoryName: "Prometheus Rules: prom-syd.agency.gov.au",
                Name: "citizen-alerts-rules.yml",
                Path: "/rules/citizen-alerts-rules.yml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["prom:broad:rules"]).Length,
                LastModifiedAt: now,
                Grants: broadGrants,
                OwnerDisplayName: "Grants SRE",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "prom:broad:rules", ["region"] = region }),
            new(
                Id: $"prometheus:{sourceId}:secops-clean",
                CanonicalUri: "https://prom-syd.agency.gov.au/rules#secops-uptime-baseline",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.PrometheusRules,
                RepositoryId: secRepoId,
                RepositoryName: "Prometheus SecOps: prom-syd.agency.gov.au",
                Name: "secops-uptime-rules.yml",
                Path: "/rules/secops-uptime-rules.yml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["prom:secops:clean"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "prom:secops:clean", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.PrometheusRules,
            sourceId,
            "fixture",
            now,
            [anon, ops, secOps],
            repositories,
            assets,
            []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? authHeader)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (authHeader is not null)
        {
            req.Headers.Authorization = authHeader;
        }

        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
