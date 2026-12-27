using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Apache Airflow inspector (REST API v1 for Airflow 2, and v2 for
/// Airflow 3). Reads every variable, the full details of every connection, and the source code of
/// every workflow. Access comes from Airflow's roles, and from what a visitor who has not signed in
/// is shown. Zero write verbs are ever issued and credentials are read solely from the environment.
/// </summary>
public sealed class AirflowVarsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AirflowVars;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["airflow:variables"] =
            "# OFFICIAL: Sensitive - Sovereign Analytics Airflow Variables\n" +
            "ORDER_ID=865 414 088\n" +
            "SAMPLE_CITIZEN_TFN=123 456 782\n" +
            "LAKEHOUSE_AWS_KEY=AKIA5RFL9K2M4P7W8X3Q\n" +
            "DATABRICKS_PAT=dapi" + "7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d\n",
        ["airflow:connections"] =
            "{\n" +
            "  \"classification\": \"PROTECTED\",\n" +
            "  \"connections\": [\n" +
            "    {\n" +
            "      \"connection_id\": \"citizen_health_pg\",\n" +
            "      \"conn_type\": \"postgres\",\n" +
            "      \"host\": \"health-etl.ap-southeast-2.internal\",\n" +
            "      \"description\": \"Staging fixture verification Medicare 2428 77910 1\",\n" +
            "      \"extra\": \"{\\\"dsn\\\":\\\"postgresql://etl_svc:S3cur3A1rfl0w99!@health-etl.ap-southeast-2.internal:5432/health\\\"}\"\n" +
            "    }\n" +
            "  ]\n" +
            "}\n",
        ["airflow:dags:clean"] =
            "# Sovereign SecOps DAG Catalogue\n\n" +
            "- `ism_audit_rollup`: Daily aggregated infrastructure posture telemetry (non-sensitive).\n" +
            "- `warehouse_vacuum`: Nightly PostgreSQL maintenance job.\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Apache Airflow", async client =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            var root = await IsAirflow3Async(client, context, server, cancellationToken) ? "api/v2" : "api/v1";
            return new Question(server, () => CreateGetRequest(new Uri(server, $"{root}/variables?limit=1"), signIn), identity, NoSignIn: signIn is null);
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

        if (LiveInventory.ListedText(asset, maxBytes) is { } listed) return listed;
        if (asset.Metadata?.TryGetValue("path", out var path) != true) return [];

        var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        if (await api.GetAsync(new Uri(server, path!), cancellationToken, CoverageScopes.Content) is not { } answer) return [];

        // Source code comes inside an answer. A connection is the answer.
        return LiveInventory.Cut(Encoding.UTF8.GetBytes(answer.Text("content") ?? Describe(answer)), maxBytes);
    }

    private static Task<bool> IsAirflow3Async(HttpClient client, ConnectorContext context, Uri server, CancellationToken ct) =>
        new PagedApi(client, context, static uri => CreateGetRequest(uri, null)).AnyoneCanReadAsync(new Uri(server, "api/v2/version"), ct);

    /// <summary>Writes a connection one field to a line. Its extra settings are JSON of their own.</summary>
    private static string Describe(JsonElement connection)
    {
        var text = new StringBuilder();
        foreach (var field in connection.EnumerateObject())
        {
            if (field.Value.ValueKind != JsonValueKind.Null && field.Value.ToString() is { Length: > 0 } value) text.Append(field.Name).Append(": ").AppendLine(value);
        }

        return text.ToString();
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "variables, connections and workflows");
        var isAirflow3 = await IsAirflow3Async(client, context, server, ct);
        var root = isAirflow3 ? "api/v2" : "api/v1";
        var next = NextPage.Offset("offset", static page => page.Whole("total_entries"));
        var roles = await ReadRolesAsync();

        var id = $"airflow:{context.Source.Id}";
        var openTo = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var kind in new[] { "variables", "connections", "dags" }) openTo[kind] = await visitor.AnyoneCanReadAsync(new Uri(server, $"{root}/{kind}?limit=1"), ct);
        var repository = found.Repository(
            id, $"Airflow: {server.Host}", server.AbsoluteUri, "airflow-cluster", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
            publicReason: openTo.Values.All(static open => open) ? "Airflow shows its variables, connections and workflows to anyone, without signing in" : null, tags: new() { ["host"] = server.Host });

        await foreach (var variable in api.ListAsync(new Uri(server, $"{root}/variables?limit=100"), PagedApi.In("variables"), next, ct))
        {
            if (found.IsFull()) break;
            if (variable.Text("key") is not { Length: > 0 } key) continue;
            var value = (variable.Text("value") ?? string.Empty).Replace('\r', ' ').Replace('\n', ' ');
            found.Text(repository, $"{id}:variable:{key}", $"{key}.env", $"/variables/{key}.env", new Uri(server, "variable/list/").AbsoluteUri, "text/plain", Readers("variables", "Variables", $"{id}:variable:{key}"), $"{key}={value}\n");
        }

        await foreach (var connection in api.ListAsync(new Uri(server, $"{root}/connections?limit=100"), PagedApi.In("connections"), next, ct))
        {
            if (found.IsFull()) break;
            if (connection.Text("connection_id") is not { Length: > 0 } name) continue;

            // The list leaves out the extra settings, which is where keys are kept.
            found.Item(
                repository, $"{id}:connection:{name}", $"{name}.connection.txt", $"/connections/{name}.connection.txt", new Uri(server, "connection/list/").AbsoluteUri, "text/plain", Readers("connections", "Connections", $"{id}:connection:{name}"),
                new() { ["path"] = $"{root}/connections/{Uri.EscapeDataString(name)}" });
        }

        // One file can define several workflows.
        var files = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var dag in api.ListAsync(new Uri(server, $"{root}/dags?limit=100&{(isAirflow3 ? "exclude_stale" : "only_active")}=false"), PagedApi.In("dags"), next, ct))
        {
            if (found.IsFull()) break;
            if (dag.Text("dag_id") is not { Length: > 0 } name || (isAirflow3 ? name : dag.Text("file_token")) is not { } token || !files.Add(dag.Text("fileloc") ?? token)) continue;
            found.Item(
                repository, $"{id}:workflow:{name}", $"{name}.py", $"/workflows/{name}.py", new Uri(server, $"dags/{Uri.EscapeDataString(name)}").AbsoluteUri, "text/x-python", Readers("dags", "DAG Code", $"{id}:workflow:{name}", $"DAG:{name}"),
                new() { ["path"] = $"{root}/dagSources/{Uri.EscapeDataString(token)}" }, owner: dag.Strings("owners") is { Count: > 0 } owners ? string.Join(", ", owners) : null);
        }

        return found.Build();

        List<AccessGrant> Readers(string kind, string resource, string target, string? workflow = null)
        {
            List<AccessGrant> grants = openTo[kind] ? [found.Grant(LiveInventory.Anyone, "airflow-anonymous-api", target)] : [];
            if (roles is null)
            {
                grants.Add(found.Grant(new PrincipalRecord("airflow:permitted", "People who Airflow lets read this", "group"), "airflow-permission", target));
                return grants;
            }

            grants.AddRange(roles.Where(role => role.Reads.Contains(resource) && (workflow is null || role.Reads.Contains("DAGs") || role.Reads.Contains(workflow))).Select(role => found.Grant(role.Who, "airflow-role", target)));
            return grants;
        }

        // Null when Airflow will not say, or uses a sign-in service that keeps its own roles.
        async Task<List<(PrincipalRecord Who, HashSet<string> Reads)>?> ReadRolesAsync()
        {
            var home = isAirflow3 ? "auth/fab/v1" : root;
            if (await api.GetAsync(new Uri(server, $"{home}/roles?limit=1"), ct, CoverageScopes.Identity) is null) return null;
            var members = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            await foreach (var user in api.ListAsync(new Uri(server, $"{home}/users?limit=100"), PagedApi.In("users"), next, ct, CoverageScopes.Identity))
            {
                if (user.Text("username") is not { Length: > 0 } name || user.Flag("active") == false) continue;
                var fullName = $"{user.Text("first_name")} {user.Text("last_name")}".Trim();
                var who = found.Know(new PrincipalRecord($"airflow:user:{name}", fullName.Length > 0 ? fullName : name, "user", user.Text("email")));
                foreach (var role in user.Array("roles").Select(static r => r.Text("name")).OfType<string>())
                {
                    if (!members.TryGetValue(role, out var people)) members[role] = people = [];
                    people.Add(who.Id);
                }
            }

            var all = new List<(PrincipalRecord, HashSet<string>)>();
            await foreach (var role in api.ListAsync(new Uri(server, $"{home}/roles?limit=100"), PagedApi.In("roles"), next, ct, CoverageScopes.Identity))
            {
                // "Public" is what a visitor gets, which was tested above.
                if (role.Text("name") is not { Length: > 0 } name || name == "Public") continue;
                var people = members.GetValueOrDefault(name) ?? [];
                all.Add((
                    new PrincipalRecord($"airflow:role:{name}", $"People with the role {name}", "group", MemberIds: people, MemberCount: people.Count, BroadScope: PrincipalNaming.LooksOrganisationWide(name)),
                    role.Array("actions").Where(static a => a.Object("action")?.Text("name") == "can_read").Select(static a => a.Object("resource")?.Text("name")).OfType<string>().ToHashSet(StringComparer.Ordinal)));
            }

            return all;
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("airflow:principal:anonymous", "Unauthenticated Airflow REST API / AUTH_ROLE_PUBLIC", "anonymous", External: true, BroadScope: true);
        var opRole = new PrincipalRecord("airflow:role:op-viewer-users", "Airflow Op / Viewer RBAC Roles (All Data Engineers)", "group", BroadScope: true);
        var secAdmin = new PrincipalRecord("airflow:role:secops-admin", "SecOps Airflow Administrators", "group", BroadScope: false);

        var pubRepoId = "airflow:cluster:fixture:analytics-public";
        var opRepoId = "airflow:cluster:fixture:health-etl";
        var privRepoId = "airflow:cluster:fixture:secops-ops";

        var pubGrants = new List<AccessGrant>
        {
            new("airflow-fix-pub-1", anon.Id, anon.DisplayName, anon.Type, "read", "airflow-unauthenticated-api", pubRepoId,
                "Airflow cluster 'analytics-public' exposes /api/v1/variables with AUTH_ROLE_PUBLIC enabled", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var opGrants = new List<AccessGrant>
        {
            new("airflow-fix-op-1", opRole.Id, opRole.DisplayName, opRole.Type, "read", "airflow-op-viewer-rbac", opRepoId,
                "Airflow Connections extra JSON readable by broad Op and Viewer roles"),
        };

        var privGrants = new List<AccessGrant>
        {
            new("airflow-fix-priv-1", secAdmin.Id, secAdmin.DisplayName, secAdmin.Type, "read", "airflow-secops-rbac", privRepoId,
                "Restricted SecOps Airflow DAG catalogue"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.AirflowVars, "Airflow: analytics-public.agency.gov.au", "https://airflow-analytics.agency.gov.au/variable/list/", "airflow-cluster", true, true, true,
                new Dictionary<string, string> { ["cluster"] = "analytics-public", ["region"] = region }, pubGrants, Region: region, PublicAccessReason: "AUTH_ROLE_PUBLIC permits anonymous REST API variable reads"),
            new(opRepoId, sourceId, ConnectorTypes.AirflowVars, "Airflow: health-etl.agency.gov.au", "https://airflow-health.agency.gov.au/connection/list/", "airflow-cluster", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "health-etl", ["region"] = region }, opGrants, Region: region),
            new(privRepoId, sourceId, ConnectorTypes.AirflowVars, "Airflow: secops-ops.agency.gov.au", "https://airflow-secops.agency.gov.au/home", "airflow-cluster", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "secops-ops", ["region"] = region }, privGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("airflow:fix:vars", "https://airflow-analytics.agency.gov.au/variable/list/", sourceId, ConnectorTypes.AirflowVars, pubRepoId, "Airflow: analytics-public.agency.gov.au", "airflow-variables.env", "/analytics-public/variables/airflow-variables.env", "text/plain", FixtureContentMap["airflow:variables"].Length, now, pubGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "airflow:variables" }),
            new("airflow:fix:conns", "https://airflow-health.agency.gov.au/connection/list/", sourceId, ConnectorTypes.AirflowVars, opRepoId, "Airflow: health-etl.agency.gov.au", "connections-extra.json", "/health-etl/connections/connections-extra.json", "application/json", FixtureContentMap["airflow:connections"].Length, now, opGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "airflow:connections" }),
            new("airflow:fix:dags", "https://airflow-secops.agency.gov.au/home", sourceId, ConnectorTypes.AirflowVars, privRepoId, "Airflow: secops-ops.agency.gov.au", "secops-dag-catalogue.md", "/secops-ops/dags/secops-dag-catalogue.md", "text/markdown", FixtureContentMap["airflow:dags:clean"].Length, now, privGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "airflow:dags:clean" }),
        };

        return new ConnectorInventory(ConnectorTypes.AirflowVars, sourceId, "fixture", now, [anon, opRole, secAdmin], repositories, assets, []);
    }

    private static (AuthenticationHeaderValue? Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            return (null, "anonymous-readonly");
        }

        var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar.Trim());
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException($"Apache Airflow credential environment variable '{settings.DelegatedTokenEnvVar}' is not set.");
        }

        var trimmed = token.Trim();
        if (trimmed.Contains(':', StringComparison.Ordinal) && !trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmed));
            return (new AuthenticationHeaderValue("Basic", encoded), $"env:{settings.DelegatedTokenEnvVar} (Basic)");
        }

        var bearer = trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? trimmed["Bearer ".Length..].Trim()
            : trimmed;
        return (new AuthenticationHeaderValue("Bearer", bearer), $"env:{settings.DelegatedTokenEnvVar} (Bearer)");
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
