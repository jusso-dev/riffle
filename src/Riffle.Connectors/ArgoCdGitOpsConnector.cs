using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only ArgoCD GitOps Applications &amp; AppProjects Inspector.
/// Uses ONLY HTTP GET endpoints (GET /api/version, GET /api/v1/projects, GET /api/v1/applications)
/// and NEVER triggers syncs, refreshes, rollbacks, or mutations. Reads the settings written into each
/// application (Helm values and parameters, plugin variables, Jsonnet variables and Kustomize patches).
/// Access comes from the roles of each project, and from what a visitor who has not signed in is shown.
/// </summary>
public sealed class ArgoCdGitOpsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ArgoCdGitOps;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["argo:anon:grants-portal"] =
            "# ArgoCD Application: grants-portal (project: default)\n" +
            "helm:\n" +
            "  values:\n" +
            "    order_id: \"865 414 088\"\n" +
            "    applicant_tfn: \"123 456 782\"\n" +
            "    medicare_number: \"2428 77910 1\"\n" +
            "    database_url: \"postgresql://argo_grants:S3cur3Argo99!@pg-syd.internal:5432/grants\"\n",
        ["argo:wildcard:payroll-sync"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "helm:\n" +
            "  parameters:\n" +
            "    - PAYROLL_BSB=062-000\n" +
            "    - PAYROLL_ACCOUNT=10482931\n" +
            "    - AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n",
        ["argo:default:billing-api"] =
            "# OFFICIAL: Sensitive\n" +
            "helm:\n" +
            "  values:\n" +
            "    supplier_abn: \"51 824 753 556\"\n" +
            "    stripe_webhook_secret: \"whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX2yZ4\"\n",
        ["argo:scoped:secops-eso"] =
            "# Scoped SecOps AppProject using External Secrets Operator\n" +
            "helm:\n" +
            "  values:\n" +
            "    secretStoreRef: sovereign-vault-kv2\n" +
            "    region: ap-southeast-2\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Argo CD", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveOptionalToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/v1/projects"), signIn), identity, NoSignIn: signIn is null);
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
        var found = new LiveInventory(context, api, "applications");
        var applications = new Uri(server, "api/v1/applications");

        // Argo CD sends an empty list to someone who may see nothing, so what a visitor sees is read, not assumed.
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var open = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var app in visitor.ListAsync(applications, PagedApi.In("items"), NextPage.None, cancellationToken, CoverageRecorder.NotCounted)) open.Add(NameOf(app));

        var projects = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        await foreach (var project in api.ListAsync(new Uri(server, "api/v1/projects"), PagedApi.In("items"), NextPage.None, cancellationToken, CoverageScopes.Identity))
        {
            if (project.Object("metadata")?.Text("name") is not { Length: > 0 } name) continue;
            projects[name] = project;
            if (HasWildcardProjectScope(project)) found.Warnings.Add($"Argo CD project '{name}' may deploy to any cluster or namespace.");
        }

        var byProject = new SortedDictionary<string, List<JsonElement>>(StringComparer.Ordinal);
        await foreach (var app in api.ListAsync(applications, PagedApi.In("items"), NextPage.None, cancellationToken, required: true))
        {
            var project = app.Object("spec")?.Text("project") is { Length: > 0 } named ? named : "default";
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(project, StringComparison.OrdinalIgnoreCase))) continue;
            if (!byProject.TryGetValue(project, out var apps)) byProject[project] = apps = [];
            apps.Add(app);
        }

        foreach (var (project, apps) in byProject)
        {
            var repository = found.Repository(
                $"argocd:{context.Source.Id}:project:{project}", $"Argo CD project: {project}", new Uri(server, $"settings/projects/{Uri.EscapeDataString(project)}").AbsoluteUri, "argocd-project", [],
                encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: apps.All(app => open.Contains(NameOf(app))) ? "Argo CD shows this project's applications to anyone, without signing in" : null,
                tags: new() { ["host"] = server.Host });
            foreach (var app in apps)
            {
                if (found.IsFull()) break;
                if (app.Object("metadata") is not { } metadata || metadata.Text("name") is not { Length: > 0 } name) continue;
                var id = $"argocd:{context.Source.Id}:app:{NameOf(app)}";
                List<AccessGrant> grants = open.Contains(NameOf(app)) ? [found.Grant(LiveInventory.Anyone, "argocd-anonymous-api", id)] : [];
                if (projects.TryGetValue(project, out var details)) grants.AddRange(RolesFor(details, project, name).Select(who => found.Grant(who, "argocd-project-role", id)));

                // Argo CD does not say through its API who holds the roles that cover every project.
                grants.Add(found.Grant(new PrincipalRecord("argocd:group:global-roles", "People whose Argo CD role covers every project", "group"), "argocd-global-role", id));
                found.Text(
                    repository, id, $"app-{name}.yaml", $"/projects/{project}/app-{name}.yaml", new Uri(server, $"applications/{metadata.Text("namespace") ?? "argocd"}/{name}").AbsoluteUri,
                    "application/x-yaml", grants, ExtractApplicationSpecYaml(name, project, app), created: metadata.Text("creationTimestamp"));
            }

            if (found.IsFull()) break;
        }

        return found.Build();

        // The same name can be used in two namespaces.
        static string NameOf(JsonElement app) => $"{app.Object("metadata")?.Text("namespace")}/{app.Object("metadata")?.Text("name")}";
    }

    /// <summary>Everyone in a project's roles whose rules let them see an application.</summary>
    private static IEnumerable<PrincipalRecord> RolesFor(JsonElement project, string projectName, string app)
    {
        foreach (var role in project.Object("spec")?.Array("roles") ?? [])
        {
            // For example: p, proj:web:readers, applications, get, web/*, allow
            var rules = role.Strings("policies").Select(static p => p.Split(',', StringSplitOptions.TrimEntries))
                .Where(p => p.Length >= 6 && p[0] == "p" && p[2] is "applications" or "*" && Covers(p[3], "get") && Covers(p[4], $"{projectName}/{app}")).ToList();
            if (rules.Count == 0 || rules.Any(static p => p[5] == "deny")) continue;

            var name = role.Text("name") ?? "unnamed";
            foreach (var group in role.Strings("groups")) yield return new PrincipalRecord($"argocd:group:{group}", group, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(group));
            if (role.Array("jwtTokens").Any()) yield return new PrincipalRecord($"argocd:tokens:{projectName}:{name}", $"Tokens for the {name} role in {projectName}", "service-principal");
        }

        static bool Covers(string pattern, string value) => System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(pattern, value, ignoreCase: false);
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);
        if (LiveInventory.ListedText(asset, bounded) is { } listed) return Task.FromResult(listed);

        if (asset.Metadata is not null &&
            asset.Metadata.TryGetValue("fixtureKey", out var fKey) &&
            FixtureContentMap.TryGetValue(fKey, out var fixtureBody))
        {
            var raw = FixturePayloads.Utf8(fixtureBody);
            return Task.FromResult(raw.Length <= bounded ? raw : raw[..bounded]);
        }

        return Task.FromResult(Array.Empty<byte>());
    }

    private static bool HasWildcardProjectScope(JsonElement proj)
    {
        if (!proj.TryGetProperty("spec", out var spec) || spec.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (spec.TryGetProperty("destinations", out var dests) && dests.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in dests.EnumerateArray())
            {
                var srv = d.TryGetProperty("server", out var sEl) && sEl.ValueKind == JsonValueKind.String ? sEl.GetString() : null;
                var ns = d.TryGetProperty("namespace", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString() : null;
                if (srv == "*" || ns == "*") return true;
            }
        }

        if (spec.TryGetProperty("clusterResourceWhitelist", out var crw) && crw.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in crw.EnumerateArray())
            {
                var grp = item.TryGetProperty("group", out var gEl) && gEl.ValueKind == JsonValueKind.String ? gEl.GetString() : null;
                var kind = item.TryGetProperty("kind", out var kEl) && kEl.ValueKind == JsonValueKind.String ? kEl.GetString() : null;
                if (grp == "*" && kind == "*") return true;
            }
        }

        return false;
    }

    private static string ExtractApplicationSpecYaml(string appName, string project, JsonElement app)
    {
        var sb = new StringBuilder();
        sb.Append("# ArgoCD Application: ").Append(appName).Append(" (project: ").Append(project).AppendLine(")");

        if (!app.TryGetProperty("spec", out var spec) || spec.ValueKind != JsonValueKind.Object)
        {
            return sb.ToString();
        }

        if (spec.TryGetProperty("source", out var src) && src.ValueKind == JsonValueKind.Object)
        {
            AppendSourceBlock(sb, src);
        }

        if (spec.TryGetProperty("sources", out var sources) && sources.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in sources.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    AppendSourceBlock(sb, item);
                }
            }
        }

        return sb.ToString();
    }

    private static void AppendSourceBlock(StringBuilder sb, JsonElement src)
    {
        if (src.TryGetProperty("repoURL", out var repoEl) && repoEl.ValueKind == JsonValueKind.String)
        {
            sb.Append("repoURL: ").AppendLine(repoEl.GetString());
        }

        if (src.TryGetProperty("helm", out var helm) && helm.ValueKind == JsonValueKind.Object)
        {
            if (helm.TryGetProperty("values", out var valsEl) && valsEl.ValueKind == JsonValueKind.String)
            {
                sb.AppendLine(valsEl.GetString());
            }

            if (helm.TryGetProperty("valuesObject", out var objEl) && objEl.ValueKind == JsonValueKind.Object)
            {
                AppendJsonObjectAsYaml(sb, objEl, 0);
            }

            if (helm.TryGetProperty("parameters", out var paramsEl) && paramsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var p in paramsEl.EnumerateArray())
                {
                    AppendNamedValue(sb, p);
                }
            }
        }

        var jsonnet = src.Object("directory")?.Object("jsonnet");
        foreach (var pair in new[] { src.Object("plugin")?.Array("env"), src.Object("plugin")?.Array("parameters"), jsonnet?.Array("extVars"), jsonnet?.Array("tlas") }.SelectMany(static list => list ?? []))
        {
            AppendNamedValue(sb, pair);
        }

        if (src.Object("kustomize") is { } kustomize) AppendJsonObjectAsYaml(sb, kustomize, 0);
    }

    private static void AppendNamedValue(StringBuilder sb, JsonElement pair)
    {
        if (pair.Text("name") is not { Length: > 0 } name) return;
        var value = pair.Text("value") ?? pair.Text("string") ?? (pair.TryGetProperty("array", out var other) || pair.TryGetProperty("map", out other) ? other.GetRawText() : null);
        if (value is not null) sb.Append(name.Replace('.', '_')).Append(": ").AppendLine(value.Replace('\r', ' ').Replace('\n', ' '));
    }

    private static void AppendJsonObjectAsYaml(StringBuilder sb, JsonElement obj, int depth)
    {
        var indent = new string(' ', depth * 2);
        foreach (var prop in obj.EnumerateObject())
        {
            if (prop.Value.ValueKind == JsonValueKind.Object)
            {
                sb.Append(indent).Append(prop.Name).AppendLine(":");
                AppendJsonObjectAsYaml(sb, prop.Value, depth + 1);
            }
            else if (prop.Value.ValueKind == JsonValueKind.Array)
            {
                sb.Append(indent).Append(prop.Name).AppendLine(":");
                foreach (var item in prop.Value.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Object) AppendJsonObjectAsYaml(sb, item, depth + 2);
                    else sb.Append(indent).Append("  - ").AppendLine(item.ToString());
                }
            }
            else if (prop.Value.ValueKind == JsonValueKind.String)
            {
                var cleanVal = (prop.Value.GetString() ?? "").Replace('\r', ' ').Replace('\n', ' ');
                sb.Append(indent).Append(prop.Name).Append(": ").AppendLine(cleanVal);
            }
            else
            {
                sb.Append(indent).Append(prop.Name).Append(": ").AppendLine(prop.Value.GetRawText());
            }
        }
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return req;
    }

    private static (string? Token, string Identity) ResolveOptionalToken(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            return (null, "argocd-anonymous");
        }

        var envVar = settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"ArgoCD token environment variable '{envVar}' is not set.");
        }

        return (raw.Trim(), $"argocd-token-env:{envVar}");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);


    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var region = string.IsNullOrWhiteSpace(source.Settings.Region) ? "sovereign-onprem" : source.Settings.Region.Trim();

        var anon = new PrincipalRecord("public:argocd-anon", "ArgoCD Anonymous Read User (users.anonymous.enabled)", "anonymous", External: true, BroadScope: true);
        var platformDev = new PrincipalRecord("argocd:user:sam.brennan", "Sam Brennan (Platform Engineer)", "user", Email: "sam.brennan@agency.gov.au");
        var wildcardGroup = new PrincipalRecord("argocd:role:wildcard-project-admin", "ArgoCD Wildcard Cluster Destination Project Role", "group", MemberIds: [platformDev.Id], BroadScope: true);
        var defaultUsers = new PrincipalRecord("argocd:group:default-project-users", "ArgoCD Default Project Users", "group", MemberIds: [platformDev.Id], BroadScope: true);
        var secOps = new PrincipalRecord("argocd:role:secops-ro", "ArgoCD Scoped SecOps Read-Only Role", "service-principal", BroadScope: false);

        var anonRepoId = $"argocd:{sourceId}:legacy-anon";
        var prodRepoId = $"argocd:{sourceId}:sovereign-prod";

        var anonGrants = new List<AccessGrant>
        {
            new("argo-fix-anon", anon.Id, anon.DisplayName, anon.Type, "read", "argocd-anonymous-api", anonRepoId,
                "ArgoCD server has users.anonymous.enabled=true exposing inline Helm values without login", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var wildcardGrants = new List<AccessGrant>
        {
            new("argo-fix-wild", wildcardGroup.Id, wildcardGroup.DisplayName, wildcardGroup.Type, "read", "argocd-wildcard-project", prodRepoId,
                "AppProject permits wildcard '*' destinations and clusterResourceWhitelist"),
        };
        var defaultGrants = new List<AccessGrant>
        {
            new("argo-fix-def", defaultUsers.Id, defaultUsers.DisplayName, defaultUsers.Type, "read", "argocd-default-project", prodRepoId,
                "Application resides in the broad built-in 'default' AppProject", LinkScope: "organization"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("argo-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "argocd-scoped-project", prodRepoId,
                "Scoped SecOps AppProject with External Secrets Operator references"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(anonRepoId, sourceId, ConnectorTypes.ArgoCdGitOps, "ArgoCD Legacy Cluster (Anonymous Enabled)",
                "https://argocd-legacy.internal.gov.au/", "argocd-gitops", true, true, true,
                new Dictionary<string, string> { ["cluster"] = "legacy-aks", ["region"] = region },
                anonGrants, Region: region, EncryptionDetails: "TLS 1.3 enabled", PublicAccessReason: "users.anonymous.enabled=true in argocd-cm ConfigMap"),
            new(prodRepoId, sourceId, ConnectorTypes.ArgoCdGitOps, "ArgoCD Sovereign Production Control Plane",
                "https://argocd.internal.gov.au/", "argocd-gitops", true, false, true,
                new Dictionary<string, string> { ["cluster"] = "sovereign-eks", ["region"] = region },
                secGrants, Region: region, EncryptionDetails: "TLS 1.3 with OIDC + RBAC"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"argocd:{sourceId}:grants-portal",
                CanonicalUri: "https://argocd-legacy.internal.gov.au/applications/grants-portal",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ArgoCdGitOps,
                RepositoryId: anonRepoId,
                RepositoryName: repositories[0].Name,
                Name: "app-grants-portal.yaml",
                Path: "/projects/default/app-grants-portal.yaml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["argo:anon:grants-portal"]).Length,
                LastModifiedAt: now,
                Grants: anonGrants,
                OwnerDisplayName: "AppProject: default",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "argo:anon:grants-portal", ["region"] = region }),
            new(
                Id: $"argocd:{sourceId}:payroll-sync",
                CanonicalUri: "https://argocd.internal.gov.au/applications/payroll-sync",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ArgoCdGitOps,
                RepositoryId: prodRepoId,
                RepositoryName: repositories[1].Name,
                Name: "app-payroll-sync.yaml",
                Path: "/projects/platform-wildcard/app-payroll-sync.yaml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["argo:wildcard:payroll-sync"]).Length,
                LastModifiedAt: now,
                Grants: wildcardGrants,
                OwnerDisplayName: "AppProject: platform-wildcard",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "argo:wildcard:payroll-sync", ["region"] = region }),
            new(
                Id: $"argocd:{sourceId}:billing-api",
                CanonicalUri: "https://argocd.internal.gov.au/applications/billing-api",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ArgoCdGitOps,
                RepositoryId: prodRepoId,
                RepositoryName: repositories[1].Name,
                Name: "app-billing-api.yaml",
                Path: "/projects/default/app-billing-api.yaml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["argo:default:billing-api"]).Length,
                LastModifiedAt: now,
                Grants: defaultGrants,
                OwnerDisplayName: "AppProject: default",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "argo:default:billing-api", ["region"] = region }),
            new(
                Id: $"argocd:{sourceId}:secops-eso",
                CanonicalUri: "https://argocd.internal.gov.au/applications/secops-eso",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.ArgoCdGitOps,
                RepositoryId: prodRepoId,
                RepositoryName: repositories[1].Name,
                Name: "app-secops-eso.yaml",
                Path: "/projects/secops-restricted/app-secops-eso.yaml",
                MimeType: "application/x-yaml",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["argo:scoped:secops-eso"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "AppProject: secops-restricted",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "argo:scoped:secops-eso", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.ArgoCdGitOps,
            sourceId,
            "fixture",
            now,
            [anon, platformDev, wildcardGroup, defaultUsers, secOps],
            repositories,
            assets,
            [
                "ArgoCD Legacy Cluster has users.anonymous.enabled=true; disable anonymous API reads in argocd-cm.",
            ]);
    }
}
