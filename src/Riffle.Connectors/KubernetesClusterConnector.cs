using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Kubernetes inspector. Reads ConfigMaps, and the settings and commands
/// written straight into workloads, in every namespace. Access comes from the cluster's own roles and
/// bindings. Secrets are never read. Zero write verbs are ever issued and credentials are read solely
/// from the environment.
/// </summary>
public sealed class KubernetesClusterConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.K8sCluster;

    /// <summary>Certificates that every namespace is given, which are public.</summary>
    private static readonly HashSet<string> PublicCertificates = new(StringComparer.Ordinal) { "kube-root-ca.crt", "openshift-service-ca.crt" };

    /// <summary>Everything that runs containers and is not made by something else that does.</summary>
    private static readonly (string Kind, string Group, string Path)[] Workloads =
    [
        ("deployments", "apps", "apis/apps/v1"),
        ("statefulsets", "apps", "apis/apps/v1"),
        ("daemonsets", "apps", "apis/apps/v1"),
        ("cronjobs", "batch", "apis/batch/v1"),
    ];

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["k8s:prod-payments:payroll-worker"] =
            "# Kubernetes ConfigMap: prod-payments/payroll-worker-config\n" +
            "SERVICE_ENV=production-sydney\n" +
            "ORDER_ID=865 414 088\n" +
            "CITIZEN_TFN=123 456 782\n" +
            "AWS_ACCESS_KEY_ID=AKIA3X9Q7M2N4P8R6T1W\n",
        ["k8s:staging-portal:citizen-env"] =
            "# Kubernetes ConfigMap: staging-portal/citizen-portal-env\n" +
            "PSPF_MARKING=OFFICIAL: Sensitive\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "DATABASE_URL=postgresql://portal_svc:P0rtalS3cr3t99!@db-sydney.internal:5432/portal\n",
        ["k8s:platform-metrics:prometheus"] =
            "# Kubernetes ConfigMap: platform-metrics/prometheus-scrape\n" +
            "SCRAPE_INTERVAL=30s\n" +
            "METRICS_PATH=/metrics\n" +
            "CLUSTER_REGION=ap-southeast-2\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Kubernetes", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveBearerToken(context.Source.Settings);
            // An account that may only read some namespaces cannot list them all.
            var first = context.Source.Settings.IncludeSites?.Select(static s => s.Trim()).FirstOrDefault(static s => s.Length > 0);
            return new Question(server, () => CreateGetRequest(new Uri(server, first is null ? "api/v1/namespaces?limit=1" : $"api/v1/namespaces/{Uri.EscapeDataString(first)}/configmaps?limit=1"), signIn), identity, NoSignIn: signIn is null);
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
        if (asset.Metadata is null ||
            !asset.Metadata.TryGetValue("namespace", out var ns) ||
            !asset.Metadata.TryGetValue("configMapName", out var cmName))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (token, _) = ResolveBearerToken(context.Source.Settings);
        var cmUri = new Uri(baseUri, $"api/v1/namespaces/{Uri.EscapeDataString(ns)}/configmaps/{Uri.EscapeDataString(cmName)}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(cmUri, token),
            cancellationToken: cancellationToken);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(cancellationToken));
        return LiveInventory.Cut(Encoding.UTF8.GetBytes(DescribeConfigMap(ns, cmName, doc.RootElement)), maxBytes);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (token, _) = ResolveBearerToken(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "ConfigMaps and workloads");
        var next = NextPage.Token("continue", static root => root.Object("metadata")?.Text("continue"));
        var rbac = await KubernetesRbac.ReadAsync(api, server, ct);

        foreach (var place in await ReadNamespacesAsync())
        {
            if (found.IsFull()) break;
            var home = $"namespaces/{Uri.EscapeDataString(place)}";
            var isOpen = await visitor.AnyoneCanReadAsync(new Uri(server, $"api/v1/{home}/configmaps?limit=1"), ct);
            var repository = found.Repository(
                $"k8s:{context.Source.Id}:{place}", $"Kubernetes: {place}", $"k8s://{server.Host}/{home}", "k8s-namespace", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "The cluster shows this namespace to anyone, without signing in" : null, tags: new() { ["cluster"] = server.Host });

            var readers = ReadersIn(place, string.Empty, "configmaps", isOpen);
            await foreach (var map in ListAsync("api/v1", "configmaps"))
            {
                if (found.IsFull()) break;
                if (map.Object("metadata") is not { } about || about.Text("name") is not { Length: > 0 } name || PublicCertificates.Contains(name)) continue;
                if (map.Object("data")?.EnumerateObject().Any() != true) continue;
                found.Item(
                    repository, $"k8s:{context.Source.Id}:{place}:configmap:{name}", $"{name}.env", $"/{place}/configmaps/{name}.env", $"k8s://{server.Host}/{home}/configmaps/{name}", "text/plain", readers(name),
                    new() { ["namespace"] = place, ["configMapName"] = name }, modified: LastChange(about), created: about.Text("creationTimestamp"));
            }

            foreach (var (kind, group, path) in Workloads)
            {
                var workloadReaders = ReadersIn(place, group, kind, isOpen: false);
                await foreach (var workload in ListAsync(path, kind))
                {
                    if (found.IsFull()) break;
                    if (workload.Object("metadata") is not { } about || about.Text("name") is not { Length: > 0 } name || DescribeWorkload(workload) is not { Length: > 0 } text) continue;
                    var id = $"k8s:{context.Source.Id}:{place}:{kind}:{name}";
                    var file = $"{name}-{kind[..^1]}.env";
                    found.Text(repository, id, file, $"/{place}/{kind}/{file}", $"k8s://{server.Host}/{home}/{kind}/{name}", "text/plain", workloadReaders(name), text, LastChange(about), about.Text("creationTimestamp"));
                }
            }

            IAsyncEnumerable<JsonElement> ListAsync(string version, string kind) => api.ListAsync(new Uri(server, $"{version}/{home}/{kind}?limit=100"), PagedApi.In("items"), next, ct);
        }

        return found.Build();

        // An account that only knows its own namespaces has to be told which they are.
        async Task<List<string>> ReadNamespacesAsync()
        {
            var wanted = (settings.IncludeSites ?? []).Select(static s => s.Trim()).Where(static s => s.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var all = new List<string>();
            await foreach (var item in api.ListAsync(new Uri(server, "api/v1/namespaces?limit=500"), PagedApi.In("items"), next, ct, wanted.Count > 0 ? CoverageRecorder.NotCounted : CoverageScopes.Inventory, required: wanted.Count == 0))
            {
                if (item.Object("metadata")?.Text("name") is { } name && (wanted.Count == 0 || wanted.Contains(name))) all.Add(name);
            }

            return all.Count > 0 ? all : [.. wanted];
        }

        // Most objects of a kind have the same readers, so they share one list.
        Func<string, List<AccessGrant>> ReadersIn(string place, string group, string kind, bool isOpen)
        {
            var target = $"k8s:{context.Source.Id}:{place}:{kind}";
            List<AccessGrant> everyone = isOpen ? [found.Grant(LiveInventory.Anyone, "k8s-anonymous-api", target)] : [];
            var named = new List<(IReadOnlyList<string> Names, AccessGrant Grant)>();
            if (rbac is null) everyone.Add(found.Grant(new PrincipalRecord("k8s:permitted", "People and workloads that the cluster lets read this", "group"), "k8s-permission", target));
            foreach (var (who, only) in rbac?.ReadersOf(place, group, kind) ?? [])
            {
                var grant = found.Grant(who, "k8s-role", target);
                if (only is not null) named.Add((only, grant));
                else if (!everyone.Contains(grant)) everyone.Add(grant);
            }

            return name => named.Any(n => n.Names.Contains(name)) ? [.. everyone.Concat(named.Where(n => n.Names.Contains(name)).Select(static n => n.Grant)).Distinct()] : everyone;
        }
    }

    /// <summary>When any tool last changed an object, which the cluster keeps for each of them.</summary>
    private static string? LastChange(JsonElement metadata) =>
        metadata.Array("managedFields").Select(static f => f.Text("time")).OfType<string>().Max(StringComparer.Ordinal);

    private static string DescribeConfigMap(string place, string name, JsonElement map)
    {
        var text = new StringBuilder($"# Kubernetes ConfigMap: {place}/{name}\n");
        foreach (var entry in map.Object("data")?.EnumerateObject() ?? default)
        {
            // An entry is either one value or a whole file. A file keeps its lines.
            var value = entry.Value.ToString();
            if (value.AsSpan().TrimEnd().Contains('\n')) text.Append("# ").Append(entry.Name).Append('\n').Append(value).Append('\n');
            else text.Append(entry.Name).Append('=').Append(value.Trim()).Append('\n');
        }

        return text.ToString();
    }

    /// <summary>Writes out the settings and commands of each container, or nothing when there are none.</summary>
    private static string DescribeWorkload(JsonElement workload)
    {
        var text = new StringBuilder();
        var spec = workload.Object("spec");
        var pod = (spec?.Object("jobTemplate")?.Object("spec") ?? spec)?.Object("template")?.Object("spec");
        foreach (var container in new[] { "initContainers", "containers" }.SelectMany(kind => pod?.Array(kind) ?? []))
        {
            // A setting that points to a Secret has no value of its own.
            var settings = container.Array("env").Where(static e => e.Text("value") is { Length: > 0 }).ToList();
            var command = string.Join(' ', container.Strings("command").Concat(container.Strings("args")));
            if (settings.Count == 0 && command.Length == 0) continue;
            text.Append("# ").Append(container.Text("name")).Append('\n');
            if (command.Length > 0) text.Append("command: ").Append(command).Append('\n');
            foreach (var setting in settings) text.Append(setting.Text("name")).Append('=').Append(setting.Text("value")).Append('\n');
        }

        return text.ToString();
    }

    private static (string? Token, string Identity) ResolveBearerToken(SourceSettings settings)
    {
        var envVar = settings.DelegatedTokenEnvVar ?? settings.ClientSecretEnvVar;
        if (!string.IsNullOrWhiteSpace(envVar))
        {
            var tok = Environment.GetEnvironmentVariable(envVar);
            if (string.IsNullOrWhiteSpace(tok))
            {
                throw new InvalidOperationException($"Environment variable '{envVar}' is not set for Kubernetes API authentication.");
            }

            return (tok.Trim(), $"bearer:{envVar}");
        }

        var defaultTok = Environment.GetEnvironmentVariable("RIFFLE_K8S_TOKEN");
        if (!string.IsNullOrWhiteSpace(defaultTok))
        {
            return (defaultTok.Trim(), "bearer:RIFFLE_K8S_TOKEN");
        }

        return (null, "system:anonymous");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddHours(-3).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("k8s:principal:system-anonymous", "Kubernetes system:anonymous (Unauthenticated API)", "anonymous", External: true, BroadScope: true),
            new("k8s:group:system-authenticated", "Kubernetes RBAC: system:authenticated", "group", MemberIds: ["k8s:sa:payroll-worker", "k8s:sa:portal-web"], MemberCount: 48, BroadScope: true),
            new("k8s:sa:payroll-worker", "ServiceAccount: prod-payments/payroll-worker", "service-principal"),
            new("k8s:sa:portal-web", "ServiceAccount: staging-portal/portal-web", "service-principal"),
            new("k8s:group:platform-ops", "Kubernetes RBAC: platform-metrics-viewers", "group", MemberCount: 4, BroadScope: false),
        };

        const string prodRepoId = "k8s:ns:sovereign-aks:prod-payments";
        const string stagingRepoId = "k8s:ns:sovereign-aks:staging-portal";
        const string metricsRepoId = "k8s:ns:sovereign-aks:platform-metrics";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: prodRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.K8sCluster,
                Name: "Kubernetes Namespace: prod-payments",
                Location: "k8s://sovereign-aks.sydney.internal/namespaces/prod-payments",
                Kind: "k8s-namespace",
                Encrypted: false,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["cluster"] = "sovereign-aks-sydney", ["namespace"] = "prod-payments", ["region"] = region },
                Grants:
                [
                    new("k8s-g1", "k8s:group:system-authenticated", "Kubernetes RBAC: system:authenticated", "group", "read", "k8s-broad-rbac", prodRepoId, "Overly broad ClusterRoleBinding grants system:authenticated ConfigMap read"),
                ],
                Region: region,
                EncryptionDetails: "Unencrypted ConfigMap objects in etcd",
                DeclaredClassification: PspfLevels.OfficialSensitive),
            new(
                Id: stagingRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.K8sCluster,
                Name: "Kubernetes Namespace: staging-portal",
                Location: "k8s://sovereign-aks.sydney.internal/namespaces/staging-portal",
                Kind: "k8s-namespace",
                Encrypted: false,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["cluster"] = "sovereign-aks-sydney", ["namespace"] = "staging-portal", ["region"] = region },
                Grants:
                [
                    new("k8s-g2", "k8s:principal:system-anonymous", "Kubernetes system:anonymous (Unauthenticated API)", "anonymous", "read", "k8s-anonymous-api", stagingRepoId, "Anonymous cluster-viewer binding exposes staging ConfigMaps", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: region,
                EncryptionDetails: "Unencrypted ConfigMap objects in etcd",
                PublicAccessReason: "system:anonymous viewer binding active on staging-portal",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: metricsRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.K8sCluster,
                Name: "Kubernetes Namespace: platform-metrics",
                Location: "k8s://sovereign-aks.sydney.internal/namespaces/platform-metrics",
                Kind: "k8s-namespace",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["cluster"] = "sovereign-aks-sydney", ["namespace"] = "platform-metrics", ["region"] = region },
                Grants:
                [
                    new("k8s-g3", "k8s:group:platform-ops", "Kubernetes RBAC: platform-metrics-viewers", "group", "read", "k8s-namespace-rbac", metricsRepoId, "Least-privilege platform metrics readers"),
                ],
                Region: region,
                EncryptionDetails: "KMS envelope encryption enabled"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "k8s:asset:payroll-worker-config",
                CanonicalUri: "k8s://sovereign-aks.sydney.internal/namespaces/prod-payments/configmaps/payroll-worker-config",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.K8sCluster,
                RepositoryId: prodRepoId,
                RepositoryName: "Kubernetes Namespace: prod-payments",
                Name: "payroll-worker-config.env",
                Path: "/namespaces/prod-payments/configmaps/payroll-worker-config.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["k8s:prod-payments:payroll-worker"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("k8s-a1", "k8s:group:system-authenticated", "Kubernetes RBAC: system:authenticated", "group", "read", "k8s-broad-rbac", "k8s:asset:payroll-worker-config", "All authenticated cluster workloads can read prod-payments ConfigMap"),
                ],
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "k8s:prod-payments:payroll-worker" }),
            new(
                Id: "k8s:asset:citizen-portal-env",
                CanonicalUri: "k8s://sovereign-aks.sydney.internal/namespaces/staging-portal/configmaps/citizen-portal-env",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.K8sCluster,
                RepositoryId: stagingRepoId,
                RepositoryName: "Kubernetes Namespace: staging-portal",
                Name: "citizen-portal-env.env",
                Path: "/namespaces/staging-portal/configmaps/citizen-portal-env.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["k8s:staging-portal:citizen-env"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("k8s-a2", "k8s:principal:system-anonymous", "Kubernetes system:anonymous (Unauthenticated API)", "anonymous", "read", "k8s-anonymous-api", "k8s:asset:citizen-portal-env", "Anonymous read access exposes Medicare number and PostgreSQL URI", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "k8s:staging-portal:citizen-env" }),
            new(
                Id: "k8s:asset:prometheus-scrape",
                CanonicalUri: "k8s://sovereign-aks.sydney.internal/namespaces/platform-metrics/configmaps/prometheus-scrape",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.K8sCluster,
                RepositoryId: metricsRepoId,
                RepositoryName: "Kubernetes Namespace: platform-metrics",
                Name: "prometheus-scrape.env",
                Path: "/namespaces/platform-metrics/configmaps/prometheus-scrape.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["k8s:platform-metrics:prometheus"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("k8s-a3", "k8s:group:platform-ops", "Kubernetes RBAC: platform-metrics-viewers", "group", "read", "k8s-namespace-rbac", "k8s:asset:prometheus-scrape", "Scoped metrics viewer access"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "k8s:platform-metrics:prometheus" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.K8sCluster,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
