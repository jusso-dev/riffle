using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only HashiCorp Nomad Jobs &amp; Templates inspector
/// (HTTP GET /v1/status/leader, /v1/namespaces, /v1/jobs?namespace={ns}, and /v1/job/{id}?namespace={ns}).
/// Extracts TaskGroups[].Tasks[].Env, Meta, and Templates[].EmbeddedTmpl into line-isolated .env segments
/// to detect hardcoded secrets, database credentials, and sample Australian citizen PII in Nomad workload specs.
/// Detects ACL-disabled unauthenticated clusters and overly broad default namespace read access.
/// Zero write verbs are ever issued, tokens are read solely from environment variables (X-Nomad-Token),
/// and SSRF targets are blocked.
/// </summary>
public sealed class NomadJobsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.NomadJobs;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["nomad:unauth:grants"] =
            "# OFFICIAL: Sensitive\n" +
            "JOB_ID=grants-batch-worker\n" +
            "ORDER_ID=865 414 088\n" +
            "SAMPLE_EMPLOYEE_TFN=123 456 782\n" +
            "DATABASE_URL=postgresql://nomad_svc:S3cur3N0m4d99!@db-syd.internal:5432/grants\n" +
            "AWS_ACCESS_KEY_ID=AKIA5RFL9K2M4P7W8X3Q\n",
        ["nomad:default:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "JOB_ID=payroll-sync-cron\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "VAULT_TOKEN=hvs." + "CAESIJ4m8nP2qR6tV9wX3yZ7aB1cD5eF\n",
        ["nomad:secops:probe"] =
            "# Sovereign health probe config\n" +
            "JOB_ID=secops-health-probe\n" +
            "NOMAD_REGION=ap-southeast-2\n" +
            "LOG_LEVEL=info\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Nomad", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveNomadToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "v1/jobs?namespace=*&per_page=1"), signIn), identity, NoSignIn: signIn is null);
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

        if (asset.Metadata is null ||
            !asset.Metadata.TryGetValue("jobId", out var jobId) ||
            string.IsNullOrWhiteSpace(jobId))
        {
            return [];
        }

        var ns = asset.Metadata.TryGetValue("namespace", out var rawNs) && !string.IsNullOrWhiteSpace(rawNs)
            ? rawNs
            : "default";

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (token, _) = ResolveNomadToken(context.Source.Settings);
        var jobUri = new Uri(baseUri, $"v1/job/{Uri.EscapeDataString(jobId)}?namespace={Uri.EscapeDataString(ns)}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(jobUri, token),
            cancellationToken: cancellationToken);
        resp.EnsureSuccessStatusCode();
        var rendered = RenderNomadJobAsEnv(await resp.Content.ReadAsStringAsync(cancellationToken));
        var liveBytes = Encoding.UTF8.GetBytes(rendered);
        return liveBytes.Length <= maxBytes ? liveBytes : liveBytes[..maxBytes];
    }

    private static string RenderNomadJobAsEnv(string rawJson)
    {
        var sb = new StringBuilder();
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return rawJson;

            if (root.TryGetProperty("ID", out var idEl) && idEl.ValueKind == JsonValueKind.String)
            {
                sb.AppendLine($"NOMAD_JOB_ID={idEl.GetString()}");
            }

            AppendStringMap(sb, root, "Meta", "JOB_META_");

            if (root.TryGetProperty("TaskGroups", out var groupsEl) && groupsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var group in groupsEl.EnumerateArray())
                {
                    if (group.ValueKind != JsonValueKind.Object) continue;
                    AppendStringMap(sb, group, "Meta", "GROUP_META_");

                    if (group.TryGetProperty("Tasks", out var tasksEl) && tasksEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var task in tasksEl.EnumerateArray())
                        {
                            if (task.ValueKind != JsonValueKind.Object) continue;
                            AppendStringMap(sb, task, "Env", string.Empty);
                            AppendStringMap(sb, task, "Meta", "TASK_META_");

                            // Commands, sign-ins for image stores, and places to download from.
                            AppendStringMap(sb, task, "Config", "CONFIG_");
                            foreach (var artifact in task.Array("Artifacts"))
                            {
                                if (artifact.Text("GetterSource") is { } address) sb.AppendLine($"ARTIFACT={address}");
                                AppendStringMap(sb, artifact, "GetterOptions", "ARTIFACT_");
                                AppendStringMap(sb, artifact, "GetterHeaders", "ARTIFACT_HEADER_");
                            }

                            if (task.TryGetProperty("Templates", out var templatesEl) && templatesEl.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var tmpl in templatesEl.EnumerateArray())
                                {
                                    if (tmpl.ValueKind != JsonValueKind.Object) continue;
                                    if (tmpl.TryGetProperty("EmbeddedTmpl", out var embEl) && embEl.ValueKind == JsonValueKind.String)
                                    {
                                        var emb = embEl.GetString();
                                        if (!string.IsNullOrWhiteSpace(emb))
                                        {
                                            foreach (var line in emb.Split('\n'))
                                            {
                                                var trimmed = line.TrimEnd('\r');
                                                if (!string.IsNullOrWhiteSpace(trimmed))
                                                {
                                                    sb.AppendLine(trimmed);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        catch (JsonException)
        {
            return rawJson;
        }

        return sb.ToString();
    }

    private static void AppendStringMap(StringBuilder sb, JsonElement parent, string propertyName, string prefix)
    {
        if (!parent.TryGetProperty(propertyName, out var mapEl) || mapEl.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        foreach (var prop in mapEl.EnumerateObject())
        {
            var val = prop.Value.ValueKind == JsonValueKind.String
                ? prop.Value.GetString()
                : prop.Value.GetRawText();
            if (val is null) continue;
            var singleLine = val.Replace('\r', ' ').Replace('\n', ' ');
            sb.AppendLine($"{prefix}{prop.Name}={singleLine}");
        }
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (token, _) = ResolveNomadToken(settings);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var visitor = new PagedApi(client, context, static uri => CreateGetRequest(uri, null));
        var found = new LiveInventory(context, api, "jobs");

        // Nomad sends an empty list to someone who may see nothing, so what a visitor sees is read, not assumed.
        var jobs = new Uri(server, "v1/jobs?namespace=*&per_page=100");
        var open = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var job in visitor.ListAsync(jobs, PagedApi.Array, Next, ct, CoverageRecorder.NotCounted))
        {
            if (await visitor.GetAsync(JobAddress(job), ct, CoverageRecorder.NotCounted) is null) break;
            open.Add(NamespaceOf(job));
        }

        var policies = await ReadPoliciesAsync();
        var repositories = new Dictionary<string, (RepositoryRecord Repository, List<AccessGrant> Grants)>(StringComparer.Ordinal);
        await foreach (var job in api.ListAsync(jobs, PagedApi.Array, Next, ct, required: true))
        {
            if (found.IsFull()) break;
            if (job.Text("ID") is not { Length: > 0 } id) continue;
            var place = NamespaceOf(job);
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(w => w.Trim().Equals(place, StringComparison.OrdinalIgnoreCase))) continue;
            if (!repositories.TryGetValue(place, out var home)) repositories[place] = home = AddNamespace(place);
            found.Item(
                home.Repository, $"nomad:{context.Source.Id}:{place}:{id}", $"{id}.env", $"/{place}/jobs/{id}.env", new Uri(server, $"ui/jobs/{Uri.EscapeDataString(id)}@{Uri.EscapeDataString(place)}").AbsoluteUri, "text/plain", home.Grants,
                new() { ["jobId"] = id, ["namespace"] = place }, modified: job.Whole("SubmitTime") is { } nanoseconds and > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(nanoseconds / 1_000_000).ToString("O") : null);
        }

        return found.Build();

        static string NamespaceOf(JsonElement job) => job.Text("Namespace") ?? job.Object("JobSummary")?.Text("Namespace") ?? "default";

        Uri JobAddress(JsonElement job) => new(server, $"v1/job/{Uri.EscapeDataString(job.Text("ID") ?? string.Empty)}?namespace={Uri.EscapeDataString(NamespaceOf(job))}");

        static Uri? Next(ListPage page) => page.Response.Headers.TryGetValues("X-Nomad-NextToken", out var tokens) && tokens.FirstOrDefault() is { Length: > 0 } next ? NextPage.With(page.Uri, "next_token", next) : null;

        (RepositoryRecord Repository, List<AccessGrant> Grants) AddNamespace(string place)
        {
            var id = $"nomad:{context.Source.Id}:{place}";
            List<AccessGrant> grants = open.Contains(place) ? [found.Grant(LiveInventory.Anyone, "nomad-anonymous-api", id)] : [];
            grants.AddRange(policies is null
                ? open.Contains(place) ? [] : [found.Grant(new PrincipalRecord("nomad:permitted", "People whose Nomad token lets them read this", "group"), "nomad-permission", id)]
                : policies.Where(p => p.Reads(place)).Select(p => found.Grant(p.Holders, "nomad-policy", id)));
            return (found.Repository(
                id, $"Nomad: {place}", new Uri(server, $"ui/jobs?namespace={Uri.EscapeDataString(place)}").AbsoluteUri, "nomad-namespace", [], encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: open.Contains(place) ? "Nomad shows the jobs in this namespace to anyone, without a token" : null, tags: new() { ["host"] = server.Host }), grants);
        }

        // Null when Nomad will not say. It has nothing to say when its access rules are switched off.
        async Task<List<(PrincipalRecord Holders, Func<string, bool> Reads)>?> ReadPoliciesAsync()
        {
            if (await api.GetAsync(new Uri(server, "v1/acl/policies"), ct, open.Count > 0 ? CoverageRecorder.NotCounted : CoverageScopes.Identity) is not { } answer) return null;
            var holders = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            var managers = new List<string>();
            var roles = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            await foreach (var role in api.ListAsync(new Uri(server, "v1/acl/roles"), PagedApi.Array, NextPage.None, ct, CoverageScopes.Identity)) roles[role.Text("ID") ?? string.Empty] = [.. role.Array("Policies").Select(static p => p.Text("Name")).OfType<string>()];
            await foreach (var holder in api.ListAsync(new Uri(server, "v1/acl/tokens?per_page=100"), PagedApi.Array, Next, ct, CoverageScopes.Identity))
            {
                if (holder.Text("AccessorID") is not { } accessor) continue;
                var who = found.Know(new PrincipalRecord($"nomad:token:{accessor}", $"{holder.Text("Name") ?? accessor} (Nomad token)", "service-principal")).Id;
                if (holder.Text("Type") == "management") managers.Add(who);
                foreach (var policy in holder.Strings("Policies").Concat(holder.Array("Roles").SelectMany(r => roles.GetValueOrDefault(r.Text("ID") ?? string.Empty) ?? [])).Distinct())
                {
                    if (!holders.TryGetValue(policy, out var list)) holders[policy] = list = [];
                    list.Add(who);
                }
            }

            var all = new List<(PrincipalRecord, Func<string, bool>)> { (new PrincipalRecord("nomad:management", "Management tokens in Nomad", "group", MemberIds: managers, MemberCount: managers.Count), static _ => true) };
            foreach (var name in PagedApi.Array(answer).Select(static p => p.Text("Name")).OfType<string>())
            {
                // The policy for visitors was tested above.
                if (name == "anonymous" || await api.GetAsync(new Uri(server, $"v1/acl/policy/{Uri.EscapeDataString(name)}"), ct, CoverageScopes.Identity) is not { } policy) continue;
                var rules = policy.Object("RulesJSON")?.Array("Namespaces").ToList() ?? [];
                var tokens = holders.GetValueOrDefault(name) ?? [];
                all.Add((new PrincipalRecord($"nomad:policy:{name}", $"Tokens with the policy {name}", "group", MemberIds: tokens, MemberCount: tokens.Count), place => Reads(rules, place)));
            }

            return all;
        }

        // The rule that names a namespace most closely decides, so only that one counts.
        static bool Reads(List<JsonElement> rules, string place)
        {
            var rule = rules.Where(r => r.Text("Name") is { } name && System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(name, place, ignoreCase: false)).OrderByDescending(static r => r.Text("Name")!.Count(static c => c != '*')).FirstOrDefault();
            var allowed = rule.Strings("Capabilities");
            return !allowed.Contains("deny") && rule.Text("Policy") != "deny" && (allowed.Contains("read-job") || rule.Text("Policy") is "read" or "write");
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("nomad:principal:anonymous", "Nomad Unauthenticated API (ACL Disabled)", "anonymous", External: true, BroadScope: true);
        var defaultGroup = new PrincipalRecord("nomad:group:default-namespace-readers", "Nomad Default Namespace Readers (All Cluster Engineers)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("nomad:group:secops-namespace-operators", "Nomad SecOps Namespace Operators", "group", BroadScope: false);

        const string unauthRepoId = "nomad:fixture:unauth-cluster";
        const string defaultRepoId = "nomad:fixture:default-ns";
        const string secOpsRepoId = "nomad:fixture:secops-ns";

        var unauthGrants = new List<AccessGrant>
        {
            new("nomad-fix-unauth", anon.Id, anon.DisplayName, anon.Type, "read", "nomad-acl-disabled", unauthRepoId,
                "Nomad cluster permits unauthenticated /v1/jobs reads (acl.enabled=false)", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var defaultGrants = new List<AccessGrant>
        {
            new("nomad-fix-default", defaultGroup.Id, defaultGroup.DisplayName, defaultGroup.Type, "read", "nomad-namespace-policy", defaultRepoId,
                "Nomad default namespace readable by all cluster engineers"),
        };
        var secOpsGrants = new List<AccessGrant>
        {
            new("nomad-fix-secops", secOps.Id, secOps.DisplayName, secOps.Type, "read", "nomad-namespace-acl", secOpsRepoId,
                "Restricted Nomad secops namespace"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(unauthRepoId, sourceId, ConnectorTypes.NomadJobs, "Nomad (public-legacy): nomad-syd.agency.gov.au",
                "https://nomad-syd.agency.gov.au/ui/jobs?namespace=public-legacy", "nomad-namespace", true, true, true,
                new Dictionary<string, string> { ["namespace"] = "public-legacy", ["region"] = region },
                unauthGrants, Region: region, PublicAccessReason: "Nomad ACL subsystem disabled on cluster"),
            new(defaultRepoId, sourceId, ConnectorTypes.NomadJobs, "Nomad (default): nomad-syd.agency.gov.au",
                "https://nomad-syd.agency.gov.au/ui/jobs?namespace=default", "nomad-namespace", true, false, true,
                new Dictionary<string, string> { ["namespace"] = "default", ["region"] = region },
                defaultGrants, Region: region),
            new(secOpsRepoId, sourceId, ConnectorTypes.NomadJobs, "Nomad (secops): nomad-syd.agency.gov.au",
                "https://nomad-syd.agency.gov.au/ui/jobs?namespace=secops", "nomad-namespace", true, false, true,
                new Dictionary<string, string> { ["namespace"] = "secops", ["region"] = region },
                secOpsGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"nomad:{sourceId}:grants-batch-worker",
                CanonicalUri: "https://nomad-syd.agency.gov.au/v1/job/grants-batch-worker?namespace=public-legacy",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NomadJobs,
                RepositoryId: unauthRepoId,
                RepositoryName: "Nomad (public-legacy): nomad-syd.agency.gov.au",
                Name: "grants-batch-worker.env",
                Path: "/public-legacy/jobs/grants-batch-worker.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["nomad:unauth:grants"]).Length,
                LastModifiedAt: now,
                Grants: unauthGrants,
                OwnerDisplayName: "Platform Batch Ops",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "nomad:unauth:grants", ["region"] = region }),
            new(
                Id: $"nomad:{sourceId}:payroll-sync-cron",
                CanonicalUri: "https://nomad-syd.agency.gov.au/v1/job/payroll-sync-cron?namespace=default",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NomadJobs,
                RepositoryId: defaultRepoId,
                RepositoryName: "Nomad (default): nomad-syd.agency.gov.au",
                Name: "payroll-sync-cron.env",
                Path: "/default/jobs/payroll-sync-cron.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["nomad:default:payroll"]).Length,
                LastModifiedAt: now,
                Grants: defaultGrants,
                OwnerDisplayName: "Payroll Integration",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "nomad:default:payroll", ["region"] = region }),
            new(
                Id: $"nomad:{sourceId}:secops-health-probe",
                CanonicalUri: "https://nomad-syd.agency.gov.au/v1/job/secops-health-probe?namespace=secops",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.NomadJobs,
                RepositoryId: secOpsRepoId,
                RepositoryName: "Nomad (secops): nomad-syd.agency.gov.au",
                Name: "secops-health-probe.env",
                Path: "/secops/jobs/secops-health-probe.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["nomad:secops:probe"]).Length,
                LastModifiedAt: now,
                Grants: secOpsGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "nomad:secops:probe", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.NomadJobs,
            sourceId,
            "fixture",
            now,
            [anon, defaultGroup, secOps],
            repositories,
            assets,
            []);
    }

    private static (string? Token, string Identity) ResolveNomadToken(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var envVar = settings.DelegatedTokenEnvVar.Trim();
            var raw = Environment.GetEnvironmentVariable(envVar);
            if (string.IsNullOrWhiteSpace(raw)) throw new InvalidOperationException($"Nomad token environment variable '{envVar}' is not set.");
            return (raw.Trim(), $"nomad-token-env:{envVar}");
        }

        return (null, "unauthenticated-nomad-client");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? nomadToken)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        if (!string.IsNullOrWhiteSpace(nomadToken))
        {
            req.Headers.TryAddWithoutValidation("X-Nomad-Token", nomadToken);
        }

        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
