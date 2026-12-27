using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only OCI / Harbor / Docker Container Registry v2 connector
/// (GET /v2/, /v2/_catalog, /v2/{repo}/tags/list, /v2/{repo}/manifests/{tag}, and
/// ONLY the tiny OCI image config JSON blob /v2/{repo}/blobs/{configDigest}).
/// Never downloads image layer blobs, never issues write verbs, blocks SSRF metadata
/// endpoints, reads credentials solely from environment variables, and ships with
/// made-up Australian Harbor/OCI fixtures for offline evaluation.
/// </summary>
public sealed class OciRegistryConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.OciRegistry;

    private const string ManifestAcceptHeader =
        "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json";

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["oci:public:portal"] =
            "# OFFICIAL: Sensitive - OCI Image Config: agency-public/citizen-portal:latest\n" +
            "ASPNETCORE_ENVIRONMENT=Production\n" +
            "DATABASE_URL=postgresql://portal_svc:S3cur3OciDb99!@db-sydney.internal:5432/portal\n" +
            "AWS_SECRET_ACCESS_KEY=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2\n" +
            "BUILD_HISTORY_0=RUN curl -H 'Authorization: token ghp_1234567890abcdef1234567890abcdef1234' https://packages.internal/app.tgz\n",
        ["oci:internal:payroll"] =
            "# OFFICIAL: Sensitive - OCI Image Config: platform/payroll-worker:2026.12\n" +
            "ORDER_ID=865 414 088\n" +
            "EMPLOYEE_TFN=123 456 782\n" +
            "SOPS_AGE_KEY=AGE-" + "SECRET-KEY-1QYQSZ8G9X2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE6\n",
        ["oci:private:base"] =
            "# OFFICIAL - OCI Image Config: secops/hardened-base:1.0\n" +
            "DOTNET_EnableDiagnostics=0\n" +
            "TZ=Australia/Sydney\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "the registry", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "v2/"), signIn), identity, NoSignIn: signIn is null);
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

        if (asset.Metadata is null ||
            !asset.Metadata.TryGetValue("repository", out var repoName) ||
            !asset.Metadata.TryGetValue("configDigest", out var digest) ||
            !IsValidSha256Digest(digest))
        {
            return [];
        }

        var tag = asset.Metadata.GetValueOrDefault("tag") ?? "latest";
        var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        using var client = context.CreateHttpClient();
        var registry = new Registry(client, server, ResolveAuthHeader(context.Source.Settings).Auth);
        var pass = await registry.PassAsync(repoName, cancellationToken);
        using var response = await RetryHelper.SendWithRetryAsync(
            client, () => CreateGetRequest(new Uri(server, $"v2/{EscapeRepoPath(repoName)}/blobs/{digest}"), pass, "application/vnd.oci.image.config.v1+json, application/json"), cancellationToken: cancellationToken);
        response.EnsureSuccessStatusCode();
        return LiveInventory.Cut(Encoding.UTF8.GetBytes(BuildConfigEnvSummary(repoName, tag, await response.Content.ReadAsStringAsync(cancellationToken))), maxBytes);
    }

    /// <summary>
    /// Signs in the way registries ask for. Many refuse the first request and name a token service,
    /// which swaps the credentials for a short-lived pass to one repository.
    /// </summary>
    private sealed class Registry(HttpClient client, Uri server, AuthenticationHeaderValue? credentials)
    {
        private readonly Dictionary<string, AuthenticationHeaderValue?> _passes = new(StringComparer.Ordinal);

        /// <summary>Gets what to send when asking about a repository, or about the whole registry when it is null.</summary>
        public async Task<AuthenticationHeaderValue?> PassAsync(string? repository, CancellationToken ct)
        {
            var key = repository ?? string.Empty;
            if (_passes.TryGetValue(key, out var known)) return known;
            var question = new Uri(server, repository is null ? "v2/_catalog?n=1" : $"v2/{EscapeRepoPath(repository)}/tags/list?n=1");
            using var refusal = await SendAsync(question, credentials, ct);
            var ask = refusal.StatusCode == HttpStatusCode.Unauthorized ? refusal.Headers.WwwAuthenticate.FirstOrDefault(static h => h.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase))?.Parameter : null;
            if (ask is null || Part(ask, "realm") is not { } realm) return _passes[key] = credentials;

            // A token that is already a pass is of no use to the token service.
            var service = WebDavStoreConnector.ValidateAndNormaliseEndpoint(realm);
            var address = NextPage.With(NextPage.With(new Uri(service.AbsoluteUri.TrimEnd('/')), "service", Part(ask, "service") ?? server.Host), "scope", repository is null ? "registry:catalog:*" : $"repository:{repository}:pull");
            using var answer = await SendAsync(address, credentials?.Scheme == "Basic" ? credentials : null, ct);
            if (!answer.IsSuccessStatusCode) return _passes[key] = credentials;
            using var doc = JsonDocument.Parse(await answer.Content.ReadAsStringAsync(ct));
            return _passes[key] = (doc.RootElement.Text("token") ?? doc.RootElement.Text("access_token")) is { } pass ? new AuthenticationHeaderValue("Bearer", pass) : credentials;
        }

        /// <summary>True when the images of a repository can be listed with these credentials.</summary>
        public async Task<bool> CanListAsync(string repository, CancellationToken ct)
        {
            var pass = await PassAsync(repository, ct);
            using var response = await SendAsync(new Uri(server, $"v2/{EscapeRepoPath(repository)}/tags/list?n=1"), pass, ct);
            return response.IsSuccessStatusCode && response.Content.Headers.ContentType?.MediaType?.Contains("json", StringComparison.OrdinalIgnoreCase) == true;
        }

        private Task<HttpResponseMessage> SendAsync(Uri uri, AuthenticationHeaderValue? auth, CancellationToken ct) =>
            RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(uri, auth).ForCoverage(CoverageRecorder.NotCounted), cancellationToken: ct);

        private static string? Part(string challenge, string name)
        {
            var start = challenge.IndexOf($"{name}=\"", StringComparison.OrdinalIgnoreCase);
            if (start < 0) return null;
            start += name.Length + 2;
            var end = challenge.IndexOf('"', start);
            return end < 0 ? null : challenge[start..end];
        }
    }

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public static bool IsValidSha256Digest(string? digest)
    {
        if (string.IsNullOrWhiteSpace(digest) || digest.Length != 71 || !digest.StartsWith("sha256:", StringComparison.Ordinal))
        {
            return false;
        }

        for (var i = 7; i < digest.Length; i++)
        {
            var c = digest[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(
        ConnectorContext context,
        CancellationToken cancellationToken)
    {
        var settings = context.Source.Settings;
        var server = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        using var client = context.CreateHttpClient();
        var registry = new Registry(client, server, authHeader);
        var visitor = new Registry(client, server, null);
        var pass = authHeader;
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, pass, uri.AbsolutePath.Contains("/manifests/", StringComparison.Ordinal) ? ManifestAcceptHeader : "application/json"));
        var found = new LiveInventory(context, api, "container images");

        if (settings.IncludeSites is { Count: > 0 } wanted)
        {
            foreach (var name in wanted.Select(static w => w.Trim().Trim('/')).Where(static w => w.Length > 0)) await AddRepositoryAsync(name, null);
        }
        else if (await IsHarborAsync())
        {
            await foreach (var project in api.ListAsync(new Uri(server, "api/v2.0/projects?page_size=100"), PagedApi.Array, NextPage.Link, cancellationToken, required: true))
            {
                if (found.IsFull()) break;
                if (project.Text("name") is not { Length: > 0 } name) continue;
                var members = new List<PrincipalRecord>();
                await foreach (var member in api.ListAsync(new Uri(server, $"api/v2.0/projects/{Uri.EscapeDataString(name)}/members?page_size=100"), PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
                {
                    if (member.Text("entity_name") is not { Length: > 0 } who) continue;
                    var kind = member.Text("entity_type") == "g" ? "group" : "user";
                    members.Add(new PrincipalRecord($"harbor:{kind}:{who}", who, kind, BroadScope: kind == "group" && PrincipalNaming.LooksOrganisationWide(who)));
                }

                await foreach (var repository in api.ListAsync(new Uri(server, $"api/v2.0/projects/{Uri.EscapeDataString(name)}/repositories?page_size=100"), PagedApi.Array, NextPage.Link, cancellationToken))
                {
                    if (found.IsFull()) break;
                    if (repository.Text("name") is { Length: > 0 } image) await AddRepositoryAsync(image, members);
                    pass = authHeader;
                }
            }
        }
        else
        {
            pass = await registry.PassAsync(null, cancellationToken);
            var names = new List<string>();
            await foreach (var name in api.ListAsync(new Uri(server, "v2/_catalog?n=100"), PagedApi.In("repositories"), NextPage.Link, cancellationToken, required: true)) names.Add(name.ToString().Trim('/'));
            foreach (var name in names)
            {
                if (found.IsFull()) break;
                await AddRepositoryAsync(name, null);
            }
        }

        return found.Build();

        // Harbor also says who is in each project, which the common registry protocol has no way to ask.
        async Task<bool> IsHarborAsync() => (await api.GetAsync(new Uri(server, "api/v2.0/systeminfo"), cancellationToken, CoverageRecorder.NotCounted))?.Text("auth_mode") is not null;

        async Task AddRepositoryAsync(string name, List<PrincipalRecord>? members)
        {
            if (name.Length == 0 || name.Contains("..", StringComparison.Ordinal)) return;
            var id = $"oci:{context.Source.Id}:{name}";
            pass = await registry.PassAsync(name, cancellationToken);
            var isOpen = await visitor.CanListAsync(name, cancellationToken);
            List<AccessGrant> grants = isOpen ? [found.Grant(LiveInventory.Anyone, "registry-anonymous-pull", id)] : [];
            grants.AddRange(members is null
                ? [found.Grant(new PrincipalRecord($"oci:permitted:{server.Host}", "People who the registry lets pull this image", "group"), "registry-permission", id)]
                : members.Select(who => found.Grant(who, "harbor-project-member", id)));
            var repository = found.Repository(
                id, $"Container images: {name}", $"oci://{server.Host}/{name}", "oci-registry", grants, encrypted: server.Scheme == Uri.UriSchemeHttps,
                publicReason: isOpen ? "Anyone can pull these images, without signing in" : null, tags: new() { ["host"] = server.Host });

            // Several tags often point to one image.
            var seen = new HashSet<string>(StringComparer.Ordinal);
            await foreach (var item in api.ListAsync(new Uri(server, $"v2/{EscapeRepoPath(name)}/tags/list?n=100"), PagedApi.In("tags"), NextPage.Link, cancellationToken))
            {
                if (found.IsFull()) return;
                var tag = item.ToString();
                if (tag.EndsWith(".sig", StringComparison.OrdinalIgnoreCase) || tag.EndsWith(".att", StringComparison.OrdinalIgnoreCase)) continue;
                if (await ReadDigestAsync(name, tag) is not { } digest || !seen.Add(digest)) continue;
                var file = $"{name.Split('/')[^1]}-{tag}.env";
                found.Item(repository, $"{id}:{tag}", file, $"{name}/{file}", $"oci://{server.Host}/{name}:{tag}", "text/plain", grants, new() { ["repository"] = name, ["tag"] = tag, ["configDigest"] = digest });
            }
        }

        // An image for several kinds of computer lists one manifest for each. Their settings are the same, so one is read.
        async Task<string?> ReadDigestAsync(string name, string reference, bool isInner = false)
        {
            if (await api.GetAsync(new Uri(server, $"v2/{EscapeRepoPath(name)}/manifests/{Uri.EscapeDataString(reference)}"), cancellationToken) is not { } manifest) return null;
            if (manifest.Object("config") is { } config)
            {
                // Charts and other packages use the same store but have no image settings.
                var isImage = config.Text("mediaType") is not { } type || type.Contains("image", StringComparison.OrdinalIgnoreCase);
                return isImage && IsValidSha256Digest(config.Text("digest")) ? config.Text("digest") : null;
            }

            var inner = manifest.Array("manifests").Where(static m => IsValidSha256Digest(m.Text("digest"))).ToList();
            var chosen = inner.Where(static m => m.Object("platform")?.Text("os") == "linux").Concat(inner).Select(static m => m.Text("digest")).FirstOrDefault();
            return chosen is null || isInner ? null : await ReadDigestAsync(name, chosen, isInner: true);
        }
    }

    public static string BuildConfigEnvSummary(string repoName, string tag, string configJson)
    {
        var sb = new StringBuilder(2048);
        sb.Append("# OCI Image Config: ").Append(repoName).Append(':').AppendLine(tag);

        try
        {
            using var doc = JsonDocument.Parse(configJson);
            var root = doc.RootElement;

            if (root.TryGetProperty("config", out var cfgEl) && cfgEl.ValueKind == JsonValueKind.Object)
            {
                if (cfgEl.TryGetProperty("Env", out var envEl) && envEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in envEl.EnumerateArray())
                    {
                        var line = item.GetString();
                        if (!string.IsNullOrWhiteSpace(line))
                        {
                            sb.AppendLine(line.Trim());
                        }
                    }
                }

                if (cfgEl.TryGetProperty("Labels", out var lblEl) && lblEl.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in lblEl.EnumerateObject())
                    {
                        var val = prop.Value.ToString();
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            sb.Append("LABEL_").Append(prop.Name.Replace('.', '_').Replace('-', '_')).Append('=').AppendLine(val);
                        }
                    }
                }
            }

            foreach (var command in new[] { "Entrypoint", "Cmd" })
            {
                if (root.Object("config")?.Strings(command) is { Count: > 0 } parts) sb.Append(command.ToUpperInvariant()).Append('=').AppendLine(string.Join(' ', parts));
            }

            if (root.TryGetProperty("history", out var histEl) && histEl.ValueKind == JsonValueKind.Array)
            {
                var idx = 0;
                foreach (var entry in histEl.EnumerateArray())
                {
                    if (entry.TryGetProperty("created_by", out var cbEl))
                    {
                        var cmd = cbEl.GetString();
                        if (!string.IsNullOrWhiteSpace(cmd))
                        {
                            sb.Append("BUILD_HISTORY_").Append(idx++).Append('=').AppendLine(cmd.Replace('\n', ' ').Trim());
                        }
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Keep header-only summary if image config blob is malformed
        }

        return sb.ToString();
    }

    private ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O");

        var pubRepoId = $"oci:{sourceId}:agency-public";
        var platRepoId = $"oci:{sourceId}:platform";
        var secRepoId = $"oci:{sourceId}:secops";

        var anonPull = new PrincipalRecord("principal:oci:anonymous-pull", "Anonymous Public Harbor Project Pull", "anonymous-link", External: true, BroadScope: true);
        var allAuth = new PrincipalRecord("principal:oci:harbor-authenticated", "harbor-all-authenticated (All Engineers & CI)", "group", MemberCount: 185, BroadScope: true);
        var secopsRole = new PrincipalRecord("principal:oci:secops-pull", "SecOps Hardened Base Pullers", "group", MemberCount: 6, BroadScope: false);

        var pubGrant = new AccessGrant($"grant:{pubRepoId}:anon", anonPull.Id, anonPull.DisplayName, "anonymous-link", "read", "anonymous-link", pubRepoId, "Public Harbor project allows unauthenticated docker/podman pull", External: true, Anonymous: true, LinkScope: "anonymous");
        var platGrant = new AccessGrant($"grant:{platRepoId}:all", allAuth.Id, allAuth.DisplayName, "group", "read", "group-acl", platRepoId, "Internal Harbor project readable by all authenticated engineers and CI runners");
        var secGrant = new AccessGrant($"grant:{secRepoId}:secops", secopsRole.Id, secopsRole.DisplayName, "group", "read", "group-acl", secRepoId, "Restricted private Harbor project for hardened base images");

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorType, "Harbor Project: agency-public (registry.sovereign-agency.gov.au)", "https://registry.sovereign-agency.gov.au/agency-public", "oci-registry", Encrypted: true, PublicAccessEnabled: true, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["project"] = "agency-public" }, Grants: [pubGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3", PublicAccessReason: "Harbor project 'agency-public' has public pull enabled"),
            new(platRepoId, sourceId, ConnectorType, "Harbor Project: platform (registry.sovereign-agency.gov.au)", "https://registry.sovereign-agency.gov.au/platform", "oci-registry", Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["project"] = "platform" }, Grants: [platGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3"),
            new(secRepoId, sourceId, ConnectorType, "Harbor Project: secops (registry.sovereign-agency.gov.au)", "https://registry.sovereign-agency.gov.au/secops", "oci-registry", Encrypted: true, PublicAccessEnabled: false, Managed: true, Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["project"] = "secops" }, Grants: [secGrant], Region: region, EncryptionDetails: "HTTPS TLS 1.3 + Cosign verified"),
        };

        var portalId = $"oci:{sourceId}:agency-public/citizen-portal:latest";
        var payrollId = $"oci:{sourceId}:platform/payroll-worker:2026.12";
        var baseId = $"oci:{sourceId}:secops/hardened-base:1.0";

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: portalId,
                CanonicalUri: "oci://registry.sovereign-agency.gov.au/agency-public/citizen-portal:latest",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: pubRepoId,
                RepositoryName: "Harbor Project: agency-public (registry.sovereign-agency.gov.au)",
                Name: "citizen-portal-latest.env",
                Path: "agency-public/citizen-portal/citizen-portal-latest.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["oci:public:portal"]).Length,
                LastModifiedAt: now.AddHours(-4).ToString("O"),
                Grants: [pubGrant with { Id = $"grant:{portalId}:anon", TargetResourceId = portalId }],
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "oci:public:portal" }),
            new(
                Id: payrollId,
                CanonicalUri: "oci://registry.sovereign-agency.gov.au/platform/payroll-worker:2026.12",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: platRepoId,
                RepositoryName: "Harbor Project: platform (registry.sovereign-agency.gov.au)",
                Name: "payroll-worker-2026.12.env",
                Path: "platform/payroll-worker/payroll-worker-2026.12.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["oci:internal:payroll"]).Length,
                LastModifiedAt: now.AddHours(-2).ToString("O"),
                Grants: [platGrant with { Id = $"grant:{payrollId}:all", TargetResourceId = payrollId }],
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "oci:internal:payroll" }),
            new(
                Id: baseId,
                CanonicalUri: "oci://registry.sovereign-agency.gov.au/secops/hardened-base:1.0",
                SourceId: sourceId,
                ConnectorType: ConnectorType,
                RepositoryId: secRepoId,
                RepositoryName: "Harbor Project: secops (registry.sovereign-agency.gov.au)",
                Name: "hardened-base-1.0.env",
                Path: "secops/hardened-base/hardened-base-1.0.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["oci:private:base"]).Length,
                LastModifiedAt: now.AddHours(-1).ToString("O"),
                Grants: [secGrant with { Id = $"grant:{baseId}:secops", TargetResourceId = baseId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["fixtureKey"] = "oci:private:base" }),
        };

        return new ConnectorInventory(ConnectorType, sourceId, "fixture", nowIso, [anonPull, allAuth, secopsRole], repositories, assets, []);
    }

    private static string EscapeRepoPath(string repoName) =>
        string.Join('/', repoName.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.EscapeDataString));

    private static (AuthenticationHeaderValue? Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar.Trim());
            if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException($"Registry sign-in environment variable '{settings.DelegatedTokenEnvVar.Trim()}' is not set.");
            if (!string.IsNullOrWhiteSpace(token))
            {
                var value = token.Trim();
                return (value.Contains(':', StringComparison.Ordinal) ? new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(value))) : new AuthenticationHeaderValue("Bearer", value), $"env:{settings.DelegatedTokenEnvVar.Trim()}");
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.UsernameEnvVar) && !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar))
        {
            var user = Environment.GetEnvironmentVariable(settings.UsernameEnvVar.Trim());
            var pass = Environment.GetEnvironmentVariable(settings.ClientSecretEnvVar.Trim());
            if (!string.IsNullOrWhiteSpace(user) && !string.IsNullOrWhiteSpace(pass))
            {
                var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user.Trim()}:{pass.Trim()}"));
                return (new AuthenticationHeaderValue("Basic", b64), $"basic:{settings.UsernameEnvVar.Trim()}");
            }
        }

        return (null, "anonymous (unauthenticated)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri url, AuthenticationHeaderValue? auth, string accept = "application/json")
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (auth is not null) req.Headers.Authorization = auth;
        req.Headers.TryAddWithoutValidation("Accept", accept);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
