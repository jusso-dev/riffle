using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Gitea / Forgejo Self-Hosted Git connector
/// (REST API v1: GET /api/v1/version, /api/v1/repos/search, /git/trees, /raw, /issues).
/// Designed for air-gapped Australian networks with no way out.
/// Zero write verbs are ever issued, tokens are read solely from environment variables,
/// and SSRF cloud metadata endpoints are blocked.
/// </summary>
public sealed class GiteaRepoConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GiteaRepo;


    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", "dist", "build", "bin", "obj", "vendor", ".venv", "__pycache__",
    };

    private static readonly HashSet<string> SkippedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf",
        ".mp4", ".mp3", ".wasm", ".dll", ".exe", ".so", ".dylib",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["gitea:public:env"] =
            "# OFFICIAL: Sensitive - Enclave Citizen SDK Local Config\n" +
            "ORDER_ID=865 414 088\n" +
            "EMPLOYEE_TFN=123 456 782\n" +
            "GITLAB_MIRROR_TOKEN=glpa" + "t-aBcDeFgHiJkLmNoPqRsTuVwXyZ1234\n",
        ["gitea:public:issue"] =
            "# Gitea Issue #14: Intake Validation Defect\n\n" +
            "Repro payload from staging test:\n" +
            "Medicare Number: 2428 77910 1\n" +
            "DVA Gold Card File Number: NX123456\n",
        ["gitea:internal:tfvars"] =
            "# OFFICIAL: Sensitive\n" +
            "grants_db_uri = \"postgresql://grants_svc:S3cur3G1t3aDb99!@db-canberra.internal:5432/grants\"\n",
        ["gitea:private:readme"] =
            "# Sovereign Enclave Hardening Baselines\n\n" +
            "Non-sensitive ASD Essential Eight deployment templates for air-gapped enclaves.\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Gitea", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "api/v1/repos/search?limit=1"), signIn), identity, NoSignIn: signIn is null);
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

        if (asset.Metadata is null) return [];

        if (asset.Metadata.TryGetValue("inlineBody", out var inlineBody))
        {
            var inlineBytes = Encoding.UTF8.GetBytes(inlineBody);
            return inlineBytes.Length <= maxBytes ? inlineBytes : inlineBytes[..maxBytes];
        }

        if (!asset.Metadata.TryGetValue("fullName", out var fullName) ||
            !asset.Metadata.TryGetValue("filePath", out var filePath))
        {
            return [];
        }

        var branch = asset.Metadata.TryGetValue("branch", out var br) ? br : "main";
        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var encodedPath = string.Join('/', filePath.Split('/').Select(Uri.EscapeDataString));
        var rawUri = new Uri(baseUri, $"api/v1/repos/{fullName}/raw/{encodedPath}?ref={Uri.EscapeDataString(branch)}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = CreateGetRequest(rawUri, authHeader);
                req.Headers.Range = new RangeHeaderValue(0, Math.Max(0, maxBytes - 1));
                return req;
            },
            cancellationToken: cancellationToken);
        if (!resp.IsSuccessStatusCode) return [];

        return await HttpContentReader.ReadUpToAsync(resp.Content, maxBytes, cancellationToken);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var baseUri = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var region = settings.Region ?? "sovereign-onprem";
        var now = DateTimeOffset.UtcNow.ToString("O");

        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        var search = new Uri(baseUri, "api/v1/repos/search?limit=50&sort=id&order=asc");
        await foreach (var repo in api.ListAsync(search, PagedApi.In("data"), NextPage.Link, ct, required: true))
        {
            if (repo.Text("full_name") is not { Length: > 0 } fullName) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(s => fullName.Contains(s.Trim(), StringComparison.OrdinalIgnoreCase))) continue;

            var branch = !string.IsNullOrWhiteSpace(settings.Branch) ? settings.Branch.Trim() : repo.Text("default_branch") is { Length: > 0 } named ? named : "main";
            var htmlUrl = repo.Text("html_url") ?? new Uri(baseUri, fullName).AbsoluteUri;
            var updatedAt = repo.Text("updated_at") ?? string.Empty;
            var repoId = $"gitea:repo:{baseUri.Host}:{fullName}";
            var repoName = $"Gitea: {fullName}";
            var isPrivate = repo.Flag("private") == true;
            var isInternal = repo.Flag("internal") == true;
            var isPublic = !isPrivate && !isInternal && await api.AnyoneCanReadAsync(new Uri(baseUri, $"api/v1/repos/{fullName}"), ct);

            var grants = isPublic
                ? [Grant(new PrincipalRecord("gitea:principal:anonymous", "Anyone, without signing in", "anonymous", External: true, BroadScope: true), "gitea-public-repo", "read")]
                : !isPrivate
                    ? [Grant(new PrincipalRecord("gitea:group:enclave-authenticated", "Everyone who can sign in to Gitea", "group", BroadScope: true), "gitea-internal-repo", "read")]
                    : await ReadAccessAsync(repo);

            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GiteaRepo,
                Name: repoName,
                Location: htmlUrl,
                Kind: "gitea-repository",
                Encrypted: encrypted,
                PublicAccessEnabled: isPublic,
                Managed: true,
                Tags: new Dictionary<string, string> { ["repo"] = fullName, ["branch"] = branch, ["region"] = region },
                Grants: grants,
                Region: region,
                PublicAccessReason: isPublic ? "Repository visibility is Public" : null));

            if (repo.Flag("empty") != true)
            {
                var tree = new Uri(baseUri, $"api/v1/repos/{fullName}/git/trees/{Uri.EscapeDataString(branch)}?recursive=true&per_page=1000");
                await foreach (var node in api.ListAsync(tree, PagedApi.In("tree"), MoreOfTheTree, ct))
                {
                    if (api.IsFull(assets.Count, "files and issues")) break;
                    if (node.Text("type") != "blob" || node.Text("path") is not { Length: > 0 } path || ShouldSkipPath(path)) continue;
                    assets.Add(Asset(
                        $"gitea:file:{fullName}:{path}", $"{htmlUrl}/src/branch/{Uri.EscapeDataString(branch)}/{path}", Path.GetFileName(path), $"/{fullName}/{path}", "text/plain",
                        node.Whole("size") ?? 0, updatedAt,
                        new() { ["fullName"] = fullName, ["filePath"] = path, ["branch"] = branch }));
                }
            }

            if (repo.Flag("has_issues") != false)
            {
                var issues = new Uri(baseUri, $"api/v1/repos/{fullName}/issues?state=all&limit=50");
                await foreach (var issue in api.ListAsync(issues, PagedApi.Array, NextPage.Link, ct))
                {
                    if (api.IsFull(assets.Count, "files and issues")) break;
                    if (issue.Whole("number") is not { } number) continue;
                    var body = $"# Issue #{number}: {issue.Text("title")}\n\n{issue.Text("body")}\n";
                    assets.Add(Asset(
                        $"gitea:issue:{fullName}:{number}", $"{htmlUrl}/issues/{number}", $"issue-{number}.md", $"/{fullName}/issues/issue-{number}.md", "text/markdown",
                        Encoding.UTF8.GetByteCount(body), issue.Text("updated_at") ?? updatedAt, new() { ["inlineBody"] = body }));
                }
            }

            if (api.IsFull(assets.Count, "files and issues")) break;

            AccessGrant Grant(PrincipalRecord who, string mechanism, string permission)
            {
                principals.TryAdd(who.Id, who);
                return new AccessGrant(
                    $"{mechanism}:{fullName}:{who.Id}", who.Id, who.DisplayName, who.Type, permission, mechanism, repoId,
                    $"{who.DisplayName} can {permission} {fullName}",
                    External: who.External, Anonymous: who.Type == "anonymous", LinkScope: who.Type == "anonymous" ? "anonymous" : null);
            }

            DiscoveredAsset Asset(string id, string uri, string name, string path, string mimeType, long size, string modified, Dictionary<string, string> metadata) => new(
                Id: id,
                CanonicalUri: uri,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GiteaRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: name,
                Path: path,
                MimeType: mimeType,
                SizeBytes: size,
                LastModifiedAt: modified,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: metadata);

            // The owner, the people added to the repository, and the teams that hold it.
            async Task<List<AccessGrant>> ReadAccessAsync(JsonElement repository)
            {
                var found = new List<AccessGrant>();
                if (repository.Object("owner")?.Text("login") is { } owner)
                {
                    found.Add(Grant(new PrincipalRecord($"gitea:owner:{owner}", $"{owner} (owner)", "user"), "gitea-owner", "admin"));
                }

                await foreach (var person in api.ListAsync(new Uri(baseUri, $"api/v1/repos/{fullName}/collaborators?limit=50"), PagedApi.Array, NextPage.Link, ct, CoverageScopes.Identity))
                {
                    if (person.Text("login") is not { } login) continue;
                    var permissions = person.Object("permissions");
                    found.Add(Grant(
                        new PrincipalRecord($"gitea:user:{login}", person.Text("full_name") is { Length: > 0 } name ? name : login, "user", person.Text("email")),
                        "gitea-collaborator",
                        permissions?.Flag("admin") == true ? "admin" : permissions?.Flag("push") == true ? "write" : "read"));
                }

                // Only an organisation has teams. Gitea answers 405 for a person's repository.
                if (await api.GetAsync(new Uri(baseUri, $"api/v1/repos/{fullName}/teams"), ct, CoverageScopes.Identity, HttpStatusCode.MethodNotAllowed) is { } teams)
                {
                    foreach (var team in PagedApi.Array(teams))
                    {
                        if (!team.TryGetProperty("id", out var id)) continue;
                        var teamId = $"gitea:team:{id}";
                        if (!principals.TryGetValue(teamId, out var known))
                        {
                            var members = new List<string>();
                            await foreach (var member in api.ListAsync(new Uri(baseUri, $"api/v1/teams/{id}/members?limit=50"), PagedApi.Array, NextPage.Link, ct, CoverageScopes.Identity))
                            {
                                if (member.Text("login") is not { } login) continue;
                                principals.TryAdd($"gitea:user:{login}", new PrincipalRecord($"gitea:user:{login}", member.Text("full_name") is { Length: > 0 } name ? name : login, "user", member.Text("email")));
                                members.Add($"gitea:user:{login}");
                            }

                            known = new PrincipalRecord(teamId, $"Team {team.Text("name") ?? id.ToString()}", "group", MemberIds: members, MemberCount: members.Count);
                        }

                        found.Add(Grant(known, "gitea-team", team.Text("permission") is "admin" or "owner" ? "admin" : team.Text("permission") == "write" ? "write" : "read"));
                    }
                }

                return found;
            }
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GiteaRepo,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: now,
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }

    /// <summary>A large tree comes in pages, and says so instead of sending a link.</summary>
    private static Uri? MoreOfTheTree(ListPage page) =>
        page.Root.Flag("truncated") == true && page.Count > 0 ? NextPage.PageNumber("page")(page) : null;

    private static bool ShouldSkipPath(string path)
    {
        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
        {
            if (SkippedDirectories.Contains(seg)) return true;
        }

        var ext = Path.GetExtension(path);
        return !string.IsNullOrEmpty(ext) && SkippedExtensions.Contains(ext);
    }

    private static (AuthenticationHeaderValue? Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = settings.DelegatedTokenEnvVar ?? settings.ClientSecretEnvVar;
        if (!string.IsNullOrWhiteSpace(envVar))
        {
            var tok = Environment.GetEnvironmentVariable(envVar);
            if (string.IsNullOrWhiteSpace(tok))
            {
                throw new InvalidOperationException($"Environment variable '{envVar}' is not set for Gitea / Forgejo authentication.");
            }

            return (new AuthenticationHeaderValue("token", tok.Trim()), $"token:{envVar}");
        }

        return (null, "anonymous");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddHours(-2).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("gitea:principal:anonymous", "Gitea / Forgejo Public Anonymous Access", "anonymous", External: true, BroadScope: true),
            new("gitea:group:enclave-authenticated", "Gitea / Forgejo Authenticated Enclave Users", "group", MemberCount: 85, BroadScope: true),
            new("gitea:group:secops-maintainers", "SecOps Enclave Maintainers", "group", MemberCount: 4, BroadScope: false),
        };

        const string pubRepoId = "gitea:repo:enclave-public/citizen-sdk";
        const string intRepoId = "gitea:repo:enclave-core/grants-iac";
        const string privRepoId = "gitea:repo:secops/hardened-baselines";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: pubRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                Name: "Gitea: enclave-public/citizen-sdk",
                Location: "https://git.enclave.defence.gov.au/enclave-public/citizen-sdk",
                Kind: "gitea-repository",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "public", ["region"] = region },
                Grants:
                [
                    new("gitea-g1", "gitea:principal:anonymous", "Gitea / Forgejo Public Anonymous Access", "anonymous", "read", "gitea-public-repo", pubRepoId, "Public repository allows anonymous Git clone", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: region,
                PublicAccessReason: "Repository visibility set to Public",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: intRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                Name: "Gitea: enclave-core/grants-iac",
                Location: "https://git.enclave.defence.gov.au/enclave-core/grants-iac",
                Kind: "gitea-repository",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "internal", ["region"] = region },
                Grants:
                [
                    new("gitea-g2", "gitea:group:enclave-authenticated", "Gitea / Forgejo Authenticated Enclave Users", "group", "read", "gitea-internal-repo", intRepoId, "All 85 enclave users can read internal Terraform variables"),
                ],
                Region: region,
                DeclaredClassification: PspfLevels.OfficialSensitive),
            new(
                Id: privRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                Name: "Gitea: secops/hardened-baselines",
                Location: "https://git.enclave.defence.gov.au/secops/hardened-baselines",
                Kind: "gitea-repository",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["visibility"] = "private", ["region"] = region },
                Grants:
                [
                    new("gitea-g3", "gitea:group:secops-maintainers", "SecOps Enclave Maintainers", "group", "admin", "gitea-private-repo", privRepoId, "Scoped SecOps maintainers only"),
                ],
                Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "gitea:asset:public-env",
                CanonicalUri: "https://git.enclave.defence.gov.au/enclave-public/citizen-sdk/src/branch/main/.env.local",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                RepositoryId: pubRepoId,
                RepositoryName: "Gitea: enclave-public/citizen-sdk",
                Name: ".env.local",
                Path: "/enclave-public/citizen-sdk/.env.local",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["gitea:public:env"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("gitea-a1", "gitea:principal:anonymous", "Gitea / Forgejo Public Anonymous Access", "anonymous", "read", "gitea-public-repo", "gitea:asset:public-env", "Public repository exposes .env.local with TFN and GitLab PAT", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gitea:public:env" }),
            new(
                Id: "gitea:asset:public-issue14",
                CanonicalUri: "https://git.enclave.defence.gov.au/enclave-public/citizen-sdk/issues/14",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                RepositoryId: pubRepoId,
                RepositoryName: "Gitea: enclave-public/citizen-sdk",
                Name: "issue-14.md",
                Path: "/enclave-public/citizen-sdk/issues/issue-14.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["gitea:public:issue"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("gitea-a2", "gitea:principal:anonymous", "Gitea / Forgejo Public Anonymous Access", "anonymous", "read", "gitea-public-repo", "gitea:asset:public-issue14", "Public issue leaks Medicare and DVA veteran file number", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gitea:public:issue" }),
            new(
                Id: "gitea:asset:internal-tfvars",
                CanonicalUri: "https://git.enclave.defence.gov.au/enclave-core/grants-iac/src/branch/main/deploy.tfvars",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                RepositoryId: intRepoId,
                RepositoryName: "Gitea: enclave-core/grants-iac",
                Name: "deploy.tfvars",
                Path: "/enclave-core/grants-iac/deploy.tfvars",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["gitea:internal:tfvars"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("gitea-a3", "gitea:group:enclave-authenticated", "Gitea / Forgejo Authenticated Enclave Users", "group", "read", "gitea-internal-repo", "gitea:asset:internal-tfvars", "Internal enclave repository readable by all signed-in staff"),
                ],
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gitea:internal:tfvars" }),
            new(
                Id: "gitea:asset:private-readme",
                CanonicalUri: "https://git.enclave.defence.gov.au/secops/hardened-baselines/src/branch/main/README.md",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GiteaRepo,
                RepositoryId: privRepoId,
                RepositoryName: "Gitea: secops/hardened-baselines",
                Name: "README.md",
                Path: "/secops/hardened-baselines/README.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["gitea:private:readme"]).Length,
                LastModifiedAt: recent,
                Grants:
                [
                    new("gitea-a4", "gitea:group:secops-maintainers", "SecOps Enclave Maintainers", "group", "admin", "gitea-private-repo", "gitea:asset:private-readme", "Restricted SecOps repository"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gitea:private:readme" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GiteaRepo,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
