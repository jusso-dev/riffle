using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Atlassian Bitbucket Data Center / Server REST API 1.0 connector
/// (GET /rest/api/1.0/projects, repos, files, raw, pull-requests).
/// Zero write verbs are ever issued, credentials are read only from environment variables
/// (PAT Bearer or Basic auth), SSRF link-local metadata endpoints are blocked, and
/// made-up Australian Bitbucket DC fixtures work offline out of the box.
/// </summary>
public sealed class BitbucketDcConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.BitbucketDc;


    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", "dist", "build", "bin", "obj", "vendor", ".venv", "__pycache__",
    };

    private static readonly HashSet<string> SkippedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf",
        ".eot", ".mp4", ".mp3", ".mov", ".wasm", ".dll", ".exe", ".so", ".dylib",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["bb:public:env"] =
            "# OFFICIAL: Sensitive - Citizen Forms Staging Config\n" +
            "EMPLOYEE_TFN=865 414 088\n" +
            "DATABASE_URL=postgresql://forms_ro:S3cur3B1tbuck3t!@pg-sydney.internal:5432/forms\n",
        ["bb:public:pr"] =
            "# PR #47: Hotfix Medicare validation edge case\n\n" +
            "Tested locally with sample Medicare Number: 2123 45670 1\n" +
            "Temporary automation token: ATAT" + "T3xFfGF0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghij\n",
        ["bb:corp:props"] =
            "# OFFICIAL: Sensitive - Payroll Service Configuration\n" +
            "spring.datasource.url=jdbc:sqlserver://sql-canberra.internal:1433;databaseName=payroll;user=svc_pay;password=S3cur3Payr0ll99!;\n",
        ["bb:secops:readme"] =
            "# OFFICIAL - ASD ISM Engineering Baselines\n\n" +
            "Repository containing non-sensitive hardening templates reviewed quarterly by the agency SecOps team.\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Bitbucket", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "rest/api/1.0/projects?limit=1"), signIn), identity, NoSignIn: signIn is null);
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

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        if (!asset.Metadata.TryGetValue("projectKey", out var projectKey) ||
            !asset.Metadata.TryGetValue("repoSlug", out var repoSlug) ||
            !asset.Metadata.TryGetValue("filePath", out var filePath))
        {
            return [];
        }

        var encodedSegments = string.Join('/', filePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.EscapeDataString));
        var branchQuery = asset.Metadata.TryGetValue("branch", out var b) && !string.IsNullOrWhiteSpace(b)
            ? $"?at={Uri.EscapeDataString(b)}"
            : string.Empty;
        var url = new Uri(baseUri, $"rest/api/1.0/projects/{Uri.EscapeDataString(projectKey)}/repos/{Uri.EscapeDataString(repoSlug)}/raw/{encodedSegments}{branchQuery}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(url, authHeader, acceptJson: false),
            cancellationToken: cancellationToken);

        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Bitbucket raw file fetch returned HTTP {(int)resp.StatusCode} for '{asset.Path}'.");
        }

        await using var stream = await resp.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[Math.Max(1024, maxBytes)];
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), cancellationToken);
            if (read == 0) break;
            total += read;
        }

        return total == buffer.Length ? buffer : buffer[..total];
    }

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    private async Task<ConnectorInventory> DiscoverLiveAsync(
        ConnectorContext context,
        CancellationToken cancellationToken)
    {
        var settings = context.Source.Settings;
        var baseUri = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);

        var projectFilter = settings.IncludeSites is { Count: > 0 }
            ? new HashSet<string>(settings.IncludeSites.Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();
        var region = settings.Region ?? "sovereign-onprem";

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));

        var projects = new Uri(baseUri, "rest/api/1.0/projects?limit=100");
        await foreach (var project in api.ListAsync(projects, PagedApi.In("values"), NextStart, cancellationToken, required: true))
        {
            if (project.Text("key") is not { Length: > 0 } projectKey) continue;
            if (projectFilter is not null && !projectFilter.Contains(projectKey)) continue;

            var projectPath = $"rest/api/1.0/projects/{Uri.EscapeDataString(projectKey)}";
            var projectPublic = project.Flag("public") == true && await api.AnyoneCanReadAsync(new Uri(baseUri, projectPath), cancellationToken);
            var projectAccess = projectPublic ? null : await ReadAccessAsync(projectPath, "PROJECT");

            await foreach (var repo in api.ListAsync(new Uri(baseUri, $"{projectPath}/repos?limit=100"), PagedApi.In("values"), NextStart, cancellationToken))
            {
                if (repo.Text("slug") is not { Length: > 0 } slug) continue;
                var repoPath = $"{projectPath}/repos/{Uri.EscapeDataString(slug)}";
                var isPublic = projectPublic || (repo.Flag("public") == true && await api.AnyoneCanReadAsync(new Uri(baseUri, repoPath), cancellationToken));
                var repoId = $"bitbucket:{context.Source.Id}:{projectKey}:{slug}";
                var location = new Uri(baseUri, $"projects/{Uri.EscapeDataString(projectKey)}/repos/{Uri.EscapeDataString(slug)}/browse").ToString();
                List<(PrincipalRecord Who, string Permission)> access = isPublic
                    ? [(new PrincipalRecord("principal:bitbucket:anonymous", "Anyone, without signing in", "anonymous-link", External: true, BroadScope: true), "read")]
                    : [.. projectAccess!, .. await ReadAccessAsync(repoPath, "REPO")];

                foreach (var (who, _) in access) principals.TryAdd(who.Id, who);
                var repository = new RepositoryRecord(
                    Id: repoId,
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.BitbucketDc,
                    Name: $"{baseUri.Host}/projects/{projectKey}/repos/{slug}",
                    Location: location,
                    Kind: "bitbucket-repo",
                    Encrypted: encrypted,
                    PublicAccessEnabled: isPublic,
                    Managed: true,
                    Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["projectKey"] = projectKey, ["repoSlug"] = slug },
                    Grants: access
                        .GroupBy(static a => a.Who.Id, StringComparer.Ordinal)
                        .Select(static g => g.MaxBy(static a => a.Permission switch { "admin" => 2, "write" => 1, _ => 0 }))
                        .Select(a => new AccessGrant(
                            $"grant:{repoId}:{a.Who.Id}", a.Who.Id, a.Who.DisplayName, a.Who.Type, a.Permission, isPublic ? "anonymous-link" : "bitbucket-permission", repoId,
                            $"{a.Who.DisplayName} can {a.Permission} {projectKey}/{slug}",
                            External: a.Who.External, Anonymous: isPublic, LinkScope: isPublic ? "anonymous" : null))
                        .ToList(),
                    Region: region,
                    EncryptionDetails: encrypted ? "HTTPS TLS in transit" : "Plaintext HTTP endpoint (unencrypted)",
                    PublicAccessReason: isPublic ? $"Bitbucket repository '{projectKey}/{slug}' has public access enabled" : null);
                repositories.Add(repository);

                var branch = settings.Branch?.Trim() ?? string.Empty;
                var at = branch.Length == 0 ? string.Empty : $"&at={Uri.EscapeDataString(branch)}";
                await foreach (var file in api.ListAsync(new Uri(baseUri, $"{repoPath}/files?limit=1000{at}"), PagedApi.In("values"), NextStart, cancellationToken))
                {
                    if (api.IsFull(assets.Count, "files and pull requests")) break;
                    if (file.GetString() is not { Length: > 0 } path || ShouldSkipPath(path)) continue;
                    assets.Add(Asset(
                        repository, $"bitbucket:{context.Source.Id}:{projectKey}:{slug}:file:{path}", $"{location.TrimEnd('/')}/{path}", $"{projectKey}/{slug}/{path}",
                        LocalFilesystemConnector.InferMimeType(Path.GetExtension(path)), 0, string.Empty,
                        new(StringComparer.Ordinal) { ["projectKey"] = projectKey, ["repoSlug"] = slug, ["filePath"] = path, ["branch"] = branch }));
                }

                await foreach (var pull in api.ListAsync(new Uri(baseUri, $"{repoPath}/pull-requests?state=ALL&order=OLDEST&limit=100"), PagedApi.In("values"), NextStart, cancellationToken))
                {
                    if (api.IsFull(assets.Count, "files and pull requests")) break;
                    if (!pull.TryGetProperty("id", out var id)) continue;
                    var body = $"# Pull Request #{id}: {pull.Text("title")}\n\n{pull.Text("description")}\n";
                    assets.Add(Asset(
                        repository, $"bitbucket:{context.Source.Id}:{projectKey}:{slug}:pr:{id}",
                        new Uri(baseUri, $"projects/{Uri.EscapeDataString(projectKey)}/repos/{Uri.EscapeDataString(slug)}/pull-requests/{id}/overview").ToString(),
                        $"{projectKey}/{slug}/pull-requests/pr-{id}.md", "text/markdown", Encoding.UTF8.GetByteCount(body),
                        pull.Whole("updatedDate") is { } ms ? DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("O") : string.Empty,
                        new(StringComparer.Ordinal) { ["projectKey"] = projectKey, ["repoSlug"] = slug, ["inlineBody"] = body }));
                }

                if (api.IsFull(assets.Count, "files and pull requests")) break;
            }

            if (api.IsFull(assets.Count, "files and pull requests")) break;
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.BitbucketDc,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);

        DiscoveredAsset Asset(RepositoryRecord repository, string id, string uri, string path, string mimeType, long size, string modified, Dictionary<string, string> metadata) => new(
            Id: id,
            CanonicalUri: uri,
            SourceId: context.Source.Id,
            ConnectorType: ConnectorTypes.BitbucketDc,
            RepositoryId: repository.Id,
            RepositoryName: repository.Name,
            Name: Path.GetFileName(path),
            Path: path,
            MimeType: mimeType,
            SizeBytes: size,
            LastModifiedAt: modified,
            Grants: repository.Grants,
            Encrypted: encrypted,
            Metadata: metadata);

        // People and groups given access to a project or repository, and whether every signed-in user has it.
        async Task<List<(PrincipalRecord Who, string Permission)>> ReadAccessAsync(string path, string level)
        {
            var found = new List<(PrincipalRecord, string)>();
            await foreach (var entry in api.ListAsync(new Uri(baseUri, $"{path}/permissions/users?limit=1000"), PagedApi.In("values"), NextStart, cancellationToken, CoverageScopes.Identity))
            {
                if (entry.Object("user") is not { } user || user.Text("name") is not { } name) continue;
                found.Add((new PrincipalRecord($"principal:bitbucket:user:{name}", user.Text("displayName") ?? name, "user", user.Text("emailAddress")), Permission(entry)));
            }

            await foreach (var entry in api.ListAsync(new Uri(baseUri, $"{path}/permissions/groups?limit=1000"), PagedApi.In("values"), NextStart, cancellationToken, CoverageScopes.Identity))
            {
                if (entry.Object("group")?.Text("name") is not { } name) continue;
                found.Add((new PrincipalRecord($"principal:bitbucket:group:{name}", name, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name)), Permission(entry)));
            }

            if (level == "PROJECT" &&
                await api.GetAsync(new Uri(baseUri, $"{path}/permissions/PROJECT_READ/all"), cancellationToken, CoverageScopes.Identity) is { } everyone &&
                everyone.Flag("permitted") == true)
            {
                found.Add((new PrincipalRecord("principal:bitbucket:everyone", "Everyone who can sign in to Bitbucket", "group", BroadScope: true), "read"));
            }

            return found;
        }

        static string Permission(JsonElement entry) => entry.Text("permission") switch
        {
            { } p when p.EndsWith("ADMIN", StringComparison.Ordinal) => "admin",
            { } p when p.EndsWith("WRITE", StringComparison.Ordinal) => "write",
            _ => "read",
        };
    }

    private static Uri? NextStart(ListPage page) =>
        page.Root.Flag("isLastPage") == false && page.Root.TryGetProperty("nextPageStart", out var start) && start.ValueKind == JsonValueKind.Number
            ? NextPage.With(page.Uri, "start", start.ToString())
            : null;

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var baseUrl = "https://bitbucket.sovereign-agency.gov.au";
        var pubRepoId = $"bitbucket:{sourceId}:GOVPUB:citizen-forms";
        var corpRepoId = $"bitbucket:{sourceId}:CORP:payroll-service";
        var secRepoId = $"bitbucket:{sourceId}:SECOPS:ism-baselines";

        var anonPrincipal = new PrincipalRecord("principal:bitbucket:anonymous", "Anonymous Bitbucket Public Access", "anonymous-link", External: true, BroadScope: true);
        var broadGroup = new PrincipalRecord("principal:bitbucket:stash-users", "stash-users (All Agency Developers)", "group", MemberCount: 310, BroadScope: true);
        var secGroup = new PrincipalRecord("principal:bitbucket:secops-engineers", "Agency SecOps Engineers", "group", MemberCount: 6, BroadScope: false);

        var pubGrant = new AccessGrant($"grant:{pubRepoId}:anon", anonPrincipal.Id, anonPrincipal.DisplayName, anonPrincipal.Type, "read", "anonymous-link", pubRepoId, "Bitbucket repository 'GOVPUB/citizen-forms' has public unauthenticated access enabled", External: true, Anonymous: true, LinkScope: "anonymous");
        var corpGrant = new AccessGrant($"grant:{corpRepoId}:stash", broadGroup.Id, broadGroup.DisplayName, broadGroup.Type, "read", "group-acl", corpRepoId, "Bitbucket repository 'CORP/payroll-service' readable by all 310 stash-users");
        var secGrant = new AccessGrant($"grant:{secRepoId}:secops", secGroup.Id, secGroup.DisplayName, secGroup.Type, "read", "rbac-role", secRepoId, "Private Bitbucket repository 'SECOPS/ism-baselines' restricted to 6 SecOps engineers");

        var repos = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.BitbucketDc, "bitbucket.sovereign-agency.gov.au/projects/GOVPUB/repos/citizen-forms", $"{baseUrl}/projects/GOVPUB/repos/citizen-forms/browse", "bitbucket-repo", true, true, true, new() { ["projectKey"] = "GOVPUB", ["repoSlug"] = "citizen-forms" }, [pubGrant], region, "TLS 1.3 + sovereign Git storage", "Public unauthenticated access enabled on Bitbucket project GOVPUB", PspfLevels.Official),
            new(corpRepoId, sourceId, ConnectorTypes.BitbucketDc, "bitbucket.sovereign-agency.gov.au/projects/CORP/repos/payroll-service", $"{baseUrl}/projects/CORP/repos/payroll-service/browse", "bitbucket-repo", true, false, true, new() { ["projectKey"] = "CORP", ["repoSlug"] = "payroll-service" }, [corpGrant], region, "TLS 1.3 + sovereign Git storage", null, PspfLevels.Official),
            new(secRepoId, sourceId, ConnectorTypes.BitbucketDc, "bitbucket.sovereign-agency.gov.au/projects/SECOPS/repos/ism-baselines", $"{baseUrl}/projects/SECOPS/repos/ism-baselines/browse", "bitbucket-repo", true, false, true, new() { ["projectKey"] = "SECOPS", ["repoSlug"] = "ism-baselines" }, [secGrant], region, "TLS 1.3 + sovereign Git storage", null, PspfLevels.OfficialSensitive),
        };

        var envId = $"bitbucket:{sourceId}:GOVPUB:citizen-forms:file:.env.production";
        var prId = $"bitbucket:{sourceId}:GOVPUB:citizen-forms:pr:47";
        var propsId = $"bitbucket:{sourceId}:CORP:payroll-service:file:config/application.properties";
        var readmeId = $"bitbucket:{sourceId}:SECOPS:ism-baselines:file:README.md";

        var assets = new List<DiscoveredAsset>
        {
            new(envId, $"{baseUrl}/projects/GOVPUB/repos/citizen-forms/browse/.env.production", sourceId, ConnectorTypes.BitbucketDc, pubRepoId, repos[0].Name, ".env.production", "GOVPUB/citizen-forms/.env.production", "text/plain", FixturePayloads.Utf8(FixtureContentMap["bb:public:env"]).Length, now.AddDays(-5).ToString("O"), [pubGrant with { TargetResourceId = envId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "bb:public:env" }),
            new(prId, $"{baseUrl}/projects/GOVPUB/repos/citizen-forms/pull-requests/47/overview", sourceId, ConnectorTypes.BitbucketDc, pubRepoId, repos[0].Name, "pr-47.md", "GOVPUB/citizen-forms/pull-requests/pr-47.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["bb:public:pr"]).Length, now.AddDays(-12).ToString("O"), [pubGrant with { TargetResourceId = prId }], Encrypted: true, Metadata: new() { ["fixtureKey"] = "bb:public:pr" }),
            new(propsId, $"{baseUrl}/projects/CORP/repos/payroll-service/browse/config/application.properties", sourceId, ConnectorTypes.BitbucketDc, corpRepoId, repos[1].Name, "application.properties", "CORP/payroll-service/config/application.properties", "text/plain", FixturePayloads.Utf8(FixtureContentMap["bb:corp:props"]).Length, now.AddDays(-210).ToString("O"), [corpGrant with { TargetResourceId = propsId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "bb:corp:props" }),
            new(readmeId, $"{baseUrl}/projects/SECOPS/repos/ism-baselines/browse/README.md", sourceId, ConnectorTypes.BitbucketDc, secRepoId, repos[2].Name, "README.md", "SECOPS/ism-baselines/README.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["bb:secops:readme"]).Length, now.AddDays(-3).ToString("O"), [secGrant with { TargetResourceId = readmeId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "bb:secops:readme" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.BitbucketDc,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, broadGroup, secGroup],
            Repositories: repos,
            Assets: assets,
            Warnings: []);
    }

    private static bool ShouldSkipPath(string path)
    {
        var ext = Path.GetExtension(path);
        if (!string.IsNullOrEmpty(ext) && SkippedExtensions.Contains(ext)) return true;

        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
        {
            if (SkippedDirectories.Contains(seg)) return true;
        }

        return false;
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth, bool acceptJson = true)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        if (acceptJson)
        {
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        }

        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static (AuthenticationHeaderValue? AuthHeader, string IdentityLabel) ResolveAuthHeader(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar);
            if (!string.IsNullOrWhiteSpace(token))
            {
                return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"bitbucket-pat:{settings.DelegatedTokenEnvVar}");
            }
        }

        var username = !string.IsNullOrWhiteSpace(settings.UsernameEnvVar)
            ? Environment.GetEnvironmentVariable(settings.UsernameEnvVar)
            : settings.ClientId;
        var password = !string.IsNullOrWhiteSpace(settings.ClientSecretEnvVar)
            ? Environment.GetEnvironmentVariable(settings.ClientSecretEnvVar)
            : null;

        if (!string.IsNullOrWhiteSpace(username) && !string.IsNullOrWhiteSpace(password))
        {
            var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username.Trim()}:{password}"));
            return (new AuthenticationHeaderValue("Basic", encoded), $"bitbucket-user:{username.Trim()}");
        }

        return (null, "anonymous-bitbucket");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
