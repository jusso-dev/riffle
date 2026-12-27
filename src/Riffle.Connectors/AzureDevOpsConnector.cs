using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Azure DevOps Server / Services connector
/// (REST API 7.1: GET /_apis/projects, /_apis/git/repositories, /_apis/git/repositories/{id}/items,
/// and /_apis/wiki/wikis + /pages). Supports self-hosted Azure DevOps Server (on-premises TFS/ADS)
/// and Australian cloud organisations via Basic PAT (:{PAT}) or Bearer Entra ID token from environment variables.
/// Zero write verbs are ever issued and SSRF cloud metadata endpoints are blocked.
/// </summary>
public sealed class AzureDevOpsConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AzureDevOps;


    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", "dist", "build", "bin", "obj", "packages", "vendor", ".venv", "__pycache__",
    };

    private static readonly HashSet<string> SkippedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf",
        ".mp4", ".mp3", ".wasm", ".dll", ".exe", ".so", ".dylib", ".pdb", ".nupkg",
    };

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["ado:public:appsettings"] =
            "{\n" +
            "  \"Classification\": \"PROTECTED\",\n" +
            "  \"OrderId\": \"865 414 088\",\n" +
            "  \"EmployeeTaxFileNumber\": \"123 456 782\",\n" +
            "  \"StorageConnectionString\": \"DefaultEndpointsProtocol=https;AccountName=citizenportalprodau;Acco" + "untKey=k9LmNpQrStUvWxYz0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234567==;EndpointSuffix=core.windows.net\"\n" +
            "}\n",
        ["ado:public:wiki"] =
            "# Citizen Portal Onboarding Runbook\n\n" +
            "Verification record used in staging dry run:\n" +
            "Medicare Number: 2428 77910 1\n" +
            "Disbursement BSB: 062-000 Account Number: 10482931\n" +
            "Azure DevOps Build PAT: 7xK9mN2pQ4rS6tV8wX0yZ1aB3cD5eF7gH9jK2lM4nP6qR8sT0uV2wX4yZ6aB8cD0eF2gH4jKAAAA9xYzAZDO7mNp\n",
        ["ado:internal:pipeline"] =
            "# OFFICIAL: Sensitive - Grants Delivery Shadow Export Pipeline\n" +
            "trigger: none\n" +
            "variables:\n" +
            "  GRANTS_DB_CONN: \"postgresql://grants_admin:S3cur3AdoP1pe99!@grants-db.australiaeast.internal:5432/grants\"\n",
        ["ado:private:readme"] =
            "# Sovereign SecOps Hardening Baselines\n\n" +
            "Non-sensitive ASD Essential Eight and Azure DevOps pipeline approval templates.\n",
    };

    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(rawEndpoint);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Azure DevOps", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "_apis/projects?$top=1&api-version=7.1"), signIn), identity, NoSignIn: signIn is null);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "australiaeast");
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

        if (!asset.Metadata.TryGetValue("project", out var project) ||
            !asset.Metadata.TryGetValue("repoId", out var repoId) ||
            !asset.Metadata.TryGetValue("itemPath", out var itemPath))
        {
            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var itemUri = new Uri(
            baseUri,
            $"{Uri.EscapeDataString(project)}/_apis/git/repositories/{Uri.EscapeDataString(repoId)}/items?path={Uri.EscapeDataString(itemPath)}&download=true&api-version=7.1");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = CreateGetRequest(itemUri, authHeader);
                req.Headers.Accept.Clear();
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));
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
        var region = settings.Region ?? "australiaeast";
        var now = DateTimeOffset.UtcNow.ToString("O");

        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        var projects = new Uri(baseUri, "_apis/projects?$top=100&api-version=7.1");
        await foreach (var project in api.ListAsync(projects, PagedApi.In("value"), NextPage.Offset("$skip"), ct, required: true))
        {
            if (project.Text("name") is not { Length: > 0 } projectName) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(s => projectName.Contains(s.Trim(), StringComparison.OrdinalIgnoreCase))) continue;

            var visibility = project.Text("visibility") ?? "private";
            var isPublic = visibility.Equals("public", StringComparison.OrdinalIgnoreCase) &&
                           await api.AnyoneCanReadAsync(new Uri(baseUri, $"_apis/projects/{Uri.EscapeDataString(project.Text("id") ?? projectName)}?api-version=7.1"), ct);
            var projectUrl = new Uri(baseUri, Uri.EscapeDataString(projectName)).AbsoluteUri;
            var projectPath = Uri.EscapeDataString(projectName);
            var audience = isPublic
                ? new PrincipalRecord("ado:principal:anonymous", "Anyone, without signing in", "anonymous", External: true, BroadScope: true)
                : await ReadMembersAsync(project.Text("id") ?? projectName, projectName);
            principals.TryAdd(audience.Id, audience);

            var repos = new Uri(baseUri, $"{projectPath}/_apis/git/repositories?api-version=7.1");
            await foreach (var repo in api.ListAsync(repos, PagedApi.In("value"), NextPage.None, ct))
            {
                if (repo.Text("id") is not { } gitId || repo.Text("name") is not { Length: > 0 } repoName || repo.Flag("isDisabled") == true) continue;
                var webUrl = repo.Text("webUrl") ?? $"{projectUrl}/_git/{Uri.EscapeDataString(repoName)}";
                var repository = Repository($"ado:repo:{baseUri.Host}:{projectName}/{repoName}", $"Azure DevOps: {projectName}/{repoName}", webUrl, "azure-devops-git", new() { ["repo"] = repoName });

                // A repository with no commits has no default branch, and no items to list.
                if (repo.Text("defaultBranch") is null) continue;
                var items = new Uri(baseUri, $"{projectPath}/_apis/git/repositories/{Uri.EscapeDataString(gitId)}/items?recursionLevel=Full&api-version=7.1");
                await foreach (var item in api.ListAsync(items, PagedApi.In("value"), NextPage.None, ct))
                {
                    if (api.IsFull(assets.Count, "files and wiki pages")) break;
                    if (item.Flag("isFolder") == true || item.Text("gitObjectType") == "tree" || item.Text("path") is not { Length: > 0 } itemPath || ShouldSkipPath(itemPath)) continue;
                    var relative = itemPath.TrimStart('/');
                    assets.Add(new DiscoveredAsset(
                        Id: $"ado:file:{projectName}:{repoName}:{relative}",
                        CanonicalUri: $"{webUrl}?path={Uri.EscapeDataString(itemPath)}",
                        SourceId: context.Source.Id,
                        ConnectorType: ConnectorTypes.AzureDevOps,
                        RepositoryId: repository.Id,
                        RepositoryName: repository.Name,
                        Name: Path.GetFileName(relative),
                        Path: $"/{projectName}/{repoName}/{relative}",
                        MimeType: "text/plain",
                        SizeBytes: 0,
                        LastModifiedAt: string.Empty,
                        Grants: repository.Grants,
                        Encrypted: encrypted,
                        Metadata: new Dictionary<string, string> { ["project"] = projectName, ["repoId"] = gitId, ["itemPath"] = itemPath }));
                }
            }

            var wikis = new Uri(baseUri, $"{projectPath}/_apis/wiki/wikis?api-version=7.1");
            await foreach (var wiki in api.ListAsync(wikis, PagedApi.In("value"), NextPage.None, ct))
            {
                if (wiki.Text("id") is not { } wikiId) continue;
                var wikiName = wiki.Text("name") ?? wikiId;
                var repository = Repository(
                    $"ado:wiki:{baseUri.Host}:{projectName}/{wikiName}", $"Azure DevOps Wiki: {projectName}/{wikiName}",
                    $"{projectUrl}/_wiki/wikis/{Uri.EscapeDataString(wikiName)}", "azure-devops-wiki", new() { ["wiki"] = wikiName });
                var pages = new Uri(baseUri, $"{projectPath}/_apis/wiki/wikis/{Uri.EscapeDataString(wikiId)}/pages?path=/&recursionLevel=Full&includeContent=true&api-version=7.1");
                if (await api.GetAsync(pages, ct) is { } root)
                {
                    CollectWikiPages(api, root, context.Source.Id, repository.Id, projectName, wikiName, projectUrl, repository.Grants, encrypted, assets);
                }
            }

            if (api.IsFull(assets.Count, "files and wiki pages")) break;

            RepositoryRecord Repository(string id, string name, string url, string kind, Dictionary<string, string> tags)
            {
                tags["project"] = projectName;
                tags["visibility"] = visibility;
                var record = new RepositoryRecord(
                    Id: id,
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.AzureDevOps,
                    Name: name,
                    Location: url,
                    Kind: kind,
                    Encrypted: encrypted,
                    PublicAccessEnabled: isPublic,
                    Managed: true,
                    Tags: tags,
                    Grants:
                    [
                        new AccessGrant(
                            $"ado:{id}:{audience.Id}", audience.Id, audience.DisplayName, audience.Type, "read", isPublic ? "ado-public-project" : "ado-project-member", id,
                            isPublic ? $"The project {projectName} is public" : $"People added to the project {projectName}",
                            External: isPublic, Anonymous: isPublic, LinkScope: isPublic ? "anonymous" : null),
                    ],
                    Region: region,
                    PublicAccessReason: isPublic ? $"Azure DevOps project '{projectName}' visibility is Public" : null);
                repositories.Add(record);
                return record;
            }
        }

        return new ConnectorInventory(
            ConnectorTypes.AzureDevOps, context.Source.Id, "live", now, principals.Values.ToList(), repositories, assets, []);

        // Everyone in a team of the project. Azure DevOps gives access to a project through its groups,
        // and each team is one of them.
        async Task<PrincipalRecord> ReadMembersAsync(string projectId, string projectName)
        {
            var members = new HashSet<string>(StringComparer.Ordinal);
            var root = $"_apis/projects/{Uri.EscapeDataString(projectId)}/teams";
            await foreach (var team in api.ListAsync(new Uri(baseUri, $"{root}?$top=100&api-version=7.1"), PagedApi.In("value"), NextPage.Offset("$skip"), ct, CoverageScopes.Identity))
            {
                if (team.Text("id") is not { } teamId) continue;
                var people = new Uri(baseUri, $"{root}/{Uri.EscapeDataString(teamId)}/members?$top=100&api-version=7.1");
                await foreach (var member in api.ListAsync(people, PagedApi.In("value"), NextPage.Offset("$skip"), ct, CoverageScopes.Identity))
                {
                    if (member.Object("identity") is not { } person || person.Text("id") is not { } personId) continue;
                    var id = $"ado:user:{personId}";
                    principals.TryAdd(id, new PrincipalRecord(id, person.Text("displayName") ?? personId, person.Flag("isContainer") == true ? "group" : "user", person.Text("uniqueName")));
                    members.Add(id);
                }
            }

            return new PrincipalRecord(
                $"ado:project:{projectId}", $"People in the project {projectName}", "group",
                MemberIds: members.Count > 0 ? members.ToList() : null, MemberCount: members.Count > 0 ? members.Count : null);
        }
    }

    private static void CollectWikiPages(
        PagedApi api,
        JsonElement node,
        string sourceId,
        string wikiRepoId,
        string projectName,
        string wikiName,
        string projUrl,
        IReadOnlyList<AccessGrant> grants,
        bool encrypted,
        List<DiscoveredAsset> assets)
    {
        if (node.ValueKind != JsonValueKind.Object || api.IsFull(assets.Count, "files and wiki pages")) return;

        var path = node.TryGetProperty("path", out var pEl) ? pEl.GetString() : null;
        var content = node.TryGetProperty("content", out var cEl) && cEl.ValueKind == JsonValueKind.String ? cEl.GetString() : null;

        if (!string.IsNullOrWhiteSpace(path) && !string.IsNullOrWhiteSpace(content))
        {
            var leaf = path.Trim('/').Split('/').LastOrDefault();
            var fileName = string.IsNullOrWhiteSpace(leaf) ? "Home.md" : (leaf.EndsWith(".md", StringComparison.OrdinalIgnoreCase) ? leaf : $"{leaf}.md");
            var body = $"# {path}\n\n{content}";
            assets.Add(new DiscoveredAsset(
                Id: $"ado:wiki:{projectName}:{wikiName}:{path}",
                CanonicalUri: $"{projUrl}/_wiki/wikis/{Uri.EscapeDataString(wikiName)}?pagePath={Uri.EscapeDataString(path)}",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AzureDevOps,
                RepositoryId: wikiRepoId,
                RepositoryName: $"Azure DevOps Wiki: {projectName}/{wikiName}",
                Name: fileName,
                Path: $"/{projectName}/wiki/{fileName}",
                MimeType: "text/markdown",
                SizeBytes: Encoding.UTF8.GetByteCount(body),
                LastModifiedAt: string.Empty,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: new Dictionary<string, string>
                {
                    ["project"] = projectName,
                    ["wikiName"] = wikiName,
                    ["inlineBody"] = body,
                }));
        }

        if (node.TryGetProperty("subPages", out var subEl) && subEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var child in subEl.EnumerateArray())
            {
                CollectWikiPages(api, child, sourceId, wikiRepoId, projectName, wikiName, projUrl, grants, encrypted, assets);
            }
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("ado:principal:anonymous", "Azure DevOps Public Anonymous Access", "anonymous", External: true, BroadScope: true);
        var validUsers = new PrincipalRecord("ado:group:project-collection-valid-users", "Project Collection Valid Users (All Organisation Accounts)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("ado:group:secops-contributors", "SecOps Platform Contributors", "group", BroadScope: false);

        var pubRepoId = "ado:repo:fixture:CitizenPortal/portal-api";
        var pubWikiId = "ado:wiki:fixture:CitizenPortal/CitizenPortal.wiki";
        var intRepoId = "ado:repo:fixture:GrantsDelivery/infra-pipelines";
        var privRepoId = "ado:repo:fixture:SecOps-Hardening/ism-baselines";

        var pubRepoGrants = new List<AccessGrant>
        {
            new("ado-fix-pub-1", anon.Id, anon.DisplayName, anon.Type, "read", "ado-public-project", pubRepoId,
                "Public Azure DevOps project 'CitizenPortal' exposes repository 'portal-api' anonymously", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var pubWikiGrants = new List<AccessGrant>
        {
            new("ado-fix-pub-2", anon.Id, anon.DisplayName, anon.Type, "read", "ado-public-project", pubWikiId,
                "Public Azure DevOps project 'CitizenPortal' exposes wiki anonymously", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var intGrants = new List<AccessGrant>
        {
            new("ado-fix-int-1", validUsers.Id, validUsers.DisplayName, validUsers.Type, "read", "ado-collection-valid-users", intRepoId,
                "GrantsDelivery repository readable by Project Collection Valid Users (all organisation staff & contractors)"),
        };

        var privGrants = new List<AccessGrant>
        {
            new("ado-fix-priv-1", secOps.Id, secOps.DisplayName, secOps.Type, "read", "ado-restricted-acl", privRepoId,
                "Restricted SecOps-Hardening repository with least-privilege ACL"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.AzureDevOps, "Azure DevOps: CitizenPortal/portal-api", "https://devops.agency.gov.au/DefaultCollection/CitizenPortal/_git/portal-api", "azure-devops-git", true, true, true,
                new Dictionary<string, string> { ["project"] = "CitizenPortal", ["visibility"] = "public", ["region"] = region }, pubRepoGrants, Region: region, PublicAccessReason: "Project visibility is Public"),
            new(pubWikiId, sourceId, ConnectorTypes.AzureDevOps, "Azure DevOps Wiki: CitizenPortal/CitizenPortal.wiki", "https://devops.agency.gov.au/DefaultCollection/CitizenPortal/_wiki", "azure-devops-wiki", true, true, true,
                new Dictionary<string, string> { ["project"] = "CitizenPortal", ["visibility"] = "public", ["region"] = region }, pubWikiGrants, Region: region, PublicAccessReason: "Project wiki visibility is Public"),
            new(intRepoId, sourceId, ConnectorTypes.AzureDevOps, "Azure DevOps: GrantsDelivery/infra-pipelines", "https://devops.agency.gov.au/DefaultCollection/GrantsDelivery/_git/infra-pipelines", "azure-devops-git", true, false, true,
                new Dictionary<string, string> { ["project"] = "GrantsDelivery", ["visibility"] = "private", ["region"] = region }, intGrants, Region: region),
            new(privRepoId, sourceId, ConnectorTypes.AzureDevOps, "Azure DevOps: SecOps-Hardening/ism-baselines", "https://devops.agency.gov.au/DefaultCollection/SecOps-Hardening/_git/ism-baselines", "azure-devops-git", true, false, true,
                new Dictionary<string, string> { ["project"] = "SecOps-Hardening", ["visibility"] = "private", ["region"] = region }, privGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("ado:fix:appsettings", "https://devops.agency.gov.au/DefaultCollection/CitizenPortal/_git/portal-api?path=/appsettings.Production.json", sourceId, ConnectorTypes.AzureDevOps, pubRepoId, "Azure DevOps: CitizenPortal/portal-api", "appsettings.Production.json", "/CitizenPortal/portal-api/appsettings.Production.json", "application/json", FixtureContentMap["ado:public:appsettings"].Length, now, pubRepoGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ado:public:appsettings" }),
            new("ado:fix:wiki", "https://devops.agency.gov.au/DefaultCollection/CitizenPortal/_wiki?pagePath=/Onboarding-Runbook", sourceId, ConnectorTypes.AzureDevOps, pubWikiId, "Azure DevOps Wiki: CitizenPortal/CitizenPortal.wiki", "Onboarding-Runbook.md", "/CitizenPortal/wiki/Onboarding-Runbook.md", "text/markdown", FixtureContentMap["ado:public:wiki"].Length, now, pubWikiGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ado:public:wiki" }),
            new("ado:fix:pipeline", "https://devops.agency.gov.au/DefaultCollection/GrantsDelivery/_git/infra-pipelines?path=/azure-pipelines.yml", sourceId, ConnectorTypes.AzureDevOps, intRepoId, "Azure DevOps: GrantsDelivery/infra-pipelines", "azure-pipelines.yml", "/GrantsDelivery/infra-pipelines/azure-pipelines.yml", "text/yaml", FixtureContentMap["ado:internal:pipeline"].Length, now, intGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ado:internal:pipeline" }),
            new("ado:fix:readme", "https://devops.agency.gov.au/DefaultCollection/SecOps-Hardening/_git/ism-baselines?path=/README.md", sourceId, ConnectorTypes.AzureDevOps, privRepoId, "Azure DevOps: SecOps-Hardening/ism-baselines", "README.md", "/SecOps-Hardening/ism-baselines/README.md", "text/markdown", FixtureContentMap["ado:private:readme"].Length, now, privGrants, Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "ado:private:readme" }),
        };

        return new ConnectorInventory(ConnectorTypes.AzureDevOps, sourceId, "fixture", now, [anon, validUsers, secOps], repositories, assets, []);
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
            throw new InvalidOperationException($"Azure DevOps token environment variable '{settings.DelegatedTokenEnvVar}' is not set.");
        }

        var trimmed = token.Trim();
        if (trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return (new AuthenticationHeaderValue("Bearer", trimmed["Bearer ".Length..].Trim()), $"env:{settings.DelegatedTokenEnvVar} (Bearer)");
        }

        // Standard Azure DevOps PAT auth: HTTP Basic with empty username and PAT password (":{PAT}")
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes($":{trimmed}"));
        return (new AuthenticationHeaderValue("Basic", encoded), $"env:{settings.DelegatedTokenEnvVar} (PAT)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (auth is not null) req.Headers.Authorization = auth;
        return req;
    }

    private static bool ShouldSkipPath(string path)
    {
        var ext = Path.GetExtension(path);
        if (!string.IsNullOrEmpty(ext) && SkippedExtensions.Contains(ext)) return true;
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (SkippedDirectories.Contains(part)) return true;
        }

        return false;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
