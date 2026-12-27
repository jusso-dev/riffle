using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only GitLab Self-Hosted / Community Edition REST API v4 connector
/// (GET /api/v4/projects, repository/tree, repository/files/.../raw, issues, snippets, members).
/// Zero write verbs are ever issued, credentials are read only from environment variables
/// (PRIVATE-TOKEN PAT), SSRF link-local metadata endpoints are blocked, and deterministic
/// Australian GitLab fixtures work offline out of the box.
/// </summary>
public sealed class GitLabRepoConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GitLabRepo;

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
        ["gitlab:public:tfvars"] =
            "# OFFICIAL: Sensitive - Staging Citizen Portal Seed Vars (DO NOT PUBLISH)\n" +
            "portal_region = \"ap-southeast-2\"\n" +
            "sample_employee_tfn = \"865 414 088\"\n" +
            "terraform_cloud_token = \"aBcD" + "eFgHiJkLmN.atlasv1.0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\"\n",
        ["gitlab:public:snippet"] =
            "# Quick staging debug snippet\n" +
            "DATABASE_URL=postgres://claims_ro:S3cur3Sn1ppetPass!@pg-canberra.internal:5432/claims\n" +
            "Test Medicare Number: 2123 45670 1\n",
        ["gitlab:internal:issue"] =
            "# Incident #118 - Claims API Timeout Payload Dump\n\n" +
            "Captured sample payload from failed request:\n" +
            "- Patient Medicare: 2123 45670 1\n" +
            "- NDIS Participant Number: 430 829 145\n" +
            "- Automation Token: ATAT" + "T3xFfGF0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghij\n",
        ["gitlab:private:readme"] =
            "# OFFICIAL - IRAP Controls Documentation\n\n" +
            "This private repository tracks ASD ISM baseline mappings and quarterly sovereign security audits.\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "GitLab", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveToken(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, signIn is null ? "api/v4/projects?per_page=1" : "api/v4/projects?per_page=1&membership=true"), signIn), identity, NoSignIn: signIn is null);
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

        // Issues already have their Markdown body captured in metadata during discovery to avoid N+1 requests.
        if (asset.Metadata.TryGetValue("inlineBody", out var inlineBody))
        {
            var inlineBytes = Encoding.UTF8.GetBytes(inlineBody);
            return inlineBytes.Length <= maxBytes ? inlineBytes : inlineBytes[..maxBytes];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        var (token, _) = ResolveToken(context.Source.Settings);
        if (!asset.Metadata.TryGetValue("projectId", out var projectId) || string.IsNullOrWhiteSpace(projectId))
        {
            return [];
        }

        Uri url;
        if (asset.Metadata.TryGetValue("assetKind", out var kind) && kind.Equals("snippet", StringComparison.Ordinal))
        {
            if (!asset.Metadata.TryGetValue("snippetId", out var snippetId) || string.IsNullOrWhiteSpace(snippetId))
            {
                return [];
            }

            url = new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}/snippets/{Uri.EscapeDataString(snippetId)}/raw");
        }
        else
        {
            if (!asset.Metadata.TryGetValue("filePath", out var filePath) || string.IsNullOrWhiteSpace(filePath))
            {
                return [];
            }

            var branch = asset.Metadata.TryGetValue("branch", out var b) && !string.IsNullOrWhiteSpace(b) ? b : "main";
            var encodedPath = Uri.EscapeDataString(filePath);
            url = new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}/repository/files/{encodedPath}/raw?ref={Uri.EscapeDataString(branch)}");
        }

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(url, token),
            cancellationToken: cancellationToken);

        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"GitLab raw content fetch returned HTTP {(int)resp.StatusCode} for '{asset.Path}'.");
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
        var (token, _) = ResolveToken(settings);
        var encrypted = baseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);

        var projectFilter = settings.IncludeSites is { Count: > 0 }
            ? new HashSet<string>(settings.IncludeSites.Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));

        // GitLab.com would otherwise list every public project in the world.
        var membership = baseUri.Host.Equals("gitlab.com", StringComparison.OrdinalIgnoreCase) ? "&membership=true" : string.Empty;
        var projectsUrl = new Uri(baseUri, $"api/v4/projects?per_page=100&pagination=keyset&order_by=id&sort=asc{membership}");
        await foreach (var projEl in api.ListAsync(projectsUrl, PagedApi.Array, NextPage.Link, cancellationToken, required: true))
        {

            var projectId = projEl.TryGetProperty("id", out var idEl)
                ? (idEl.ValueKind == JsonValueKind.Number ? idEl.GetInt64().ToString() : idEl.GetString())
                : null;
            var pathWithNs = projEl.TryGetProperty("path_with_namespace", out var pEl) ? pEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(projectId) || string.IsNullOrWhiteSpace(pathWithNs)) continue;

            if (projectFilter is not null && !projectFilter.Contains(pathWithNs) && !projectFilter.Contains(projectId))
            {
                continue;
            }

            var visibility = projEl.TryGetProperty("visibility", out var vEl) ? vEl.GetString() ?? "private" : "private";
            var defaultBranch = !string.IsNullOrWhiteSpace(settings.Branch)
                ? settings.Branch.Trim()
                : (projEl.TryGetProperty("default_branch", out var bEl) && !string.IsNullOrWhiteSpace(bEl.GetString())
                    ? bEl.GetString()!
                    : "main");
            var webUrl = projEl.TryGetProperty("web_url", out var wEl) && !string.IsNullOrWhiteSpace(wEl.GetString())
                ? wEl.GetString()!
                : new Uri(baseUri, pathWithNs).ToString();
            var lastActivity = projEl.TryGetProperty("last_activity_at", out var laEl) && !string.IsNullOrWhiteSpace(laEl.GetString())
                ? laEl.GetString()!
                : DateTimeOffset.UtcNow.ToString("O");

            var repoId = $"gitlab:{context.Source.Id}:project:{projectId}";
            var isPublic = visibility.Equals("public", StringComparison.OrdinalIgnoreCase);
            var isInternal = visibility.Equals("internal", StringComparison.OrdinalIgnoreCase);
            if (isPublic && !await api.AnyoneCanReadAsync(new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}"), cancellationToken)) (isPublic, isInternal) = (false, true);

            var repoGrants = new List<AccessGrant>();
            if (isPublic)
            {
                var anonId = "principal:gitlab:anonymous";
                principals.TryAdd(anonId, new PrincipalRecord(
                    Id: anonId,
                    DisplayName: "Anonymous GitLab Public Access",
                    Type: "anonymous-link",
                    External: true,
                    BroadScope: true));
                repoGrants.Add(new AccessGrant(
                    Id: $"grant:{repoId}:anon",
                    PrincipalId: anonId,
                    PrincipalName: principals[anonId].DisplayName,
                    PrincipalType: "anonymous-link",
                    Permission: "read",
                    Mechanism: "anonymous-link",
                    TargetResourceId: repoId,
                    Summary: $"GitLab project '{pathWithNs}' has public visibility (unauthenticated read)",
                    External: true,
                    Anonymous: true,
                    LinkScope: "anonymous"));
            }
            else if (isInternal)
            {
                var internalId = "principal:gitlab:all-authenticated-users";
                principals.TryAdd(internalId, new PrincipalRecord(
                    Id: internalId,
                    DisplayName: "All Authenticated GitLab Users (Internal Visibility)",
                    Type: "group",
                    BroadScope: true));
                repoGrants.Add(new AccessGrant(
                    Id: $"grant:{repoId}:internal",
                    PrincipalId: internalId,
                    PrincipalName: principals[internalId].DisplayName,
                    PrincipalType: "group",
                    Permission: "read",
                    Mechanism: "group-acl",
                    TargetResourceId: repoId,
                    Summary: $"GitLab project '{pathWithNs}' has internal visibility readable by all signed-in staff and contractors"));
            }
            else
            {
                await TryPopulateProjectMembersAsync(api, baseUri, projectId, pathWithNs, repoId, principals, repoGrants, cancellationToken);
            }

            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GitLabRepo,
                Name: $"{baseUri.Host}/{pathWithNs}",
                Location: webUrl,
                Kind: "gitlab-project",
                Encrypted: encrypted,
                PublicAccessEnabled: isPublic,
                Managed: true,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["projectId"] = projectId,
                    ["visibility"] = visibility,
                    ["branch"] = defaultBranch,
                },
                Grants: repoGrants,
                Region: settings.Region ?? "sovereign-onprem",
                EncryptionDetails: encrypted ? "HTTPS TLS in transit" : "Plaintext HTTP endpoint (unencrypted)",
                PublicAccessReason: isPublic ? $"GitLab project '{pathWithNs}' visibility is set to public" : null));

            // A feature that is turned off has nothing in it, and GitLab refuses to list it.
            bool Uses(string feature) => projEl.Text($"{feature}_access_level") != "disabled";

            if (Uses("repository") && projEl.Flag("empty_repo") != true)
            {
                await DiscoverProjectTreeAsync(
                    api, baseUri, context.Source.Id, repoId, $"{baseUri.Host}/{pathWithNs}",
                    webUrl, projectId, pathWithNs, defaultBranch, encrypted, lastActivity, repoGrants, assets, cancellationToken);
            }

            if (Uses("issues"))
            {
                await DiscoverProjectIssuesAsync(
                    api, baseUri, context.Source.Id, repoId, $"{baseUri.Host}/{pathWithNs}",
                    webUrl, projectId, pathWithNs, encrypted, repoGrants, assets, cancellationToken);
            }

            // A snippet can be public when its project is not.
            if (Uses("snippets"))
            {
                await DiscoverProjectSnippetsAsync(
                    api, baseUri, context.Source.Id, repoId, $"{baseUri.Host}/{pathWithNs}",
                    webUrl, projectId, pathWithNs, encrypted, principals, repoGrants, assets, cancellationToken);
            }

            if (api.IsFull(assets.Count, "files, issues and snippets")) break;
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GitLabRepo,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }

    private static async Task TryPopulateProjectMembersAsync(
        PagedApi api,
        Uri baseUri,
        string projectId,
        string pathWithNs,
        string repoId,
        Dictionary<string, PrincipalRecord> principals,
        List<AccessGrant> repoGrants,
        CancellationToken cancellationToken)
    {
        var membersUrl = new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}/members/all?per_page=100");
        await foreach (var m in api.ListAsync(membersUrl, PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
        {
            var username = m.TryGetProperty("username", out var uEl) ? uEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(username)) continue;
            var name = m.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? username : username;
            var accessLevel = m.TryGetProperty("access_level", out var alEl) && alEl.ValueKind == JsonValueKind.Number
                ? alEl.GetInt32()
                : 20;
            var permission = accessLevel >= 40 ? "admin" : (accessLevel >= 30 ? "write" : "read");
            var pid = $"principal:gitlab:user:{username}";
            principals.TryAdd(pid, new PrincipalRecord(pid, name, "user"));
            repoGrants.Add(new AccessGrant(
                Id: $"grant:{repoId}:user:{username}",
                PrincipalId: pid,
                PrincipalName: name,
                PrincipalType: "user",
                Permission: permission,
                Mechanism: "rbac-role",
                TargetResourceId: repoId,
                Summary: $"GitLab project member '{username}' ({permission}) on '{pathWithNs}'"));
        }

        if (repoGrants.Count == 0)
        {
            var pid = $"principal:gitlab:project-members:{projectId}";
            principals.TryAdd(pid, new PrincipalRecord(pid, $"{pathWithNs} Project Members", "group", BroadScope: false));
            repoGrants.Add(new AccessGrant(
                Id: $"grant:{repoId}:members",
                PrincipalId: pid,
                PrincipalName: principals[pid].DisplayName,
                PrincipalType: "group",
                Permission: "read",
                Mechanism: "rbac-role",
                TargetResourceId: repoId,
                Summary: $"Private GitLab project '{pathWithNs}' restricted to project members"));
        }
    }

    private static async Task DiscoverProjectTreeAsync(
        PagedApi api,
        Uri baseUri,
        string sourceId,
        string repoId,
        string repoName,
        string webUrl,
        string projectId,
        string pathWithNs,
        string branch,
        bool encrypted,
        string lastActivity,
        List<AccessGrant> repoGrants,
        List<DiscoveredAsset> assets,
        CancellationToken cancellationToken)
    {
        var treeUrl = new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}/repository/tree?recursive=true&per_page=100&ref={Uri.EscapeDataString(branch)}");
        await foreach (var item in api.ListAsync(treeUrl, PagedApi.Array, NextPage.Link, cancellationToken))
        {
            if (api.IsFull(assets.Count, "files, issues and snippets")) break;
            var type = item.TryGetProperty("type", out var tEl) ? tEl.GetString() : null;
            if (!string.Equals(type, "blob", StringComparison.OrdinalIgnoreCase)) continue;

            var filePath = item.TryGetProperty("path", out var pEl) ? pEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(filePath) || ShouldSkipPath(filePath)) continue;

            var fileName = Path.GetFileName(filePath);
            var assetId = $"gitlab:{sourceId}:p{projectId}:file:{filePath}";
            var grants = repoGrants.Select(g => g with { TargetResourceId = assetId }).ToList();
            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: $"{webUrl.TrimEnd('/')}/-/blob/{Uri.EscapeDataString(branch)}/{filePath}",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GitLabRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: fileName,
                Path: $"{pathWithNs}/{filePath}",
                MimeType: LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)),
                SizeBytes: 0,
                LastModifiedAt: lastActivity,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["projectId"] = projectId,
                    ["filePath"] = filePath,
                    ["branch"] = branch,
                    ["assetKind"] = "blob",
                }));
        }
    }

    private static async Task DiscoverProjectIssuesAsync(
        PagedApi api,
        Uri baseUri,
        string sourceId,
        string repoId,
        string repoName,
        string webUrl,
        string projectId,
        string pathWithNs,
        bool encrypted,
        List<AccessGrant> repoGrants,
        List<DiscoveredAsset> assets,
        CancellationToken cancellationToken)
    {
        var issuesUrl = new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}/issues?per_page=100&state=all&order_by=created_at&sort=asc");
        await foreach (var issue in api.ListAsync(issuesUrl, PagedApi.Array, NextPage.Link, cancellationToken))
        {
            if (api.IsFull(assets.Count, "files, issues and snippets")) break;
            var iid = issue.TryGetProperty("iid", out var iEl) ? iEl.ToString() : null;
            if (string.IsNullOrWhiteSpace(iid)) continue;

            var title = issue.TryGetProperty("title", out var tEl) ? tEl.GetString() ?? $"Issue {iid}" : $"Issue {iid}";
            var description = issue.TryGetProperty("description", out var dEl) ? dEl.GetString() ?? string.Empty : string.Empty;
            var updatedAt = issue.TryGetProperty("updated_at", out var uEl) && !string.IsNullOrWhiteSpace(uEl.GetString())
                ? uEl.GetString()!
                : DateTimeOffset.UtcNow.ToString("O");
            var issueWebUrl = issue.TryGetProperty("web_url", out var wEl) && !string.IsNullOrWhiteSpace(wEl.GetString())
                ? wEl.GetString()!
                : $"{webUrl.TrimEnd('/')}/-/issues/{iid}";

            var markdown = $"# Issue #{iid}: {title}\n\n{description}\n";
            var assetId = $"gitlab:{sourceId}:p{projectId}:issue:{iid}";
            var grants = repoGrants.Select(g => g with { TargetResourceId = assetId }).ToList();
            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: issueWebUrl,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GitLabRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: $"issue-{iid}.md",
                Path: $"{pathWithNs}/issues/issue-{iid}.md",
                MimeType: "text/markdown",
                SizeBytes: Encoding.UTF8.GetByteCount(markdown),
                LastModifiedAt: updatedAt,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["projectId"] = projectId,
                    ["assetKind"] = "issue",
                    ["inlineBody"] = markdown,
                }));
        }
    }

    private static async Task DiscoverProjectSnippetsAsync(
        PagedApi api,
        Uri baseUri,
        string sourceId,
        string repoId,
        string repoName,
        string webUrl,
        string projectId,
        string pathWithNs,
        bool encrypted,
        Dictionary<string, PrincipalRecord> principals,
        List<AccessGrant> repoGrants,
        List<DiscoveredAsset> assets,
        CancellationToken cancellationToken)
    {
        var snippetsUrl = new Uri(baseUri, $"api/v4/projects/{Uri.EscapeDataString(projectId)}/snippets?per_page=100");
        await foreach (var snippet in api.ListAsync(snippetsUrl, PagedApi.Array, NextPage.Link, cancellationToken))
        {
            if (api.IsFull(assets.Count, "files, issues and snippets")) break;
            var snippetId = snippet.TryGetProperty("id", out var idEl) ? idEl.ToString() : null;
            if (string.IsNullOrWhiteSpace(snippetId)) continue;

            var fileName = snippet.TryGetProperty("file_name", out var fnEl) && !string.IsNullOrWhiteSpace(fnEl.GetString())
                ? Path.GetFileName(fnEl.GetString()!)
                : $"snippet-{snippetId}.txt";
            var visibility = snippet.TryGetProperty("visibility", out var vEl) ? vEl.GetString() ?? "private" : "private";
            var updatedAt = snippet.TryGetProperty("updated_at", out var uEl) && !string.IsNullOrWhiteSpace(uEl.GetString())
                ? uEl.GetString()!
                : DateTimeOffset.UtcNow.ToString("O");
            var snippetUrl = snippet.TryGetProperty("web_url", out var wEl) && !string.IsNullOrWhiteSpace(wEl.GetString())
                ? wEl.GetString()!
                : $"{webUrl.TrimEnd('/')}/-/snippets/{snippetId}";

            var assetId = $"gitlab:{sourceId}:p{projectId}:snippet:{snippetId}";
            var grants = repoGrants.Select(g => g with { TargetResourceId = assetId }).ToList();
            if (visibility.Equals("public", StringComparison.OrdinalIgnoreCase) && !grants.Any(static g => g.Anonymous))
            {
                var anonId = "principal:gitlab:anonymous";
                principals.TryAdd(anonId, new PrincipalRecord(anonId, "Anonymous GitLab Public Access", "anonymous-link", External: true, BroadScope: true));
                grants.Add(new AccessGrant(
                    Id: $"grant:{assetId}:anon",
                    PrincipalId: anonId,
                    PrincipalName: principals[anonId].DisplayName,
                    PrincipalType: "anonymous-link",
                    Permission: "read",
                    Mechanism: "anonymous-link",
                    TargetResourceId: assetId,
                    Summary: $"GitLab snippet #{snippetId} has public visibility (unauthenticated read)",
                    External: true,
                    Anonymous: true,
                    LinkScope: "anonymous"));
            }

            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: snippetUrl,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GitLabRepo,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: fileName,
                Path: $"{pathWithNs}/snippets/snippet-{snippetId}-{fileName}",
                MimeType: LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)),
                SizeBytes: 0,
                LastModifiedAt: updatedAt,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["projectId"] = projectId,
                    ["snippetId"] = snippetId,
                    ["assetKind"] = "snippet",
                }));
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var baseUrl = "https://gitlab.sovereign-agency.gov.au";
        var pubRepoId = $"gitlab:{sourceId}:project:101";
        var intRepoId = $"gitlab:{sourceId}:project:202";
        var privRepoId = $"gitlab:{sourceId}:project:303";

        var anonPrincipal = new PrincipalRecord(
            "principal:gitlab:anonymous",
            "Anonymous GitLab Public Access",
            "anonymous-link",
            External: true,
            BroadScope: true);
        var internalUsers = new PrincipalRecord(
            "principal:gitlab:all-authenticated-users",
            "All Authenticated GitLab Users (Internal Visibility)",
            "group",
            MemberCount: 380,
            BroadScope: true);
        var secOpsGroup = new PrincipalRecord(
            "principal:gitlab:secops-maintainers",
            "Agency SecOps & IRAP Maintainers",
            "group",
            MemberCount: 8,
            BroadScope: false);

        var pubGrant = new AccessGrant(
            $"grant:{pubRepoId}:anon",
            anonPrincipal.Id,
            anonPrincipal.DisplayName,
            anonPrincipal.Type,
            "read",
            "anonymous-link",
            pubRepoId,
            "GitLab project 'agency-public/citizen-portal-docs' has public visibility (unauthenticated read)",
            External: true,
            Anonymous: true,
            LinkScope: "anonymous");

        var intGrant = new AccessGrant(
            $"grant:{intRepoId}:internal",
            internalUsers.Id,
            internalUsers.DisplayName,
            internalUsers.Type,
            "read",
            "group-acl",
            intRepoId,
            "GitLab project 'platform/claims-api' has internal visibility readable by all 380 signed-in staff and contractors");

        var privGrant = new AccessGrant(
            $"grant:{privRepoId}:secops",
            secOpsGroup.Id,
            secOpsGroup.DisplayName,
            secOpsGroup.Type,
            "read",
            "rbac-role",
            privRepoId,
            "Private GitLab project 'secops/irap-controls' restricted to 8 SecOps maintainers");

        var repos = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.GitLabRepo, "gitlab.sovereign-agency.gov.au/agency-public/citizen-portal-docs", $"{baseUrl}/agency-public/citizen-portal-docs", "gitlab-project", true, true, true, new() { ["visibility"] = "public", ["branch"] = "main" }, [pubGrant], region, "TLS 1.3 + sovereign GitLab storage", "GitLab project visibility is set to public", PspfLevels.Official),
            new(intRepoId, sourceId, ConnectorTypes.GitLabRepo, "gitlab.sovereign-agency.gov.au/platform/claims-api", $"{baseUrl}/platform/claims-api", "gitlab-project", true, false, true, new() { ["visibility"] = "internal", ["branch"] = "main" }, [intGrant], region, "TLS 1.3 + sovereign GitLab storage", null, PspfLevels.Official),
            new(privRepoId, sourceId, ConnectorTypes.GitLabRepo, "gitlab.sovereign-agency.gov.au/secops/irap-controls", $"{baseUrl}/secops/irap-controls", "gitlab-project", true, false, true, new() { ["visibility"] = "private", ["branch"] = "main" }, [privGrant], region, "TLS 1.3 + sovereign GitLab storage", null, PspfLevels.OfficialSensitive),
        };

        var tfvarsAssetId = $"gitlab:{sourceId}:p101:file:scripts/seed-staging.tfvars";
        var snippetAssetId = $"gitlab:{sourceId}:p101:snippet:42";
        var issueAssetId = $"gitlab:{sourceId}:p202:issue:118";
        var readmeAssetId = $"gitlab:{sourceId}:p303:file:README.md";

        var assets = new List<DiscoveredAsset>
        {
            new(
                tfvarsAssetId,
                $"{baseUrl}/agency-public/citizen-portal-docs/-/blob/main/scripts/seed-staging.tfvars",
                sourceId,
                ConnectorTypes.GitLabRepo,
                pubRepoId,
                "gitlab.sovereign-agency.gov.au/agency-public/citizen-portal-docs",
                "seed-staging.tfvars",
                "agency-public/citizen-portal-docs/scripts/seed-staging.tfvars",
                "text/plain",
                FixturePayloads.Utf8(FixtureContentMap["gitlab:public:tfvars"]).Length,
                now.AddDays(-6).ToString("O"),
                [pubGrant with { TargetResourceId = tfvarsAssetId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "gitlab:public:tfvars", ["assetKind"] = "blob" }),
            new(
                snippetAssetId,
                $"{baseUrl}/agency-public/citizen-portal-docs/-/snippets/42",
                sourceId,
                ConnectorTypes.GitLabRepo,
                pubRepoId,
                "gitlab.sovereign-agency.gov.au/agency-public/citizen-portal-docs",
                "snippet-42-debug.md",
                "agency-public/citizen-portal-docs/snippets/snippet-42-debug.md",
                "text/markdown",
                FixturePayloads.Utf8(FixtureContentMap["gitlab:public:snippet"]).Length,
                now.AddDays(-195).ToString("O"),
                [pubGrant with { TargetResourceId = snippetAssetId }],
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "gitlab:public:snippet", ["assetKind"] = "snippet" }),
            new(
                issueAssetId,
                $"{baseUrl}/platform/claims-api/-/issues/118",
                sourceId,
                ConnectorTypes.GitLabRepo,
                intRepoId,
                "gitlab.sovereign-agency.gov.au/platform/claims-api",
                "issue-118-incident-dump.md",
                "platform/claims-api/issues/issue-118-incident-dump.md",
                "text/markdown",
                FixturePayloads.Utf8(FixtureContentMap["gitlab:internal:issue"]).Length,
                now.AddDays(-14).ToString("O"),
                [intGrant with { TargetResourceId = issueAssetId }],
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "gitlab:internal:issue", ["assetKind"] = "issue" }),
            new(
                readmeAssetId,
                $"{baseUrl}/secops/irap-controls/-/blob/main/README.md",
                sourceId,
                ConnectorTypes.GitLabRepo,
                privRepoId,
                "gitlab.sovereign-agency.gov.au/secops/irap-controls",
                "README.md",
                "secops/irap-controls/README.md",
                "text/markdown",
                FixturePayloads.Utf8(FixtureContentMap["gitlab:private:readme"]).Length,
                now.AddDays(-2).ToString("O"),
                [privGrant with { TargetResourceId = readmeAssetId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "gitlab:private:readme", ["assetKind"] = "blob" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GitLabRepo,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, internalUsers, secOpsGroup],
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

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.TryAddWithoutValidation("Accept", "application/json");
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.TryAddWithoutValidation("PRIVATE-TOKEN", token);
        }

        return req;
    }

    private static (string? Token, string IdentityLabel) ResolveToken(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar);
            if (!string.IsNullOrWhiteSpace(token))
            {
                return (token.Trim(), $"gitlab-pat:{settings.DelegatedTokenEnvVar}");
            }
        }

        return (null, "anonymous-gitlab");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
