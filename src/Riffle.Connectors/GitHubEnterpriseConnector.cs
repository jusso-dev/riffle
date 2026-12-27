using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only GitHub Enterprise Server (GHES) / GitHub REST API v3 connector
/// (GET /user/repos, /repos/{owner}/{repo}/git/trees, /contents, /issues).
/// Zero write verbs are ever issued, credentials are read only from environment variables
/// (PAT Bearer token), SSRF link-local metadata endpoints are blocked, and deterministic
/// Australian GHES fixtures work offline out of the box.
/// </summary>
public sealed class GitHubEnterpriseConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GitHubEnterprise;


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
        ["ghes:public:env"] =
            "# OFFICIAL: Sensitive - Citizen API Example Config\n" +
            "SAMPLE_TFN=865 414 088\n" +
            "GITHUB_AUTOMATION_TOKEN=ghp_1234567890abcdef1234567890abcdef1234\n",
        ["ghes:public:issue"] =
            "# Issue #84: Bulk Export Failure in Staging\n\n" +
            "Attached failing row from citizen batch:\n" +
            "Medicare Number: 2123 45670 1 | NDIS Participant: 430 829 145\n",
        ["ghes:internal:bicep"] =
            "// OFFICIAL: Sensitive\n" +
            "param adminConnStr = 'Server=sql-sydney.internal;Database=Claims;User Id=svc_claims;Password=S3cur3Gh3sP4ss99!;'\n",
        ["ghes:private:readme"] =
            "# OFFICIAL - Sovereign Security Policies\n\n" +
            "Non-sensitive agency governance templates maintained by the SecOps team.\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "GitHub", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "user/repos?per_page=1"), signIn), identity, NoSignIn: signIn is null);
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
        if (!asset.Metadata.TryGetValue("fullName", out var fullName) ||
            !asset.Metadata.TryGetValue("filePath", out var filePath))
        {
            return [];
        }

        var branch = asset.Metadata.TryGetValue("branch", out var b) && !string.IsNullOrWhiteSpace(b) ? b : "main";
        var encodedSegments = string.Join('/', filePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.EscapeDataString));
        var url = new Uri(baseUri, $"repos/{fullName}/contents/{encodedSegments}?ref={Uri.EscapeDataString(branch)}");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () => CreateGetRequest(url, authHeader, rawContent: true),
            cancellationToken: cancellationToken);

        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"GitHub Enterprise raw fetch returned HTTP {(int)resp.StatusCode} for '{asset.Path}'.");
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

        var repoFilter = settings.IncludeSites is { Count: > 0 }
            ? new HashSet<string>(settings.IncludeSites.Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var reposUrl = new Uri(baseUri, "user/repos?per_page=100&sort=full_name");
        await foreach (var repoEl in api.ListAsync(reposUrl, PagedApi.Array, NextPage.Link, cancellationToken, required: true))
        {
            var fullName = repoEl.TryGetProperty("full_name", out var fnEl) ? fnEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(fullName)) continue;
            if (repoFilter is not null && !repoFilter.Contains(fullName)) continue;

            var isPrivate = repoEl.TryGetProperty("private", out var prEl) && prEl.ValueKind == JsonValueKind.True;
            var visibility = repoEl.TryGetProperty("visibility", out var visEl) && !string.IsNullOrWhiteSpace(visEl.GetString())
                ? visEl.GetString()!
                : (isPrivate ? "private" : "public");
            var isPublic = visibility.Equals("public", StringComparison.OrdinalIgnoreCase) || (!isPrivate && !visibility.Equals("internal", StringComparison.OrdinalIgnoreCase));
            var isInternal = visibility.Equals("internal", StringComparison.OrdinalIgnoreCase);

            // An enterprise server is often set so that even public repositories need a sign-in.
            if (isPublic && !await api.AnyoneCanReadAsync(new Uri(baseUri, $"repos/{fullName}"), cancellationToken)) (isPublic, isInternal) = (false, true);

            var branch = !string.IsNullOrWhiteSpace(settings.Branch)
                ? settings.Branch.Trim()
                : (repoEl.TryGetProperty("default_branch", out var brEl) && !string.IsNullOrWhiteSpace(brEl.GetString())
                    ? brEl.GetString()!
                    : "main");
            var htmlUrl = repoEl.TryGetProperty("html_url", out var huEl) && !string.IsNullOrWhiteSpace(huEl.GetString())
                ? huEl.GetString()!
                : $"https://{baseUri.Host}/{fullName}";
            var updatedAt = repoEl.TryGetProperty("updated_at", out var upEl) && !string.IsNullOrWhiteSpace(upEl.GetString())
                ? upEl.GetString()!
                : DateTimeOffset.UtcNow.ToString("O");

            var repoId = $"ghes:{context.Source.Id}:repo:{fullName}";
            var repoName = $"{baseUri.Host}/{fullName}";
            var repoGrants = new List<AccessGrant>();

            if (isPublic)
            {
                var anonId = "principal:ghes:anonymous";
                principals.TryAdd(anonId, new PrincipalRecord(anonId, "Anonymous Public GitHub Repository Access", "anonymous-link", External: true, BroadScope: true));
                repoGrants.Add(new AccessGrant(
                    Id: $"grant:{repoId}:anon",
                    PrincipalId: anonId,
                    PrincipalName: principals[anonId].DisplayName,
                    PrincipalType: "anonymous-link",
                    Permission: "read",
                    Mechanism: "anonymous-link",
                    TargetResourceId: repoId,
                    Summary: $"GitHub Enterprise repository '{fullName}' has public visibility (unauthenticated read)",
                    External: true,
                    Anonymous: true,
                    LinkScope: "anonymous"));
            }
            else if (isInternal)
            {
                var entId = "principal:ghes:enterprise-all-members";
                principals.TryAdd(entId, new PrincipalRecord(entId, "Everyone who can sign in to GitHub", "group", BroadScope: true));
                repoGrants.Add(new AccessGrant(
                    Id: $"grant:{repoId}:internal",
                    PrincipalId: entId,
                    PrincipalName: principals[entId].DisplayName,
                    PrincipalType: "group",
                    Permission: "read",
                    Mechanism: "group-acl",
                    TargetResourceId: repoId,
                    Summary: $"Everyone who can sign in can read {fullName}"));
            }
            else
            {
                var teamId = $"principal:ghes:team:{fullName}";
                var people = await ListCollaboratorsAsync(api, baseUri, fullName, principals, cancellationToken);
                principals.TryAdd(teamId, new PrincipalRecord(teamId, $"People with access to {fullName}", "group", MemberIds: people, MemberCount: people?.Count));
                repoGrants.Add(new AccessGrant(
                    Id: $"grant:{repoId}:team",
                    PrincipalId: teamId,
                    PrincipalName: principals[teamId].DisplayName,
                    PrincipalType: "group",
                    Permission: "read",
                    Mechanism: "rbac-role",
                    TargetResourceId: repoId,
                    Summary: $"Private GitHub Enterprise repository '{fullName}', open to the people added to it"));
            }

            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GitHubEnterprise,
                Name: repoName,
                Location: htmlUrl,
                Kind: "github-repo",
                Encrypted: encrypted,
                PublicAccessEnabled: isPublic,
                Managed: true,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["fullName"] = fullName,
                    ["visibility"] = visibility,
                    ["branch"] = branch,
                },
                Grants: repoGrants,
                Region: settings.Region ?? "sovereign-onprem",
                EncryptionDetails: encrypted ? "HTTPS TLS in transit" : "Plaintext HTTP endpoint (unencrypted)",
                PublicAccessReason: isPublic ? $"GitHub Enterprise repository '{fullName}' visibility is public" : null));

            await DiscoverRepoTreeAsync(api, baseUri, context.Source.Id, repoId, repoName, htmlUrl, fullName, branch, encrypted, updatedAt, repoGrants, assets, cancellationToken);
            await DiscoverRepoIssuesAsync(api, baseUri, context.Source.Id, repoId, repoName, htmlUrl, fullName, encrypted, repoGrants, assets, cancellationToken);
            if (api.IsFull(assets.Count, "files and issues")) break;
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GitHubEnterprise,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }

    /// <summary>Names the people who can open a private repository, or null if GitHub will not say.</summary>
    private static async Task<List<string>?> ListCollaboratorsAsync(
        PagedApi api, Uri baseUri, string fullName, Dictionary<string, PrincipalRecord> principals, CancellationToken cancellationToken)
    {
        var people = new List<string>();
        var url = new Uri(baseUri, $"repos/{fullName}/collaborators?affiliation=all&per_page=100");
        await foreach (var person in api.ListAsync(url, PagedApi.Array, NextPage.Link, cancellationToken, CoverageScopes.Identity))
        {
            if (person.Text("login") is not { } login) continue;
            var id = $"principal:ghes:user:{login}";
            principals.TryAdd(id, new PrincipalRecord(id, login, "user"));
            people.Add(id);
        }

        return people.Count > 0 ? people : null;
    }

    private static async Task DiscoverRepoTreeAsync(
        PagedApi api,
        Uri baseUri,
        string sourceId,
        string repoId,
        string repoName,
        string htmlUrl,
        string fullName,
        string branch,
        bool encrypted,
        string updatedAt,
        List<AccessGrant> repoGrants,
        List<DiscoveredAsset> assets,
        CancellationToken cancellationToken)
    {
        var treeUrl = new Uri(baseUri, $"repos/{fullName}/git/trees/{Uri.EscapeDataString(branch)}?recursive=1");
        // GitHub answers 409 for a repository with no commits.
        if (await api.GetAsync(treeUrl, cancellationToken, empty: HttpStatusCode.Conflict) is not { } tree) return;
        if (tree.Flag("truncated") == true) api.Missed(CoverageScopes.Inventory, $"{fullName} has more files than GitHub lists at once, so some were not checked");

        foreach (var item in tree.Array("tree"))
        {
            if (api.IsFull(assets.Count, "files and issues")) break;
            var type = item.TryGetProperty("type", out var tEl) ? tEl.GetString() : null;
            if (!string.Equals(type, "blob", StringComparison.OrdinalIgnoreCase)) continue;

            var filePath = item.TryGetProperty("path", out var pEl) ? pEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(filePath) || ShouldSkipPath(filePath)) continue;

            var size = item.TryGetProperty("size", out var sEl) && sEl.ValueKind == JsonValueKind.Number ? sEl.GetInt64() : 0;
            var fileName = Path.GetFileName(filePath);
            var assetId = $"ghes:{sourceId}:{fullName}:file:{filePath}";
            var grants = repoGrants.Select(g => g with { TargetResourceId = assetId }).ToList();

            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: $"{htmlUrl.TrimEnd('/')}/blob/{Uri.EscapeDataString(branch)}/{filePath}",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GitHubEnterprise,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: fileName,
                Path: $"{fullName}/{filePath}",
                MimeType: LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)),
                SizeBytes: size,
                LastModifiedAt: updatedAt,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["fullName"] = fullName,
                    ["filePath"] = filePath,
                    ["branch"] = branch,
                }));
        }
    }

    private static async Task DiscoverRepoIssuesAsync(
        PagedApi api,
        Uri baseUri,
        string sourceId,
        string repoId,
        string repoName,
        string htmlUrl,
        string fullName,
        bool encrypted,
        List<AccessGrant> repoGrants,
        List<DiscoveredAsset> assets,
        CancellationToken cancellationToken)
    {
        // GitHub lists pull requests here as well.
        var issuesUrl = new Uri(baseUri, $"repos/{fullName}/issues?state=all&per_page=100&sort=created&direction=asc");
        await foreach (var issue in api.ListAsync(issuesUrl, PagedApi.Array, NextPage.Link, cancellationToken))
        {
            if (api.IsFull(assets.Count, "files and issues")) break;
            var number = issue.TryGetProperty("number", out var nEl) ? nEl.ToString() : null;
            if (string.IsNullOrWhiteSpace(number)) continue;

            var title = issue.TryGetProperty("title", out var tEl) ? tEl.GetString() ?? $"Issue #{number}" : $"Issue #{number}";
            var body = issue.TryGetProperty("body", out var bEl) && bEl.ValueKind == JsonValueKind.String ? bEl.GetString() ?? string.Empty : string.Empty;
            var updated = issue.TryGetProperty("updated_at", out var uEl) && !string.IsNullOrWhiteSpace(uEl.GetString())
                ? uEl.GetString()!
                : DateTimeOffset.UtcNow.ToString("O");
            var issueUrl = issue.TryGetProperty("html_url", out var hEl) && !string.IsNullOrWhiteSpace(hEl.GetString())
                ? hEl.GetString()!
                : $"{htmlUrl.TrimEnd('/')}/issues/{number}";

            var markdown = $"# Issue #{number}: {title}\n\n{body}\n";
            var assetId = $"ghes:{sourceId}:{fullName}:issue:{number}";
            var grants = repoGrants.Select(g => g with { TargetResourceId = assetId }).ToList();
            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: issueUrl,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GitHubEnterprise,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: $"issue-{number}.md",
                Path: $"{fullName}/issues/issue-{number}.md",
                MimeType: "text/markdown",
                SizeBytes: Encoding.UTF8.GetByteCount(markdown),
                LastModifiedAt: updated,
                Grants: grants,
                Encrypted: encrypted,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["fullName"] = fullName,
                    ["inlineBody"] = markdown,
                }));
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var baseUrl = "https://github.sovereign-agency.gov.au";
        var pubRepoId = $"ghes:{sourceId}:repo:au-agency/public-api-samples";
        var intRepoId = $"ghes:{sourceId}:repo:au-agency/claims-internal";
        var privRepoId = $"ghes:{sourceId}:repo:au-agency/secops-policies";

        var anonPrincipal = new PrincipalRecord("principal:ghes:anonymous", "Anonymous Public GitHub Repository Access", "anonymous-link", External: true, BroadScope: true);
        var entUsers = new PrincipalRecord("principal:ghes:enterprise-all-members", "All GitHub Enterprise Members (Internal Visibility)", "group", MemberCount: 460, BroadScope: true);
        var secGroup = new PrincipalRecord("principal:ghes:team:secops-policies", "SecOps Governance Maintainers", "group", MemberCount: 8, BroadScope: false);

        var pubGrant = new AccessGrant($"grant:{pubRepoId}:anon", anonPrincipal.Id, anonPrincipal.DisplayName, anonPrincipal.Type, "read", "anonymous-link", pubRepoId, "GitHub Enterprise repo 'au-agency/public-api-samples' has public visibility", External: true, Anonymous: true, LinkScope: "anonymous");
        var intGrant = new AccessGrant($"grant:{intRepoId}:internal", entUsers.Id, entUsers.DisplayName, entUsers.Type, "read", "group-acl", intRepoId, "GitHub Enterprise repo 'au-agency/claims-internal' has internal visibility readable by all 460 enterprise members");
        var privGrant = new AccessGrant($"grant:{privRepoId}:secops", secGroup.Id, secGroup.DisplayName, secGroup.Type, "read", "rbac-role", privRepoId, "Private GitHub Enterprise repo 'au-agency/secops-policies' restricted to 8 SecOps maintainers");

        var repos = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.GitHubEnterprise, "github.sovereign-agency.gov.au/au-agency/public-api-samples", $"{baseUrl}/au-agency/public-api-samples", "github-repo", true, true, true, new() { ["visibility"] = "public", ["branch"] = "main" }, [pubGrant], region, "TLS 1.3 + sovereign GHES appliance", "Public visibility enabled on au-agency/public-api-samples", PspfLevels.Official),
            new(intRepoId, sourceId, ConnectorTypes.GitHubEnterprise, "github.sovereign-agency.gov.au/au-agency/claims-internal", $"{baseUrl}/au-agency/claims-internal", "github-repo", true, false, true, new() { ["visibility"] = "internal", ["branch"] = "main" }, [intGrant], region, "TLS 1.3 + sovereign GHES appliance", null, PspfLevels.Official),
            new(privRepoId, sourceId, ConnectorTypes.GitHubEnterprise, "github.sovereign-agency.gov.au/au-agency/secops-policies", $"{baseUrl}/au-agency/secops-policies", "github-repo", true, false, true, new() { ["visibility"] = "private", ["branch"] = "main" }, [privGrant], region, "TLS 1.3 + sovereign GHES appliance", null, PspfLevels.OfficialSensitive),
        };

        var envId = $"ghes:{sourceId}:au-agency/public-api-samples:file:.env.staging";
        var issueId = $"ghes:{sourceId}:au-agency/public-api-samples:issue:84";
        var bicepId = $"ghes:{sourceId}:au-agency/claims-internal:file:infra/prod.bicepparam";
        var readmeId = $"ghes:{sourceId}:au-agency/secops-policies:file:README.md";

        var assets = new List<DiscoveredAsset>
        {
            new(envId, $"{baseUrl}/au-agency/public-api-samples/blob/main/.env.staging", sourceId, ConnectorTypes.GitHubEnterprise, pubRepoId, repos[0].Name, ".env.staging", "au-agency/public-api-samples/.env.staging", "text/plain", FixturePayloads.Utf8(FixtureContentMap["ghes:public:env"]).Length, now.AddDays(-5).ToString("O"), [pubGrant with { TargetResourceId = envId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "ghes:public:env" }),
            new(issueId, $"{baseUrl}/au-agency/public-api-samples/issues/84", sourceId, ConnectorTypes.GitHubEnterprise, pubRepoId, repos[0].Name, "issue-84.md", "au-agency/public-api-samples/issues/issue-84.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["ghes:public:issue"]).Length, now.AddDays(-11).ToString("O"), [pubGrant with { TargetResourceId = issueId }], Encrypted: true, Metadata: new() { ["fixtureKey"] = "ghes:public:issue" }),
            new(bicepId, $"{baseUrl}/au-agency/claims-internal/blob/main/infra/prod.bicepparam", sourceId, ConnectorTypes.GitHubEnterprise, intRepoId, repos[1].Name, "prod.bicepparam", "au-agency/claims-internal/infra/prod.bicepparam", "text/plain", FixturePayloads.Utf8(FixtureContentMap["ghes:internal:bicep"]).Length, now.AddDays(-205).ToString("O"), [intGrant with { TargetResourceId = bicepId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "ghes:internal:bicep" }),
            new(readmeId, $"{baseUrl}/au-agency/secops-policies/blob/main/README.md", sourceId, ConnectorTypes.GitHubEnterprise, privRepoId, repos[2].Name, "README.md", "au-agency/secops-policies/README.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["ghes:private:readme"]).Length, now.AddDays(-2).ToString("O"), [privGrant with { TargetResourceId = readmeId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "ghes:private:readme" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GitHubEnterprise,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, entUsers, secGroup],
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

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth, bool rawContent = false)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(rawContent ? "application/vnd.github.raw+json" : "application/vnd.github+json"));
        req.Headers.TryAddWithoutValidation("User-Agent", "Riffle-DSPM-Scanner/1.0");
        req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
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
                return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"ghes-pat:{settings.DelegatedTokenEnvVar}");
            }
        }

        return (null, "anonymous-github");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
