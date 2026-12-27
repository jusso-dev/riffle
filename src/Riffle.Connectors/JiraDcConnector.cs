using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Atlassian Jira Data Center / Server REST API v2 connector
/// (GET /rest/api/2/project, /rest/api/2/search scanning issue descriptions and comment threads).
/// Zero write verbs are ever issued, credentials are read only from environment variables
/// (PAT Bearer or Basic auth), SSRF link-local metadata endpoints are blocked, Issue Security
/// Levels narrow access grants accurately, and deterministic Australian Jira fixtures work offline.
/// </summary>
public sealed class JiraDcConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.JiraDc;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["jira:helpdesk:401"] =
            "# HELPDESK-401: Portal Login Verification Failed\n\n" +
            "## Description\nCitizen unable to complete identity match on web portal.\n\n" +
            "## Comment 1 (support-intake)\nCustomer emailed details for manual lookup: " +
            "TFN 865 414 088, Medicare 2123 45670 1, NSW Driver Licence 12345678.\n",
        ["jira:finops:119"] =
            "# FINOPS-119: Quarterly Payroll Batch Re-Run\n\n" +
            "OFFICIAL: Sensitive\n\n" +
            "## Description\nUpdated reconciliation transfer details: BSB 062-000 Account 10482931.\n\n" +
            "## Comment 1 (ops-engineer)\nTemporary DB string used for replay: " +
            "postgresql://finops_ro:S3cur3J1raPass99!@pg-canberra.internal:5432/finops\n",
        ["jira:secops:22"] =
            "# SECOPS-22: Monthly ASD ISM Patching Sign-Off\n\n" +
            "OFFICIAL\n\n" +
            "## Description\nAll production nodes patched within the Essential Eight 48-hour SLA.\n",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Jira", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "rest/api/2/project"), signIn), identity, NoSignIn: signIn is null);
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
                FixtureContentMap.TryGetValue(key, out var md))
            {
                var bytes = FixturePayloads.Utf8(md);
                return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
            }

            return [];
        }

        if (asset.Metadata is not null && asset.Metadata.TryGetValue("downloadUrl", out var downloadUrl))
        {
            var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
            using var client = context.CreateHttpClient();
            using var file = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(PagedApi.OnThisServer(baseUri, new Uri(downloadUrl)), authHeader), cancellationToken: cancellationToken);
            file.EnsureSuccessStatusCode();
            return await HttpContentReader.ReadUpToAsync(file.Content, maxBytes, cancellationToken);
        }

        if (asset.Metadata is not null && asset.Metadata.TryGetValue("inlineBody", out var inlineBody))
        {
            var bytes = Encoding.UTF8.GetBytes(inlineBody);
            return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
        }

        return [];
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
        var unauthenticated = authHeader is null;

        var projectFilter = settings.IncludeSites is { Count: > 0 }
            ? new HashSet<string>(settings.IncludeSites.Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();
        const string Kinds = "issues and attachments";

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        await foreach (var project in api.ListAsync(new Uri(baseUri, "rest/api/2/project"), PagedApi.Array, NextPage.None, cancellationToken, required: true))
        {
            if (project.Text("key") is not { Length: > 0 } projectKey || projectFilter?.Contains(projectKey) == false) continue;
            var repoId = $"jira:{context.Source.Id}:project:{projectKey}";
            var repoName = $"{baseUri.Host}/projects/{projectKey}";
            var projectAccess = await ReadProjectAccessAsync(projectKey, repoId);
            var isOpen = projectAccess.Any(static g => g.Anonymous);
            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.JiraDc,
                Name: repoName,
                Location: new Uri(baseUri, $"projects/{Uri.EscapeDataString(projectKey)}/issues").ToString(),
                Kind: "jira-project",
                Encrypted: encrypted,
                PublicAccessEnabled: isOpen,
                Managed: true,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["projectKey"] = projectKey },
                Grants: [],
                Region: settings.Region ?? "sovereign-onprem",
                EncryptionDetails: encrypted ? "HTTPS TLS in transit" : "Plaintext HTTP endpoint (unencrypted)",
                PublicAccessReason: isOpen ? $"Jira project '{projectKey}' allows anonymous unauthenticated reads" : null));

            var jql = Uri.EscapeDataString($"project = \"{projectKey}\" ORDER BY key ASC");
            var search = new Uri(baseUri, $"rest/api/2/search?jql={jql}&maxResults=100&fields=summary,description,comment,updated,security,attachment");
            var next = NextPage.Offset("startAt", static root => root.Whole("total"));
            await foreach (var issue in api.ListAsync(search, PagedApi.In("issues"), next, cancellationToken))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                if (issue.Text("key") is not { Length: > 0 } issueKey || issue.Object("fields") is not { } fields) continue;

                var body = new StringBuilder($"# {issueKey}: {fields.Text("summary")}\n\n{fields.Text("description")}\n\n");
                foreach (var comment in fields.Object("comment")?.Array("comments") ?? [])
                {
                    body.Append("## Comment (").Append(comment.Object("author")?.Text("name") ?? "user").Append(")\n").Append(comment.Text("body")).Append("\n\n");
                }

                // A security level replaces the project's access. Jira does not say here who is in it.
                var access = fields.Object("security")?.Text("name") is { Length: > 0 } level
                    ? [Grant(new PrincipalRecord($"principal:jira:security-level:{level}", $"People in the security level {level}", "group"), "issue-security-level", repoId)]
                    : projectAccess;
                var text = body.ToString();
                assets.Add(Asset(
                    $"jira:{context.Source.Id}:issue:{issueKey}", $"browse/{Uri.EscapeDataString(issueKey)}", $"{issueKey}.md", "text/markdown", Encoding.UTF8.GetByteCount(text),
                    fields.Text("updated"), access, new(StringComparer.Ordinal) { ["projectKey"] = projectKey, ["issueKey"] = issueKey, ["inlineBody"] = text }));

                foreach (var file in fields.Array("attachment"))
                {
                    if (api.IsFull(assets.Count, Kinds)) break;
                    if (file.Text("id") is not { } id || file.Text("filename") is not { Length: > 0 } name || file.Text("content") is not { } content) continue;
                    assets.Add(Asset(
                        $"jira:{context.Source.Id}:attachment:{id}", $"browse/{Uri.EscapeDataString(issueKey)}", name, file.Text("mimeType") ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(name)),
                        file.Whole("size") ?? 0,
                        file.Text("created"), access, new(StringComparer.Ordinal) { ["projectKey"] = projectKey, ["issueKey"] = issueKey, ["downloadUrl"] = content }));
                }
            }

            if (api.IsFull(assets.Count, Kinds)) break;

            DiscoveredAsset Asset(string id, string webPath, string name, string mimeType, long size, string? modified, List<AccessGrant> access, Dictionary<string, string> metadata) => new(
                Id: id,
                CanonicalUri: new Uri(baseUri, webPath).ToString(),
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.JiraDc,
                RepositoryId: repoId,
                RepositoryName: repoName,
                Name: name,
                Path: metadata.ContainsKey("downloadUrl") ? $"{projectKey}/{metadata["issueKey"]}/{name}" : $"{projectKey}/{name}",
                MimeType: mimeType,
                SizeBytes: size,
                LastModifiedAt: modified ?? string.Empty,
                Grants: access,
                Encrypted: encrypted,
                Metadata: metadata);
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.JiraDc,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);

        async Task<List<AccessGrant>> ReadProjectAccessAsync(string projectKey, string repoId)
        {
            var anyone = new PrincipalRecord("principal:jira:anonymous", "Anyone, without signing in", "anonymous-link", External: true, BroadScope: true);
            if (unauthenticated) return [Grant(anyone, "anonymous-link", repoId)];

            var project = $"rest/api/2/project/{Uri.EscapeDataString(projectKey)}";
            var scheme = await api.GetAsync(new Uri(baseUri, $"{project}/permissionscheme?expand=permissions,user,group,projectRole"), cancellationToken, CoverageScopes.Identity);
            if (scheme is null)
            {
                api.Missed(CoverageScopes.Identity, "Jira did not say who can open every project, so people with access are missing. Riffle's account needs to administer the projects for that");
                return [];
            }

            var grants = new List<AccessGrant>();
            foreach (var permission in scheme.Value.Array("permissions"))
            {
                if (permission.Text("permission") != "BROWSE_PROJECTS" || permission.Object("holder") is not { } holder) continue;
                switch (holder.Text("type"))
                {
                    case "anyone":
                        grants.Add(Grant(anyone, "anonymous-link", repoId));
                        break;
                    case "applicationRole":
                        grants.Add(Grant(new PrincipalRecord("principal:jira:everyone", "Everyone who can sign in to Jira", "group", BroadScope: true), "jira-permission", repoId));
                        break;
                    case "group" when (holder.Object("group")?.Text("name") ?? holder.Text("parameter")) is { } name:
                        grants.Add(Grant(Group(name), "jira-permission", repoId));
                        break;
                    case "user" when (holder.Object("user")?.Text("name") ?? holder.Text("parameter")) is { } name:
                        grants.Add(Grant(new PrincipalRecord($"principal:jira:user:{name}", holder.Object("user")?.Text("displayName") ?? name, "user", holder.Object("user")?.Text("emailAddress")), "jira-permission", repoId));
                        break;
                    case "projectRole" when holder.Text("parameter") is { } roleId:
                        var role = await api.GetAsync(new Uri(baseUri, $"{project}/role/{Uri.EscapeDataString(roleId)}"), cancellationToken, CoverageScopes.Identity);
                        foreach (var actor in role?.Array("actors") ?? [])
                        {
                            if (actor.Text("name") is not { } name) continue;
                            var who = actor.Text("type") == "atlassian-group-role-actor" ? Group(name) : new PrincipalRecord($"principal:jira:user:{name}", actor.Text("displayName") ?? name, "user");
                            grants.Add(Grant(who, "jira-project-role", repoId));
                        }

                        break;
                }
            }

            return grants.DistinctBy(static g => g.PrincipalId).ToList();
        }

        PrincipalRecord Group(string name) => new($"principal:jira:group:{name}", name, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name));

        AccessGrant Grant(PrincipalRecord who, string mechanism, string target)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant(
                $"grant:{target}:{mechanism}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} can read the project's issues",
                External: who.External, Anonymous: who.Type == "anonymous-link", LinkScope: who.Type == "anonymous-link" ? "anonymous" : null);
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var baseUrl = "https://jira.sovereign-agency.gov.au";
        var helpRepoId = $"jira:{sourceId}:project:HELPDESK";
        var finRepoId = $"jira:{sourceId}:project:FINOPS";
        var secRepoId = $"jira:{sourceId}:project:SECOPS";

        var anonPrincipal = new PrincipalRecord("principal:jira:anonymous", "Anonymous Jira Browse Projects Access", "anonymous-link", External: true, BroadScope: true);
        var allUsers = new PrincipalRecord("principal:jira:jira-software-users", "jira-software-users (All Agency Staff)", "group", MemberCount: 450, BroadScope: true);
        var secGroup = new PrincipalRecord("principal:jira:security-level:secops-cleared", "Jira Security Level: SecOps-Cleared-Only", "group", MemberCount: 10, BroadScope: false);

        var helpGrant = new AccessGrant($"grant:{helpRepoId}:anon", anonPrincipal.Id, anonPrincipal.DisplayName, anonPrincipal.Type, "read", "anonymous-link", helpRepoId, "Jira project HELPDESK grants Browse Projects to Anyone (anonymous read)", External: true, Anonymous: true, LinkScope: "anonymous");
        var finGrant = new AccessGrant($"grant:{finRepoId}:users", allUsers.Id, allUsers.DisplayName, allUsers.Type, "read", "group-acl", finRepoId, "Jira project FINOPS readable by all 450 agency staff (jira-software-users)");
        var secGrant = new AccessGrant($"grant:{secRepoId}:sec", secGroup.Id, secGroup.DisplayName, secGroup.Type, "read", "issue-security-level", secRepoId, "Jira project SECOPS restricted via Issue Security Level SecOps-Cleared-Only");

        var repos = new List<RepositoryRecord>
        {
            new(helpRepoId, sourceId, ConnectorTypes.JiraDc, "jira.sovereign-agency.gov.au/projects/HELPDESK", $"{baseUrl}/projects/HELPDESK/issues", "jira-project", true, true, true, new() { ["projectKey"] = "HELPDESK" }, [helpGrant], region, "TLS 1.3 + sovereign DB encryption", "Browse Projects permission granted to Anyone on HELPDESK", PspfLevels.Official),
            new(finRepoId, sourceId, ConnectorTypes.JiraDc, "jira.sovereign-agency.gov.au/projects/FINOPS", $"{baseUrl}/projects/FINOPS/issues", "jira-project", true, false, true, new() { ["projectKey"] = "FINOPS" }, [finGrant], region, "TLS 1.3 + sovereign DB encryption", null, PspfLevels.Official),
            new(secRepoId, sourceId, ConnectorTypes.JiraDc, "jira.sovereign-agency.gov.au/projects/SECOPS", $"{baseUrl}/projects/SECOPS/issues", "jira-project", true, false, true, new() { ["projectKey"] = "SECOPS" }, [secGrant], region, "TLS 1.3 + sovereign DB encryption", null, PspfLevels.OfficialSensitive),
        };

        var helpId = $"jira:{sourceId}:issue:HELPDESK-401";
        var finId = $"jira:{sourceId}:issue:FINOPS-119";
        var secId = $"jira:{sourceId}:issue:SECOPS-22";

        var assets = new List<DiscoveredAsset>
        {
            new(helpId, $"{baseUrl}/browse/HELPDESK-401", sourceId, ConnectorTypes.JiraDc, helpRepoId, repos[0].Name, "HELPDESK-401.md", "HELPDESK/HELPDESK-401.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["jira:helpdesk:401"]).Length, now.AddDays(-4).ToString("O"), [helpGrant with { TargetResourceId = helpId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "jira:helpdesk:401" }),
            new(finId, $"{baseUrl}/browse/FINOPS-119", sourceId, ConnectorTypes.JiraDc, finRepoId, repos[1].Name, "FINOPS-119.md", "FINOPS/FINOPS-119.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["jira:finops:119"]).Length, now.AddDays(-195).ToString("O"), [finGrant with { TargetResourceId = finId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "jira:finops:119" }),
            new(secId, $"{baseUrl}/browse/SECOPS-22", sourceId, ConnectorTypes.JiraDc, secRepoId, repos[2].Name, "SECOPS-22.md", "SECOPS/SECOPS-22.md", "text/markdown", FixturePayloads.Utf8(FixtureContentMap["jira:secops:22"]).Length, now.AddDays(-2).ToString("O"), [secGrant with { TargetResourceId = secId }], DeclaredLabel: PspfLevels.Official, Encrypted: true, Metadata: new() { ["fixtureKey"] = "jira:secops:22" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.JiraDc,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, allUsers, secGroup],
            Repositories: repos,
            Assets: assets,
            Warnings: []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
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
                return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"jira-pat:{settings.DelegatedTokenEnvVar}");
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
            return (new AuthenticationHeaderValue("Basic", encoded), $"jira-user:{username.Trim()}");
        }

        return (null, "anonymous-jira");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
