using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Atlassian Confluence Data Center / Server REST API connector
/// (GET /rest/api/space, /rest/api/content, /child/attachment).
/// Zero write verbs are ever issued, credentials are read only from environment variables
/// (PAT Bearer or Basic auth), SSRF link-local metadata endpoints are blocked, and
/// made-up Australian agency Confluence fixtures work offline out of the box.
/// </summary>
public sealed class ConfluenceDcConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.ConfluenceDc;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["conf:public:payroll-faq"] =
            "<html><body><h1>OFFICIAL: Sensitive - Payroll Migration FAQ</h1>" +
            "<p>Accidental draft snippet left in public Confluence space:</p>" +
            "<table><tr><th>Employee</th><th>TFN</th><th>BSB</th><th>Account</th></tr>" +
            "<tr><td>Morgan Ellis</td><td>865 414 088</td><td>062-000</td><td>10482931</td></tr></table>" +
            "<p>Legacy deployment key: AKIA" + "7Q8W9E2R4T6Y8U1I</p></body></html>",
        ["conf:eng:db-runbook"] =
            "<html><body><h1>Engineering Database Failover Runbook</h1>" +
            "<p>Production connection string: jdbc:sqlserver://sql-canberra.internal:1433;databaseName=citizens;user=svc_ro;password=S3cur3W1kiP4ss99!;</p>" +
            "<p>Atlassian Automation PAT: ATAT" + "T3xFfGF0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghij</p></body></html>",
        ["conf:secops:charter"] =
            "<html><body><h1>OFFICIAL - Cyber Governance Charter</h1>" +
            "<p>All agency wikis must limit access to people who need to know, and avoid storing personal identifiers in shared spaces.</p></body></html>",
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Confluence", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "rest/api/space?limit=1"), signIn), identity, NoSignIn: signIn is null);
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
                FixtureContentMap.TryGetValue(key, out var html))
            {
                var bytes = FixturePayloads.Utf8(html);
                return bytes.Length <= maxBytes ? bytes : bytes[..maxBytes];
            }

            return [];
        }

        var baseUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        if (asset.Metadata is null || !asset.Metadata.TryGetValue("contentId", out var contentId) || string.IsNullOrWhiteSpace(contentId))
        {
            return [];
        }

        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        using var client = context.CreateHttpClient();
        if (asset.Metadata.TryGetValue("downloadPath", out var downloadPath))
        {
            using var file = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(new Uri(baseUri, downloadPath), authHeader), cancellationToken: cancellationToken);
            file.EnsureSuccessStatusCode();
            return await HttpContentReader.ReadUpToAsync(file.Content, maxBytes, cancellationToken);
        }

        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var content = $"rest/api/content/{Uri.EscapeDataString(contentId)}";
        var page = await api.GetAsync(new Uri(baseUri, $"{content}?expand=body.storage"), cancellationToken, CoverageScopes.Content)
            ?? throw new HttpRequestException($"Confluence did not return the page '{contentId}'.");
        var body = new StringBuilder($"<html><body><h1>{asset.Name}</h1>\n{page.Object("body")?.Object("storage")?.Text("value")}\n");

        // People paste as much into comments as into pages.
        var comments = new Uri(baseUri, $"{content}/child/comment?depth=all&limit=100&expand=body.storage");
        await foreach (var comment in api.ListAsync(comments, PagedApi.In("results"), NextResults, cancellationToken, CoverageScopes.Content))
        {
            if (body.Length > maxBytes) break;
            body.Append(comment.Object("body")?.Object("storage")?.Text("value")).Append('\n');
        }

        var raw = Encoding.UTF8.GetBytes(body.Append("</body></html>").ToString());
        return raw.Length <= maxBytes ? raw : raw[..maxBytes];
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

        var spaceFilter = settings.IncludeSites is { Count: > 0 }
            ? new HashSet<string>(settings.IncludeSites.Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();
        const string Kinds = "pages and attachments";

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        await foreach (var space in api.ListAsync(new Uri(baseUri, "rest/api/space?limit=100&expand=permissions"), PagedApi.In("results"), NextResults, cancellationToken, required: true))
        {
            if (space.Text("key") is not { Length: > 0 } spaceKey || spaceFilter?.Contains(spaceKey) == false) continue;
            var repoId = $"confluence:{context.Source.Id}:space:{spaceKey}";
            var repoName = $"{baseUri.Host}/spaces/{spaceKey}";
            var spaceAccess = await ReadSpaceAccessAsync(space, spaceKey, repoId);
            var isOpen = spaceAccess.Any(static g => g.Anonymous);
            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.ConfluenceDc,
                Name: $"{repoName} ({space.Text("name") ?? spaceKey})",
                Location: new Uri(baseUri, $"display/{Uri.EscapeDataString(spaceKey)}").AbsoluteUri,
                Kind: "confluence-space",
                Encrypted: encrypted,
                PublicAccessEnabled: isOpen,
                Managed: true,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal) { ["spaceKey"] = spaceKey, ["host"] = baseUri.Host },
                Grants: [],
                Region: settings.Region ?? "sovereign-onprem",
                EncryptionDetails: encrypted ? "HTTPS TLS transport" : "Plaintext HTTP loopback",
                PublicAccessReason: isOpen ? $"Confluence space '{spaceKey}' grants anonymous read access" : null));

            var pages = new List<JsonElement>();
            foreach (var type in new[] { "page", "blogpost" })
            {
                var url = new Uri(baseUri, $"rest/api/content?spaceKey={Uri.EscapeDataString(spaceKey)}&type={type}&limit=100&expand=version,ancestors,restrictions.read.restrictions.user,restrictions.read.restrictions.group");
                await foreach (var page in api.ListAsync(url, PagedApi.In("results"), NextResults, cancellationToken))
                {
                    if (api.IsFull(assets.Count + pages.Count, Kinds)) break;
                    pages.Add(page);
                }
            }

            // A limit on a page also covers the pages below it, so look up the tree for the nearest one.
            var limits = pages
                .Select(p => (Id: p.Text("id"), Limits: ReadLimits(p)))
                .Where(static p => p.Id is not null && p.Limits.Count > 0)
                .GroupBy(static p => p.Id!, StringComparer.Ordinal)
                .ToDictionary(static g => g.Key, static g => g.First().Limits, StringComparer.Ordinal);
            var accessByPage = new Dictionary<string, List<AccessGrant>>(StringComparer.Ordinal);
            foreach (var page in pages)
            {
                if (page.Text("id") is not { } id) continue;
                var nearest = page.Array("ancestors").Select(static a => a.Text("id")).OfType<string>().Append(id).Reverse().FirstOrDefault(limits.ContainsKey);
                accessByPage[id] = nearest is null ? spaceAccess : limits[nearest];
                assets.Add(Asset(id, page.Text("title") ?? $"page-{id}", ".html", "text/html", page, accessByPage[id], $"pages/viewpage.action?pageId={Uri.EscapeDataString(id)}", null));
            }

            var attachments = new Uri(baseUri, $"rest/api/content/search?cql={Uri.EscapeDataString($"space = \"{spaceKey}\" and type = attachment")}&limit=100&expand=version,container,metadata.mediaType");
            await foreach (var file in api.ListAsync(attachments, PagedApi.In("results"), NextResults, cancellationToken))
            {
                if (api.IsFull(assets.Count, Kinds)) break;
                if (file.Text("id") is not { } id || file.Text("title") is not { Length: > 0 } title) continue;
                var container = file.Object("container")?.Text("id");
                var download = file.Object("_links")?.Text("download") ?? $"/download/attachments/{container}/{Uri.EscapeDataString(title)}";
                var access = container is not null && accessByPage.TryGetValue(container, out var inherited) ? inherited : spaceAccess;
                assets.Add(Asset(id, title, string.Empty, file.Object("metadata")?.Text("mediaType") ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(title)), file, access, download.TrimStart('/'), download.TrimStart('/')));
            }

            if (api.IsFull(assets.Count, Kinds)) break;

            DiscoveredAsset Asset(string id, string title, string extension, string mimeType, JsonElement item, List<AccessGrant> access, string webPath, string? downloadPath)
            {
                var name = title.Replace('/', '-') + extension;
                var metadata = new Dictionary<string, string>(StringComparer.Ordinal) { ["contentId"] = id, ["spaceKey"] = spaceKey };
                if (downloadPath is not null) metadata["downloadPath"] = downloadPath;
                return new DiscoveredAsset(
                    Id: $"confluence:{context.Source.Id}:{id}",
                    CanonicalUri: new Uri(baseUri, webPath).AbsoluteUri,
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.ConfluenceDc,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: name,
                    Path: $"{spaceKey}/{name}",
                    MimeType: mimeType,
                    SizeBytes: item.Object("extensions")?.Whole("fileSize") ?? 0,
                    LastModifiedAt: item.Object("version")?.Text("when") ?? string.Empty,
                    Grants: access,
                    Encrypted: encrypted,
                    Metadata: metadata);
            }

            List<AccessGrant> ReadLimits(JsonElement page)
            {
                if (page.Object("restrictions")?.Object("read")?.Object("restrictions") is not { } allowed) return [];
                return
                [
                    .. (allowed.Object("group")?.Array("results") ?? []).Select(static g => g.Text("name")).OfType<string>().Select(name => Grant(Group(name), "page-restriction", repoId, "is allowed by a limit on the page")),
                    .. (allowed.Object("user")?.Array("results") ?? []).Select(User).OfType<PrincipalRecord>().Select(who => Grant(who, "page-restriction", repoId, "is allowed by a limit on the page")),
                ];
            }
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.ConfluenceDc,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);

        async Task<List<AccessGrant>> ReadSpaceAccessAsync(JsonElement space, string spaceKey, string repoId)
        {
            // Reading without signing in is proof that anyone can.
            if (unauthenticated) return [Grant(Anyone, "anonymous-link", repoId, "can read the space")];

            var grants = new List<AccessGrant>();
            var listed = space.Array("permissions").ToList();
            var stated = listed.Count > 0;
            foreach (var permission in listed)
            {
                if (permission.Object("operation") is { } operation && !IsRead(operation, "operation")) continue;
                if (permission.Flag("anonymousAccess") == true) grants.Add(Grant(Anyone, "anonymous-link", repoId, "can read the space"));
                foreach (var group in permission.Object("subjects")?.Object("group")?.Array("results") ?? [])
                {
                    if (group.Text("name") is { } name) grants.Add(Grant(Group(name), "space-permission", repoId, "can read the space"));
                }

                foreach (var user in permission.Object("subjects")?.Object("user")?.Array("results") ?? [])
                {
                    if (User(user) is { } who) grants.Add(Grant(who, "space-permission", repoId, "can read the space"));
                }
            }

            // Data Center has its own questions for this, and answers each with the whole list at once.
            var question = $"rest/api/space/{Uri.EscapeDataString(spaceKey)}/permissions";
            if (!stated && await api.GetAsync(new Uri(baseUri, question), cancellationToken, CoverageScopes.Identity) is { } answer)
            {
                stated = true;
                var anonymous = await api.GetAsync(new Uri(baseUri, $"{question}/anonymous"), cancellationToken, CoverageScopes.Identity);
                if (anonymous is { } open && PagedApi.Array(open).Any(static p => p.Object("operation") is { } o && IsRead(o, "operationKey"))) grants.Add(Grant(Anyone, "anonymous-link", repoId, "can read the space"));
                foreach (var permission in PagedApi.Array(answer))
                {
                    if (permission.Object("operation") is not { } operation || !IsRead(operation, "operationKey") || permission.Object("subject") is not { } subject) continue;
                    var who = subject.Text("type") == "group" && (subject.Text("name") ?? subject.Text("displayName")) is { } name ? Group(name) : User(subject);
                    if (who is not null) grants.Add(Grant(who, "space-permission", repoId, "can read the space"));
                }
            }

            if (!stated) api.Missed(CoverageScopes.Identity, "Confluence did not say who can open each space, so people with access are missing");
            return grants.DistinctBy(static g => g.PrincipalId).ToList();
        }

        static bool IsRead(JsonElement operation, string key) => operation.Text(key) == "read" && operation.Text("targetType") is null or "space";

        PrincipalRecord Group(string name) => new($"principal:confluence:group:{name}", name, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name));

        static PrincipalRecord? User(JsonElement user) =>
            (user.Text("username") ?? user.Text("accountId") ?? user.Text("userKey") ?? user.Text("displayName")) is { } id
                ? new PrincipalRecord($"principal:confluence:user:{id}", user.Text("displayName") ?? id, "user")
                : null;

        AccessGrant Grant(PrincipalRecord who, string mechanism, string target, string verb)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant(
                $"grant:{target}:{mechanism}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", mechanism, target, $"{who.DisplayName} {verb}",
                External: who.External, Anonymous: who.Type == "anonymous-link", LinkScope: who.Type == "anonymous-link" ? "anonymous" : null);
        }
    }

    private static readonly PrincipalRecord Anyone = new("principal:confluence:anonymous", "Anyone, without signing in", "anonymous-link", External: true, BroadScope: true);

    /// <summary>Confluence sends a next link that leaves out its own base path, so only its presence is used.</summary>
    private static Uri? NextResults(ListPage page) =>
        page.Root.Object("_links")?.Text("next") is null ? null : NextPage.Offset("start")(page);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var baseUrl = "https://confluence.sovereign-agency.gov.au";
        var pubRepoId = $"confluence:{sourceId}:space:PUBLICDOCS";
        var engRepoId = $"confluence:{sourceId}:space:ENG";
        var secRepoId = $"confluence:{sourceId}:space:SECOPS";

        var anonPrincipal = new PrincipalRecord(
            "principal:confluence:anonymous",
            "Anonymous Confluence Space Access",
            "anonymous-link",
            External: true,
            BroadScope: true);
        var allUsers = new PrincipalRecord(
            "principal:confluence:confluence-users",
            "confluence-users (All Agency Staff)",
            "group",
            MemberCount: 420,
            BroadScope: true);
        var secOpsGroup = new PrincipalRecord(
            "principal:confluence:secops-team",
            "Agency SecOps & IRAP Team",
            "group",
            MemberCount: 12,
            BroadScope: false);

        var pubGrant = new AccessGrant(
            $"grant:{pubRepoId}:anon",
            anonPrincipal.Id,
            anonPrincipal.DisplayName,
            anonPrincipal.Type,
            "read",
            "anonymous-link",
            pubRepoId,
            "Confluence space PUBLICDOCS allows anonymous unauthenticated read access",
            External: true,
            Anonymous: true,
            LinkScope: "anonymous");

        var engGrant = new AccessGrant(
            $"grant:{engRepoId}:users",
            allUsers.Id,
            allUsers.DisplayName,
            allUsers.Type,
            "read",
            "group-acl",
            engRepoId,
            "Confluence space ENG readable by all 420 agency staff (confluence-users)");

        var secGrant = new AccessGrant(
            $"grant:{secRepoId}:secops",
            secOpsGroup.Id,
            secOpsGroup.DisplayName,
            secOpsGroup.Type,
            "read",
            "page-restriction",
            secRepoId,
            "Confluence space SECOPS restricted to 12-person SecOps team");

        var pubAssetId = $"confluence:{sourceId}:page-1001";
        var engAssetId = $"confluence:{sourceId}:page-2042";
        var secAssetId = $"confluence:{sourceId}:page-3099";

        var repos = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.ConfluenceDc, "confluence.sovereign-agency.gov.au/spaces/PUBLICDOCS", $"{baseUrl}/display/PUBLICDOCS", "confluence-space", true, true, true, new() { ["spaceKey"] = "PUBLICDOCS" }, [pubGrant], region, "TLS 1.3 + sovereign DB encryption", "Anonymous read access enabled on PUBLICDOCS space", PspfLevels.Official),
            new(engRepoId, sourceId, ConnectorTypes.ConfluenceDc, "confluence.sovereign-agency.gov.au/spaces/ENG", $"{baseUrl}/display/ENG", "confluence-space", true, false, true, new() { ["spaceKey"] = "ENG" }, [engGrant], region, "TLS 1.3 + sovereign DB encryption", null, PspfLevels.Official),
            new(secRepoId, sourceId, ConnectorTypes.ConfluenceDc, "confluence.sovereign-agency.gov.au/spaces/SECOPS", $"{baseUrl}/display/SECOPS", "confluence-space", true, false, true, new() { ["spaceKey"] = "SECOPS" }, [secGrant], region, "TLS 1.3 + sovereign DB encryption", null, PspfLevels.OfficialSensitive),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                pubAssetId,
                $"{baseUrl}/pages/viewpage.action?pageId=1001",
                sourceId,
                ConnectorTypes.ConfluenceDc,
                pubRepoId,
                "confluence.sovereign-agency.gov.au/spaces/PUBLICDOCS",
                "Payroll_Migration_FAQ_Draft.html",
                "PUBLICDOCS/Payroll_Migration_FAQ_Draft.html",
                "text/html",
                FixturePayloads.Utf8(FixtureContentMap["conf:public:payroll-faq"]).Length,
                now.AddDays(-9).ToString("O"),
                [pubGrant with { TargetResourceId = pubAssetId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "conf:public:payroll-faq", ["spaceKey"] = "PUBLICDOCS" }),
            new(
                engAssetId,
                $"{baseUrl}/pages/viewpage.action?pageId=2042",
                sourceId,
                ConnectorTypes.ConfluenceDc,
                engRepoId,
                "confluence.sovereign-agency.gov.au/spaces/ENG",
                "Database_Failover_Runbook.html",
                "ENG/Database_Failover_Runbook.html",
                "text/html",
                FixturePayloads.Utf8(FixtureContentMap["conf:eng:db-runbook"]).Length,
                now.AddDays(-220).ToString("O"),
                [engGrant with { TargetResourceId = engAssetId }],
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "conf:eng:db-runbook", ["spaceKey"] = "ENG" }),
            new(
                secAssetId,
                $"{baseUrl}/pages/viewpage.action?pageId=3099",
                sourceId,
                ConnectorTypes.ConfluenceDc,
                secRepoId,
                "confluence.sovereign-agency.gov.au/spaces/SECOPS",
                "Cyber_Governance_Charter.html",
                "SECOPS/Cyber_Governance_Charter.html",
                "text/html",
                FixturePayloads.Utf8(FixtureContentMap["conf:secops:charter"]).Length,
                now.AddDays(-3).ToString("O"),
                [secGrant with { TargetResourceId = secAssetId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new() { ["fixtureKey"] = "conf:secops:charter", ["spaceKey"] = "SECOPS" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.ConfluenceDc,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, allUsers, secOpsGroup],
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
                return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"confluence-pat:{settings.DelegatedTokenEnvVar}");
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
            return (new AuthenticationHeaderValue("Basic", encoded), $"confluence-user:{username.Trim()}");
        }

        return (null, "anonymous-confluence");
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
