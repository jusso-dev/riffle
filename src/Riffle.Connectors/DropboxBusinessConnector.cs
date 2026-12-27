using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Dropbox Business / Team Spaces HTTP API v2 connector
/// (read-only RPC endpoints: /2/users/get_current_account, /2/files/list_folder,
/// /2/sharing/list_shared_links, and Range-bounded /2/files/download).
/// Detects "public" ("Anyone with the link") anonymous links, "team_only" organisation-wide links,
/// and externally shared vendor folders. Never invokes upload, modify, or delete endpoints;
/// tokens are read solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class DropboxBusinessConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.DropboxBusiness;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["dbx:pub:grants"] =
            "Order ID,Employee TFN,Medicare Number,Program\n" +
            "865 414 088,123 456 782,2428 77910 1,Regional Relief Grant\n",
        ["dbx:ext:vendor"] =
            "# External Vendor Audit Briefing\n\n" +
            "PROTECTED // COMMERCIAL-IN-CONFIDENCE\n" +
            "Escrow Account BSB 062-000 Account 10482931\n" +
            "Staging IAM Access Key: AKIA5RFL9K2M4P7W8X3Q\n",
        ["dbx:team:roster"] =
            "OFFICIAL: Sensitive\n" +
            "Supplier ABN,ABRS Director ID,Organisation\n" +
            "51 824 753 556,036 123 456 789 012,Southern Cross Advisory Pty Ltd\n",
        ["dbx:priv:policy"] =
            "# SecOps Retention Baseline\n\n" +
            "Non-sensitive Dropbox Business Sydney region governance standards.\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://api.dropboxapi.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public static Uri ResolveContentBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://content.dropboxapi.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Dropbox", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateReadOnlyRpcRequest(new Uri(server, "2/users/get_current_account"), signIn, "null"), identity);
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

    public bool IsQuick => false;

    public Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default) =>
        ReadAssetPartAsync(context, asset, 0, maxBytes, cancellationToken);

    public async Task<byte[]> ReadAssetPartAsync(ConnectorContext context, DiscoveredAsset asset, long from, int length, CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            if (asset.Metadata is not null &&
                asset.Metadata.TryGetValue("fixtureKey", out var key) &&
                FixtureContentMap.TryGetValue(key, out var content))
            {
                var bytes = FixturePayloads.Utf8(content);
                return bytes.Skip((int)from).Take(length).ToArray();
            }

            return [];
        }

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("dropboxPath", out var dbxPath) || string.IsNullOrWhiteSpace(dbxPath))
        {
            return [];
        }

        var contentBase = ResolveContentBase(context.Source.Settings);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var dlUri = new Uri(contentBase, "2/files/download");
        var argHeader = $"{{\"path\":\"{JsonEncodedText.Encode(dbxPath)}\"}}";

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Post, dlUri);
                req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
                req.Headers.Authorization = authHeader;
                req.Headers.TryAddWithoutValidation("Dropbox-API-Arg", argHeader);
                req.Headers.Range = new RangeHeaderValue(from, from + Math.Max(0, length - 1));
                return req;
            },
            cancellationToken: cancellationToken);

        resp.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadPartAsync(resp, from, length, cancellationToken);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var apiBase = ResolveApiBase(settings);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var region = settings.Region ?? "ap-southeast-2";
        var now = DateTimeOffset.UtcNow.ToString("O");
        var encrypted = apiBase.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var assets = new List<DiscoveredAsset>();
        var repoId = $"dropbox:team:{apiBase.Host}";
        var repoName = $"Dropbox Business: {apiBase.Host}";

        // Dropbox takes every question by POST. All of these only read.
        IAsyncEnumerable<JsonElement> Query(string path, string body, string items, string? more, string scope, bool required = false) => api.QueryAsync(
            new Uri(apiBase, path), body, (uri, content) => CreateReadOnlyRpcRequest(uri, authHeader, content), PagedApi.In(items),
            root => more is not null && root.Text("cursor") is { Length: > 0 } cursor && root.Flag("has_more") != false
                ? (new Uri(apiBase, more), $"{{\"cursor\":\"{JsonEncodedText.Encode(cursor)}\"}}")
                : null,
            ct, scope, required);

        PrincipalRecord? self = null;
        await foreach (var account in api.QueryAsync(
            new Uri(apiBase, "2/users/get_current_account"), "null", (uri, content) => CreateReadOnlyRpcRequest(uri, authHeader, content), static root => [root], static _ => null, ct, CoverageScopes.Identity))
        {
            if (account.Text("account_id") is { } id) self = new PrincipalRecord($"dropbox:user:{id}", account.Text("email") ?? id, "user", account.Text("email"));
        }

        var links = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        await foreach (var link in Query("2/sharing/list_shared_links", "{}", "links", "2/sharing/list_shared_links", CoverageScopes.Posture))
        {
            if (link.Text("path_lower") is { Length: > 0 } path) links[path] = link.Object("link_permissions")?.Object("resolved_visibility")?.Text(".tag") ?? "public";
        }

        var foldersSeen = new Dictionary<string, List<AccessGrant>>(StringComparer.Ordinal);
        foreach (var root in settings.IncludeSites is { Count: > 0 } ? settings.IncludeSites : [string.Empty])
        {
            var start = root.Trim();
            if (start.Length > 0 && !start.StartsWith('/')) start = $"/{start}";
            var body = $"{{\"path\":\"{JsonEncodedText.Encode(start)}\",\"recursive\":true,\"limit\":2000}}";
            await foreach (var entry in Query("2/files/list_folder", body, "entries", "2/files/list_folder/continue", CoverageScopes.Inventory, required: settings.IncludeSites is not { Count: > 1 }))
            {
                if (api.IsFull(assets.Count, "files")) break;
                if (entry.Text(".tag") != "file" || entry.Text("name") is not { Length: > 0 } name) continue;
                var shown = entry.Text("path_display") ?? entry.Text("path_lower");
                var path = entry.Text("path_lower") ?? shown?.ToLowerInvariant();
                if (path is null) continue;

                // A file in a shared folder is open to its members. Any other belongs to this account.
                var grants = new List<AccessGrant>(
                    entry.Object("sharing_info")?.Text("parent_shared_folder_id") is { } folderId ? await ReadMembersAsync(folderId)
                    : self is not null ? [Grant(self, "dropbox-owner", "admin")]
                    : []);
                switch (links.GetValueOrDefault(path))
                {
                    case "public":
                        grants.Add(Grant(new PrincipalRecord("dropbox:principal:public-link", "Anyone with the link", "anonymous", External: true, BroadScope: true), "dropbox-shared-link", "read", "anonymous"));
                        break;
                    case "password":
                        grants.Add(Grant(new PrincipalRecord("dropbox:principal:password-link", "Anyone with the link and its password", "external-guest", External: true), "dropbox-password-link", "read"));
                        break;
                    case "team_only" or "team_and_password":
                        grants.Add(Grant(new PrincipalRecord("dropbox:group:team-wide", "Everyone in the team", "group", BroadScope: true), "dropbox-team-link", "read", "organization"));
                        break;
                }

                assets.Add(new DiscoveredAsset(
                    Id: $"dropbox:{context.Source.Id}:{entry.Text("id") ?? path}",
                    CanonicalUri: $"https://www.dropbox.com/home{shown}",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.DropboxBusiness,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: name,
                    Path: shown ?? path,
                    MimeType: InferMimeType(name),
                    SizeBytes: entry.Whole("size") ?? 0,
                    LastModifiedAt: entry.Text("server_modified") ?? string.Empty,
                    Grants: grants,
                    Encrypted: encrypted,
                    Metadata: new Dictionary<string, string> { ["dropboxPath"] = path, ["region"] = region }));
            }

            if (api.IsFull(assets.Count, "files")) break;
        }

        var open = assets.Any(static a => a.Grants.Any(static g => g.Anonymous));
        return new ConnectorInventory(
            ConnectorTypes.DropboxBusiness,
            context.Source.Id,
            "live",
            now,
            principals.Values.ToList(),
            [
                new RepositoryRecord(
                    repoId, context.Source.Id, ConnectorTypes.DropboxBusiness, repoName,
                    "https://www.dropbox.com/home", "dropbox-team-space", encrypted, open, true,
                    new Dictionary<string, string> { ["host"] = apiBase.Host, ["region"] = region }, [], Region: region,
                    PublicAccessReason: open ? "One or more Dropbox files expose 'public' anonymous shared links" : null),
            ],
            assets,
            []);

        AccessGrant Grant(PrincipalRecord who, string mechanism, string permission, string? linkScope = null)
        {
            principals.TryAdd(who.Id, who);
            return new AccessGrant(
                $"{mechanism}:{who.Id}", who.Id, who.DisplayName, who.Type, permission, mechanism, repoId, $"{who.DisplayName} can {permission}",
                External: who.External, Anonymous: who.Type == "anonymous", LinkScope: linkScope);
        }

        async Task<List<AccessGrant>> ReadMembersAsync(string folderId)
        {
            if (foldersSeen.TryGetValue(folderId, out var known)) return known;
            var grants = foldersSeen[folderId] = [];
            var body = $"{{\"shared_folder_id\":\"{JsonEncodedText.Encode(folderId)}\",\"limit\":1000}}";
            static IEnumerable<JsonElement> Members(JsonElement root) => root.Array("users").Concat(root.Array("groups"));
            await foreach (var member in api.QueryAsync(
                new Uri(apiBase, "2/sharing/list_folder_members"), body, (uri, content) => CreateReadOnlyRpcRequest(uri, authHeader, content), Members,
                root => root.Text("cursor") is { Length: > 0 } cursor ? (new Uri(apiBase, "2/sharing/list_folder_members/continue"), $"{{\"cursor\":\"{JsonEncodedText.Encode(cursor)}\"}}") : null,
                ct, CoverageScopes.Identity))
            {
                var permission = member.Object("access_type")?.Text(".tag") switch { "owner" => "admin", "editor" => "write", _ => "read" };
                if (member.Object("user") is { } user && user.Text("account_id") is { } accountId)
                {
                    // Dropbox says itself whether someone is in the same team.
                    grants.Add(Grant(
                        new PrincipalRecord($"dropbox:user:{accountId}", user.Text("display_name") ?? user.Text("email") ?? accountId, "user", user.Text("email"), External: user.Flag("same_team") == false),
                        "dropbox-shared-folder", permission));
                }
                else if (member.Object("group") is { } group && group.Text("group_id") is { } groupId)
                {
                    var name = group.Text("group_name") ?? groupId;
                    grants.Add(Grant(
                        new PrincipalRecord(
                            $"dropbox:group:{groupId}", name, "group", External: group.Flag("same_team") == false,
                            MemberCount: (int?)group.Whole("member_count"),
                            BroadScope: PrincipalNaming.LooksOrganisationWide(name)),
                        "dropbox-shared-folder", permission));
                }
            }

            return grants;
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var pub = new PrincipalRecord("dropbox:principal:public-link", "Dropbox Anyone with Link (Public)", "anonymous", External: true, BroadScope: true);
        var ext = new PrincipalRecord("dropbox:principal:external-vendor", "External Auditor (vendor@partner-audit.com.au)", "external-guest", External: true, BroadScope: false);
        var team = new PrincipalRecord("dropbox:group:team-wide", "Dropbox All Team Members (Team-Only Link)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("dropbox:group:secops-folder", "Dropbox SecOps Governance Team", "group", BroadScope: false);

        const string pubRepoId = "dropbox:fixture:grants-team-space";
        const string secRepoId = "dropbox:fixture:secops-space";

        var pubGrants = new List<AccessGrant>
        {
            new("dbx-fix-pub", pub.Id, pub.DisplayName, pub.Type, "read", "dropbox-shared-link", pubRepoId,
                "Dropbox file has an active public 'Anyone with the link' share", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var extGrants = new List<AccessGrant>
        {
            new("dbx-fix-ext", ext.Id, ext.DisplayName, ext.Type, "read", "dropbox-shared-folder", pubRepoId,
                "Dropbox folder shared externally with vendor@partner-audit.com.au", External: true),
        };
        var teamGrants = new List<AccessGrant>
        {
            new("dbx-fix-team", team.Id, team.DisplayName, team.Type, "read", "dropbox-team-link", pubRepoId,
                "Dropbox file has a team-wide 'team_only' link across all staff", LinkScope: "organization"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("dbx-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "read", "dropbox-team-acl", secRepoId,
                "Restricted SecOps Dropbox folder"),
        };
        var baseSpaceGrants = new List<AccessGrant>
        {
            new("dbx-fix-space", secOps.Id, secOps.DisplayName, secOps.Type, "read", "dropbox-team-space", pubRepoId,
                "Dropbox Business Agency Grants Team Space baseline members"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubRepoId, sourceId, ConnectorTypes.DropboxBusiness, "Dropbox Business: Agency Grants Team Space",
                "https://www.dropbox.com/home/Agency-Grants", "dropbox-team-space", true, true, true,
                new Dictionary<string, string> { ["space"] = "Agency-Grants", ["region"] = region },
                baseSpaceGrants, Region: region, PublicAccessReason: "Public 'Anyone with the link' share active on citizen grant dataset"),
            new(secRepoId, sourceId, ConnectorTypes.DropboxBusiness, "Dropbox Business: SecOps Governance",
                "https://www.dropbox.com/home/SecOps-Governance", "dropbox-team-space", true, false, true,
                new Dictionary<string, string> { ["space"] = "SecOps-Governance", ["region"] = region },
                secGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"dropbox:{sourceId}:pub-grants",
                CanonicalUri: "https://www.dropbox.com/home/Agency-Grants/Public_Grants_Share.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.DropboxBusiness,
                RepositoryId: pubRepoId,
                RepositoryName: "Dropbox Business: Agency Grants Team Space",
                Name: "Public_Grants_Share.csv",
                Path: "/Agency-Grants/Public_Grants_Share.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["dbx:pub:grants"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "Grants Coordinator",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:pub:grants", ["region"] = region }),
            new(
                Id: $"dropbox:{sourceId}:ext-vendor",
                CanonicalUri: "https://www.dropbox.com/home/Agency-Grants/External_Vendor_Audit.md",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.DropboxBusiness,
                RepositoryId: pubRepoId,
                RepositoryName: "Dropbox Business: Agency Grants Team Space",
                Name: "External_Vendor_Audit.md",
                Path: "/Agency-Grants/External_Vendor_Audit.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["dbx:ext:vendor"]).Length,
                LastModifiedAt: now,
                Grants: extGrants,
                OwnerDisplayName: "Procurement Office",
                DeclaredLabel: "OFFICIAL: Sensitive",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:ext:vendor", ["region"] = region }),
            new(
                Id: $"dropbox:{sourceId}:team-roster",
                CanonicalUri: "https://www.dropbox.com/home/Agency-Grants/All_Staff_Payroll_Roster.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.DropboxBusiness,
                RepositoryId: pubRepoId,
                RepositoryName: "Dropbox Business: Agency Grants Team Space",
                Name: "All_Staff_Payroll_Roster.csv",
                Path: "/Agency-Grants/All_Staff_Payroll_Roster.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["dbx:team:roster"]).Length,
                LastModifiedAt: now,
                Grants: teamGrants,
                OwnerDisplayName: "Finance Ops",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:team:roster", ["region"] = region }),
            new(
                Id: $"dropbox:{sourceId}:priv-policy",
                CanonicalUri: "https://www.dropbox.com/home/SecOps-Governance/SecOps_Retention_Policy.md",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.DropboxBusiness,
                RepositoryId: secRepoId,
                RepositoryName: "Dropbox Business: SecOps Governance",
                Name: "SecOps_Retention_Policy.md",
                Path: "/SecOps-Governance/SecOps_Retention_Policy.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["dbx:priv:policy"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "SecOps",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "dbx:priv:policy", ["region"] = region }),
        };

        return new ConnectorInventory(
            ConnectorTypes.DropboxBusiness,
            sourceId,
            "fixture",
            now,
            [pub, ext, team, secOps],
            repositories,
            assets,
            []);
    }

    private static string InferMimeType(string name) => Path.GetExtension(name).ToLowerInvariant() switch
    {
        ".csv" => "text/csv",
        ".json" => "application/json",
        ".md" => "text/markdown",
        ".yaml" or ".yml" => "application/x-yaml",
        ".pdf" => "application/pdf",
        _ => "text/plain",
    };

    private static (AuthenticationHeaderValue AuthHeader, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar)
            ? "RIFFLE_DROPBOX_TOKEN"
            : settings.DelegatedTokenEnvVar.Trim();
        var raw = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException($"Dropbox Business Bearer token environment variable '{envVar}' is not set.");
        }

        return (new AuthenticationHeaderValue("Bearer", raw.Trim()), $"dropbox-bearer-env:{envVar}");
    }

    private static HttpRequestMessage CreateReadOnlyRpcRequest(Uri uri, AuthenticationHeaderValue authHeader, string jsonBody)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        req.Headers.Authorization = authHeader;
        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
