using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Box Enterprise (Box Zones Australia) Content API v2.0 connector
/// (HTTP GET /2.0/users/me, /2.0/folders/{id}/items, /2.0/files/{id}/collaborations, and bounded /2.0/files/{id}/content).
/// Detects "open" ("People with the link") anonymous links, "company" tenant-wide links,
/// and cross-domain external collaborators across regulated folders.
/// Zero write verbs are ever issued, tokens are read solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class BoxEnterpriseConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.BoxEnterprise;


    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["box:open:settlements"] =
            "Order ID,Employee TFN,Medicare Number,Matter\n" +
            "865 414 088,123 456 782,2428 77910 1,Commonwealth Compensation Claim\n",
        ["box:external:legal"] =
            "PROTECTED // LEGAL PRIVILEGE\n" +
            "External Counsel Settlement Instruction\n" +
            "Trust Account BSB: 062-000 Account Number: 10482931\n",
        ["box:company:contractors"] =
            "OFFICIAL: Sensitive\n" +
            "Supplier ABN,ABRS Director ID,Entity\n" +
            "51 824 753 556,036 123 456 789 012,Canberra Advisory Pty Ltd\n",
        ["box:private:shield"] =
            "# Box Shield Sovereign Governance Policy\n\n" +
            "Non-sensitive baseline configuration for Box Zones Australia.\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://api.box.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Box", _ =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreateGetRequest(new Uri(server, "2.0/users/me"), signIn), identity);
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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("fileId", out var fileId))
        {
            return [];
        }

        var baseUri = ResolveApiBase(context.Source.Settings);
        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);
        var dlUri = new Uri(baseUri, $"2.0/files/{Uri.EscapeDataString(fileId)}/content");

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = CreateGetRequest(dlUri, authHeader);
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
        var baseUri = ResolveApiBase(settings);
        var (authHeader, _) = ResolveAuthHeader(settings);
        var region = settings.Region ?? "ap-southeast-2";
        var now = DateTimeOffset.UtcNow.ToString("O");

        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, authHeader));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();
        const string ItemFields = "id,type,name,size,modified_at,shared_link,owned_by,has_collaborations";

        var self = (await api.GetAsync(new Uri(baseUri, "2.0/users/me"), ct, CoverageScopes.Identity))?.Text("login");
        var homeDomain = PrincipalNaming.IsConsumer(self) ? null : PrincipalNaming.DomainOf(self);

        // What is shared on a folder applies to everything inside it, so access is passed down.
        var folders = new Stack<(string Id, string Name, string Path, List<AccessGrant> Access)>();
        var roots = (settings.IncludeSites ?? []).Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()).ToList();
        if (roots.Count == 0)
        {
            folders.Push(("0", "All Files", string.Empty, []));
        }

        foreach (var root in roots)
        {
            var folder = await api.GetAsync(new Uri(baseUri, $"2.0/folders/{Uri.EscapeDataString(root)}?fields={ItemFields}"), ct);
            if (folder is null)
            {
                api.Missed(CoverageScopes.Inventory, $"The Box folder {root} could not be opened");
                continue;
            }

            folders.Push((root, folder.Value.Text("name") ?? root, string.Empty, await ReadAccessAsync(folder.Value, "folders", root)));
        }

        while (folders.TryPop(out var folder) && !api.IsFull(assets.Count, "files"))
        {
            var repoId = $"box:folder:{folder.Id}";
            var repoName = $"Box Folder: {folder.Name}";
            var files = new List<DiscoveredAsset>();
            var url = new Uri(baseUri, $"2.0/folders/{Uri.EscapeDataString(folder.Id)}/items?fields={ItemFields}&limit=1000&usemarker=true");
            await foreach (var item in api.ListAsync(url, PagedApi.In("entries"), NextPage.Token("marker", static root => root.Text("next_marker")), ct))
            {
                if (item.Text("id") is not { } id || item.Text("name") is not { Length: > 0 } name) continue;
                var type = item.Text("type");
                if (type is not ("file" or "folder")) continue;
                if (type == "file" && api.IsFull(assets.Count + files.Count, "files")) break;

                var access = await ReadAccessAsync(item, type == "file" ? "files" : "folders", id);
                access.AddRange(folder.Access.Where(inherited => access.All(own => own.PrincipalId != inherited.PrincipalId)));
                if (type == "folder")
                {
                    folders.Push((id, name, $"{folder.Path}/{name}", access));
                    continue;
                }

                files.Add(new DiscoveredAsset(
                    Id: $"box:file:{id}",
                    CanonicalUri: $"https://app.box.com/file/{id}",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.BoxEnterprise,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: name,
                    Path: $"{folder.Path}/{name}",
                    MimeType: LocalFilesystemConnector.InferMimeType(Path.GetExtension(name)),
                    SizeBytes: item.Whole("size") ?? 0,
                    LastModifiedAt: item.Text("modified_at") ?? string.Empty,
                    Grants: access,
                    OwnerDisplayName: item.Object("owned_by")?.Text("login"),
                    Encrypted: true,
                    Metadata: new Dictionary<string, string> { ["fileId"] = id }));
            }

            if (files.Count == 0) continue;
            assets.AddRange(files);
            var open = files.Any(static a => a.Grants.Any(static g => g.Anonymous));
            repositories.Add(new RepositoryRecord(
                repoId, context.Source.Id, ConnectorTypes.BoxEnterprise, repoName,
                $"https://app.box.com/folder/{folder.Id}", "box-enterprise-folder", true, open, true,
                new Dictionary<string, string> { ["folder"] = folder.Name, ["region"] = region }, [],
                Region: region,
                PublicAccessReason: open ? "Contains Box files with 'open' shared links" : null));
        }

        return new ConnectorInventory(
            ConnectorTypes.BoxEnterprise, context.Source.Id, "live", now, principals.Values.ToList(), repositories, assets, []);

        async Task<List<AccessGrant>> ReadAccessAsync(JsonElement item, string kind, string id)
        {
            var grants = new List<AccessGrant>();
            var target = $"box:{kind}:{id}";
            var owner = item.Object("owned_by");
            if (owner?.Text("login") is { } ownerLogin) Add(Person(owner.Value, ownerLogin, "user"), "box-owner", "admin");

            var link = item.Object("shared_link");
            switch (link?.Text("effective_access") ?? link?.Text("access"))
            {
                case "open":
                    Add(new PrincipalRecord("box:principal:open-link", "Anyone with the link", "anonymous", External: true, BroadScope: true), "box-shared-link-open", "read", "anonymous");
                    break;
                case "company":
                    Add(new PrincipalRecord("box:group:company-wide", "Everyone in the company", "group", BroadScope: true), "box-shared-link-company", "read", "organization");
                    break;
            }

            // The top folder cannot be shared, and Box says which items have been.
            if (id == "0" || item.Flag("has_collaborations") == false) return grants;
            var url = new Uri(baseUri, $"2.0/{kind}/{Uri.EscapeDataString(id)}/collaborations?fields=id,role,status,accessible_by");
            await foreach (var share in api.ListAsync(url, PagedApi.In("entries"), NextPage.Token("marker", static root => root.Text("next_marker")), ct, CoverageScopes.Identity))
            {
                if (share.Text("status") is "pending" or "rejected" || share.Object("accessible_by") is not { } who) continue;
                var role = share.Text("role") switch { "owner" or "co-owner" => "admin", "editor" or "viewer uploader" => "write", "uploader" or "previewer uploader" => "write", _ => "read" };
                if (who.Text("type") == "group" && who.Text("id") is { } groupId)
                {
                    var name = who.Text("name") ?? groupId;
                    Add(new PrincipalRecord($"box:group:{groupId}", name, "group", BroadScope: PrincipalNaming.LooksOrganisationWide(name)), "box-collaborator", role);
                }
                else if (who.Text("login") is { } login)
                {
                    var person = Person(who, login, "user");
                    Add(person, person.External ? "box-external-collaborator" : "box-collaborator", role);
                }
            }

            return grants;

            PrincipalRecord Person(JsonElement user, string login, string type) =>
                new($"box:user:{login.ToLowerInvariant()}", user.Text("name") ?? login, type, login, External: PrincipalNaming.IsOutside(login, homeDomain ?? PrincipalNaming.DomainOf(owner?.Text("login"))));

            void Add(PrincipalRecord who, string mechanism, string permission, string? linkScope = null)
            {
                principals.TryAdd(who.Id, who);
                grants.Add(new AccessGrant(
                    $"{mechanism}:{target}:{who.Id}", who.Id, who.DisplayName, who.Type, permission, mechanism, target, $"{who.DisplayName} can {permission}",
                    External: who.External, Anonymous: who.Type == "anonymous", LinkScope: linkScope));
            }
        }
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("box:principal:open-link", "Box Open Shared Link (People with the Link)", "anonymous", External: true, BroadScope: true);
        var extCounsel = new PrincipalRecord("box:user:counsel@external-law.example", "counsel@external-law.example (External Counsel)", "user", External: true, BroadScope: false);
        var company = new PrincipalRecord("box:group:company-wide", "Box Enterprise Company-Wide Users", "group", BroadScope: true);
        var secOps = new PrincipalRecord("box:group:secops-box-admins", "SecOps Box Shield Administrators", "group", BroadScope: false);

        var openFolderId = "box:folder:fixture:Legal-Settlements";
        var extFolderId = "box:folder:fixture:External-Counsel";
        var coFolderId = "box:folder:fixture:Company-Finance";
        var privFolderId = "box:folder:fixture:SecOps-Shield";

        var openGrants = new List<AccessGrant>
        {
            new("box-fix-open-1", anon.Id, anon.DisplayName, anon.Type, "read", "box-shared-link-open", openFolderId,
                "Box shared link set to 'open' (People with the link)", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var extGrants = new List<AccessGrant>
        {
            new("box-fix-ext-1", extCounsel.Id, extCounsel.DisplayName, extCounsel.Type, "viewer", "box-external-collaborator", extFolderId,
                "External legal counsel collaborator granted viewer access", External: true),
        };

        var coGrants = new List<AccessGrant>
        {
            new("box-fix-co-1", company.Id, company.DisplayName, company.Type, "read", "box-shared-link-company", coFolderId,
                "Box shared link set to 'company' (all organisation staff)", LinkScope: "organization"),
        };

        var privGrants = new List<AccessGrant>
        {
            new("box-fix-priv-1", secOps.Id, secOps.DisplayName, secOps.Type, "read", "box-scoped-folder", privFolderId,
                "Restricted SecOps Box folder"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(openFolderId, sourceId, ConnectorTypes.BoxEnterprise, "Box Folder: Legal-Settlements", "https://app.box.com/folder/1001", "box-enterprise-folder", true, true, true,
                new Dictionary<string, string> { ["folder"] = "Legal-Settlements", ["region"] = region }, openGrants, Region: region, PublicAccessReason: "File shared with 'open' link access"),
            new(extFolderId, sourceId, ConnectorTypes.BoxEnterprise, "Box Folder: External-Counsel", "https://app.box.com/folder/1002", "box-enterprise-folder", true, false, true,
                new Dictionary<string, string> { ["folder"] = "External-Counsel", ["region"] = region }, extGrants, Region: region),
            new(coFolderId, sourceId, ConnectorTypes.BoxEnterprise, "Box Folder: Company-Finance", "https://app.box.com/folder/1003", "box-enterprise-folder", true, false, true,
                new Dictionary<string, string> { ["folder"] = "Company-Finance", ["region"] = region }, coGrants, Region: region),
            new(privFolderId, sourceId, ConnectorTypes.BoxEnterprise, "Box Folder: SecOps-Shield", "https://app.box.com/folder/1004", "box-enterprise-folder", true, false, true,
                new Dictionary<string, string> { ["folder"] = "SecOps-Shield", ["region"] = region }, privGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("box:fix:settlements", "https://app.box.com/file/5001", sourceId, ConnectorTypes.BoxEnterprise, openFolderId, "Box Folder: Legal-Settlements", "Legal-Settlement-Register.csv", "/Legal-Settlements/Legal-Settlement-Register.csv", "text/csv", FixtureContentMap["box:open:settlements"].Length, now, openGrants, OwnerDisplayName: "legal@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "box:open:settlements" }),
            new("box:fix:legal", "https://app.box.com/file/5002", sourceId, ConnectorTypes.BoxEnterprise, extFolderId, "Box Folder: External-Counsel", "Cabinet-Legal-Advice.txt", "/External-Counsel/Cabinet-Legal-Advice.txt", "text/plain", FixtureContentMap["box:external:legal"].Length, now, extGrants, OwnerDisplayName: "legal@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "box:external:legal" }),
            new("box:fix:contractors", "https://app.box.com/file/5003", sourceId, ConnectorTypes.BoxEnterprise, coFolderId, "Box Folder: Company-Finance", "All-Staff-Contractor-Payments.csv", "/Company-Finance/All-Staff-Contractor-Payments.csv", "text/csv", FixtureContentMap["box:company:contractors"].Length, now, coGrants, OwnerDisplayName: "finance@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "box:company:contractors" }),
            new("box:fix:shield", "https://app.box.com/file/5004", sourceId, ConnectorTypes.BoxEnterprise, privFolderId, "Box Folder: SecOps-Shield", "SecOps-Box-Shield-Policy.md", "/SecOps-Shield/SecOps-Box-Shield-Policy.md", "text/markdown", FixtureContentMap["box:private:shield"].Length, now, privGrants, OwnerDisplayName: "secops@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "box:private:shield" }),
        };

        return new ConnectorInventory(ConnectorTypes.BoxEnterprise, sourceId, "fixture", now, [anon, extCounsel, company, secOps], repositories, assets, []);
    }

    private static (AuthenticationHeaderValue Auth, string Identity) ResolveAuthHeader(SourceSettings settings)
    {
        var envVar = settings.DelegatedTokenEnvVar?.Trim();
        if (string.IsNullOrWhiteSpace(envVar))
        {
            throw new InvalidOperationException("Box Enterprise live mode requires Settings.DelegatedTokenEnvVar (OAuth2 / CCG read-only token).");
        }

        var token = Environment.GetEnvironmentVariable(envVar);
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException($"Box token environment variable '{envVar}' is not set.");
        }

        var clean = token.Trim();
        if (clean.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            clean = clean["Bearer ".Length..].Trim();
        }

        return (new AuthenticationHeaderValue("Bearer", clean), $"env:{envVar} (OAuth2)");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, AuthenticationHeaderValue auth)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        req.Headers.Authorization = auth;
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
