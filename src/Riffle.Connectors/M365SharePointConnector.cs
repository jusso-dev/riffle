using System.Net.Http.Headers;
using System.Text.Json;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Microsoft SharePoint & OneDrive connector (Microsoft Graph REST v1.0)
/// with both live AOT-clean Graph API mode and deterministic Australian tenancy fixture mode.
/// </summary>
public sealed class M365SharePointConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.M365SharePoint;

    public bool ObservesLocation => true;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["m365:finance:payroll"] = FixturePayloads.PayrollTfnExportCsv,
        ["m365:defence:briefing"] = FixturePayloads.CabinetBriefingProtected,
        ["m365:onedrive:claire-payroll"] = FixturePayloads.PayrollTfnExportCsv,
        ["m365:public:faq"] = FixturePayloads.PublicAgencyFaq,
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "SharePoint", async client =>
        {
            using var graph = EntraRestClient.ForGraph(client, _tokens, context.Source.Settings);
            using var response = await graph.SendAsync("/sites?search=*&$top=1&$select=id", CoverageScopes.Inventory, cancellationToken);
            response.EnsureSuccessStatusCode();
            return "SharePoint and OneDrive";
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id);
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
                FixtureContentMap.TryGetValue(key, out var text))
            {
                var bytes = FixturePayloads.Utf8(text);
                return bytes.Skip((int)from).Take(length).ToArray();
            }

            return [];
        }

        if (asset.Metadata is null ||
            !asset.Metadata.TryGetValue("driveId", out var driveId) ||
            !asset.Metadata.TryGetValue("itemId", out var itemId))
        {
            return [];
        }

        using var http = context.CreateHttpClient();
        using var graph = EntraRestClient.ForGraph(http, _tokens, context.Source.Settings);
        using var response = await graph.SendAsync(
            $"/drives/{Uri.EscapeDataString(driveId)}/items/{Uri.EscapeDataString(itemId)}/content",
            CoverageScopes.Content,
            cancellationToken,
            request => request.Headers.Range = new RangeHeaderValue(from, from + Math.Max(0, length - 1)));
        response.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadPartAsync(response, from, length, cancellationToken);
    }

    private const int SiteConcurrency = 4;
    private const int ItemConcurrency = 8;
    private const string EncryptionNote = "SharePoint Online BitLocker + Per-File AES-256";

    private readonly EntraTokenProvider _tokens = new();

    private sealed record Site(string Id, string Name, string WebUrl, bool Personal, string? Region, string? OwnerId = null, string? OwnerName = null, string? OwnerEmail = null, string? DriveId = null);

    private sealed record SiteResult(RepositoryRecord Repository, IReadOnlyList<DiscoveredAsset> Assets, IReadOnlyList<CoverageGap> Gaps);

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        using var http = context.CreateHttpClient();
        using var graph = EntraRestClient.ForGraph(http, _tokens, settings);

        // Knowing the tenant's own domains is what makes an outside address recognisable.
        var organisation = await graph.GetAsync("/organization?$select=id,displayName,verifiedDomains", CoverageScopes.Identity, ct);
        var domains = organisation?.Array("value").SelectMany(static o => o.Array("verifiedDomains")).Select(static d => d.Text("name")).OfType<string>() ?? [];
        var directory = new EntraDirectory();
        var permissions = new SharePointPermissions(directory, domains.ToHashSet(StringComparer.OrdinalIgnoreCase));

        var sites = await ListSitesAsync(graph, settings, ct);
        var results = await BoundedConcurrency.MapAsync(
            sites, SiteConcurrency, (site, _, token) => ScanSiteAsync(context, graph, directory, permissions, site, token), ct);
        await directory.ExpandGroupsAsync(graph, ct);

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.M365SharePoint,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: directory.Principals.Values.ToList(),
            Repositories: results.Select(static r => r.Repository).ToList(),
            Assets: results.SelectMany(static r => r.Assets).ToList(),
            Warnings: [],
            Gaps: results.SelectMany(static r => r.Gaps).ToList());
    }

    /// <summary>
    /// Lists every site, including OneDrive sites left behind by former staff. Applications can ask
    /// for all sites directly. A signed-in user cannot, so that case falls back to search.
    /// </summary>
    private static async Task<List<Site>> ListSitesAsync(EntraRestClient graph, SourceSettings settings, CancellationToken ct)
    {
        var raw = new List<JsonElement>();
        if (!EntraTokenProvider.UsesDelegatedToken(settings))
        {
            await foreach (var site in graph.ListAsync("/sites/getAllSites", CoverageScopes.Inventory, ct, firstPageScope: CoverageRecorder.NotCounted)) raw.Add(site);
        }

        var listedAll = raw.Count > 0;
        if (!listedAll)
        {
            await foreach (var site in graph.ListAsync("/sites?search=*&$top=50&$select=id,displayName,webUrl,siteCollection", CoverageScopes.Inventory, ct, required: true)) raw.Add(site);
        }

        // Microsoft states a location only for multi-geo tenants, and only on one site per hostname.
        var regionByHost = raw
            .Select(static s => s.Object("siteCollection"))
            .Where(static c => c?.Text("dataLocationCode") is not null)
            .GroupBy(static c => c!.Value.Text("hostname") ?? c!.Value.Text("hostName") ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(static g => g.Key, static g => g.First()!.Value.Text("dataLocationCode"), StringComparer.OrdinalIgnoreCase);

        var sites = new List<Site>();
        foreach (var element in raw)
        {
            if (element.Text("id") is not { } id) continue;
            var name = element.Text("displayName") ?? element.Text("name") ?? id;
            var url = element.Text("webUrl") ?? id;
            var personal = element.TryGetProperty("isPersonalSite", out var flag) ? flag.ValueKind == JsonValueKind.True : url.Contains("-my.sharepoint.", StringComparison.OrdinalIgnoreCase);
            if (personal && (settings.IncludeOneDrive != true || !listedAll)) continue;
            if (settings.IncludeSites is { Count: > 0 } wanted &&
                !wanted.Any(w => name.Contains(w, StringComparison.OrdinalIgnoreCase) || url.Contains(w, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : string.Empty;
            sites.Add(new Site(id, name, url, personal, element.Object("siteCollection")?.Text("dataLocationCode") ?? regionByHost.GetValueOrDefault(host) ?? settings.Region));
        }

        if (settings.IncludeOneDrive == true && !listedAll)
        {
            await foreach (var user in graph.ListAsync("/users?$top=999&$select=id,displayName,userPrincipalName", CoverageScopes.Inventory, ct))
            {
                if (user.Text("id") is not { } userId) continue;
                if (await graph.GetAsync($"/users/{Uri.EscapeDataString(userId)}/drive?$select=id,webUrl", CoverageScopes.Inventory, ct) is not { } drive || drive.Text("id") is not { } driveId) continue;
                var owner = user.Text("displayName") ?? userId;
                sites.Add(new Site(userId, owner, drive.Text("webUrl") ?? $"onedrive://{userId}", Personal: true, settings.Region, userId, owner, user.Text("userPrincipalName"), driveId));
            }
        }

        return sites;
    }

    private static async Task<SiteResult> ScanSiteAsync(ConnectorContext context, EntraRestClient graph, EntraDirectory directory, SharePointPermissions permissions, Site site, CancellationToken ct)
    {
        var gaps = new List<CoverageGap>();
        var drives = new List<string>();
        if (site.DriveId is not null)
        {
            drives.Add(site.DriveId);
        }
        else
        {
            await foreach (var drive in graph.ListAsync($"/sites/{Uri.EscapeDataString(site.Id)}/drives?$select=id,name,driveType,owner", CoverageScopes.Inventory, ct))
            {
                if (drive.Text("id") is { } driveId) drives.Add(driveId);
                if (site.Personal && drive.Object("owner")?.Object("user") is { } owner && owner.Text("id") is { } ownerId)
                {
                    site = site with { OwnerId = ownerId, OwnerName = owner.Text("displayName"), OwnerEmail = owner.Text("email") };
                }
            }
        }

        var repoId = site.Personal ? $"m365:onedrive:{site.OwnerId ?? site.Id}" : $"m365:site:{site.Id}";
        var repoName = site.Personal ? $"OneDrive: {site.OwnerName ?? site.Name}" : site.Name;
        var assets = new List<DiscoveredAsset>();
        foreach (var driveId in drives)
        {
            assets.AddRange(await ScanDriveAsync(context, graph, permissions, driveId, site.Id, repoId, repoName, gaps, ct));
        }

        var grants = new List<AccessGrant>();
        if (site.Personal && site.OwnerId is not null)
        {
            var ownerPrincipal = EntraDirectory.UserId(site.OwnerId);
            var ownerName = site.OwnerName ?? site.Name;
            directory.Principals.TryAdd(ownerPrincipal, new PrincipalRecord(ownerPrincipal, ownerName, "user", site.OwnerEmail));
            grants.Add(new AccessGrant($"m365-od-owner:{site.OwnerId}", ownerPrincipal, ownerName, "user", "admin", "direct", repoId, "Personal OneDrive owner"));
        }

        var hasPublicLink = assets.Any(static a => a.Grants.Any(static g => g.Anonymous));
        return new SiteResult(
            new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.M365SharePoint,
                Name: repoName,
                Location: site.WebUrl,
                Kind: site.Personal ? "onedrive" : "sharepoint-site",
                Encrypted: true,
                PublicAccessEnabled: hasPublicLink,
                Managed: !site.Personal,
                Tags: new Dictionary<string, string>(StringComparer.Ordinal) { [site.Personal ? "personal" : "tenant"] = site.Personal ? "true" : context.Source.Settings.TenantId ?? "m365" },
                Grants: grants,
                Region: site.Region,
                EncryptionDetails: EncryptionNote,
                PublicAccessReason: hasPublicLink ? "One or more items have an active anonymous sharing link" : null),
            assets,
            gaps);
    }

    /// <summary>
    /// Enumerates a drive through the delta feed, which returns the whole hierarchy in pages. Walking
    /// folders instead would need one request per folder and a limit on depth.
    /// </summary>
    private static async Task<IReadOnlyList<DiscoveredAsset>> ScanDriveAsync(
        ConnectorContext context,
        EntraRestClient graph,
        SharePointPermissions permissions,
        string driveId,
        string siteId,
        string repoId,
        string repoName,
        List<CoverageGap> gaps,
        CancellationToken ct)
    {
        var folders = new Dictionary<string, (string Name, string? Parent)>(StringComparer.Ordinal);
        var files = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var notebooks = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var item in graph.ListAsync($"/drives/{Uri.EscapeDataString(driveId)}/root/delta?$top=500", CoverageScopes.Inventory, ct))
        {
            if (item.Text("id") is not { } id) continue;
            if (item.Has("deleted"))
            {
                files.Remove(id);
            }
            else if (item.Has("root"))
            {
                folders[id] = (string.Empty, null);
            }
            else if (item.Has("file"))
            {
                // The feed can repeat an item, and the last occurrence is the current one.
                if (files.Count >= context.MaxItemsPerRepository && !files.ContainsKey(id))
                {
                    gaps.Add(context.ListingStoppedAtLimit(repoName));
                    break;
                }

                files[id] = item;
            }
            else
            {
                folders[id] = (item.Text("name") ?? id, item.Object("parentReference")?.Text("id"));
                if (item.Has("package")) notebooks.Add(id);
            }
        }

        // A OneNote notebook is a folder with a file for each section. One without any has not been read.
        foreach (var file in files.Values)
        {
            var parent = file.Object("parentReference")?.Text("id");
            for (var hops = 0; parent is not null && hops < 200 && notebooks.Count > 0; hops++)
            {
                notebooks.Remove(parent);
                parent = folders.GetValueOrDefault(parent).Parent;
            }
        }

        if (notebooks.Count > 0)
        {
            var first = folders[notebooks.Order(StringComparer.Ordinal).First()].Name;
            gaps.Add(new CoverageGap(
                CoverageScopes.Inventory,
                notebooks.Count == 1
                    ? $"The notebook '{first}' in {repoName} was not read, because Microsoft 365 did not list its sections"
                    : $"{notebooks.Count:N0} notebooks in {repoName}, such as '{first}', were not read, because Microsoft 365 did not list their sections"));
        }

        // Paths are rebuilt from parent links because the feed does not include them.
        string PathOf(JsonElement file)
        {
            var parts = new Stack<string>([file.Text("name") ?? file.Text("id")!]);
            var parent = file.Object("parentReference")?.Text("id");
            for (var hops = 0; parent is not null && hops < 200 && folders.TryGetValue(parent, out var folder); hops++)
            {
                if (folder.Name.Length > 0) parts.Push(folder.Name);
                parent = folder.Parent;
            }

            return $"/{string.Join('/', parts)}";
        }

        var now = DateTimeOffset.UtcNow;
        return await BoundedConcurrency.MapAsync(
            files.Values.ToList(),
            ItemConcurrency,
            async (file, _, token) =>
            {
                var itemId = file.Text("id")!;
                var assetId = $"m365:{driveId}:{itemId}";
                var held = new List<JsonElement>();
                await foreach (var permission in graph.ListAsync($"/drives/{Uri.EscapeDataString(driveId)}/items/{Uri.EscapeDataString(itemId)}/permissions", CoverageScopes.Posture, token))
                {
                    held.Add(permission);
                }

                var creator = file.Object("createdBy")?.Object("user");
                return new DiscoveredAsset(
                    Id: assetId,
                    CanonicalUri: file.Text("webUrl") ?? $"m365://{driveId}/{itemId}",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.M365SharePoint,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: file.Text("name") ?? itemId,
                    Path: PathOf(file),
                    MimeType: file.Object("file")?.Text("mimeType") ?? "application/octet-stream",
                    SizeBytes: file.TryGetProperty("size", out var size) && size.ValueKind == JsonValueKind.Number ? size.GetInt64() : 0L,
                    LastModifiedAt: file.Text("lastModifiedDateTime") ?? now.ToString("O"),
                    Grants: permissions.Read(held, siteId, assetId, now),
                    CreatedAt: file.Text("createdDateTime"),
                    OwnerPrincipalId: creator?.Text("id") is { } creatorId ? $"entra:user:{creatorId}" : null,
                    OwnerDisplayName: creator?.Text("displayName"),
                    DeclaredLabel: PspfLevels.TryParseLabel(file.Object("sensitivityLabel")?.Text("displayName")),
                    Encrypted: true,
                    Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["driveId"] = driveId, ["itemId"] = itemId });
            },
            ct);
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId)
    {
        var now = DateTimeOffset.UtcNow;
        var staleDate = now.AddDays(-240).ToString("O");
        var recentDate = now.AddDays(-6).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("m365:anonymous:anyone", "Anyone with the link (Anonymous)", "anonymous", External: true, BroadScope: true),
            new("m365:group:all-staff", "Entra Group: Agency-All-Staff", "group", MemberIds: ["m365:user:claire.barton", "m365:user:liam.foster"], MemberCount: 310, BroadScope: true),
            new("m365:group:finance-payroll", "Entra Group: Finance-Payroll-Officers", "group", MemberIds: ["m365:user:claire.barton"], MemberCount: 8, BroadScope: false),
            new("m365:user:claire.barton", "Claire Barton (Payroll Lead)", "user", Email: "claire.barton@agency.gov.au"),
            new("m365:user:liam.foster", "Liam Foster (Policy Advisor)", "user", Email: "liam.foster@agency.gov.au"),
            new("m365:guest:vendor.auditor", "External Advisory Contractor (Guest)", "external-guest", Email: "auditor@external-consultants.com.au", External: true),
        };

        const string financeRepoId = "m365:site:finance-hub";
        const string defenceRepoId = "m365:site:defence-workspace";
        const string onedriveRepoId = "m365:onedrive:claire-barton";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: financeRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                Name: "SharePoint: Executive Finance Hub",
                Location: "https://agencygovau.sharepoint.com/sites/ExecutiveFinance",
                Kind: "sharepoint-site",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = "AUS", ["owner"] = "finance" },
                Grants:
                [
                    new("m365-g1", "m365:group:finance-payroll", "Entra Group: Finance-Payroll-Officers", "group", "write", "sharepoint-group", financeRepoId, "Site members group (8 users)"),
                ],
                Region: "AUS",
                EncryptionDetails: "SharePoint Online AES-256 (Australia Data Residency)",
                PublicAccessReason: "Anonymous Anyone sharing link active on FY26 Payroll Export",
                DeclaredClassification: PspfLevels.OfficialSensitive),
            new(
                Id: defenceRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                Name: "SharePoint: Sovereign Hosting Workspace",
                Location: "https://agencygovau.sharepoint.com/sites/SovereignHosting",
                Kind: "sharepoint-site",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = "AUS" },
                Grants:
                [
                    new("m365-g2", "m365:group:all-staff", "Entra Group: Agency-All-Staff", "group", "read", "sharepoint-group", defenceRepoId, "All-staff read access granted to site"),
                ],
                Region: "AUS",
                EncryptionDetails: "SharePoint Online AES-256",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: onedriveRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                Name: "OneDrive: Claire Barton (Personal)",
                Location: "https://agencygovau-my.sharepoint.com/personal/claire_barton",
                Kind: "onedrive",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["personal"] = "true" },
                Grants:
                [
                    new("m365-g3", "m365:user:claire.barton", "Claire Barton (Payroll Lead)", "user", "admin", "direct", onedriveRepoId, "Personal OneDrive owner"),
                ],
                Region: "AUS",
                EncryptionDetails: "OneDrive for Business AES-256",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "m365:asset:finance-payroll-csv",
                CanonicalUri: "https://agencygovau.sharepoint.com/sites/ExecutiveFinance/Shared%20Documents/FY26-Payroll-TFN-Export.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                RepositoryId: financeRepoId,
                RepositoryName: "SharePoint: Executive Finance Hub",
                Name: "FY26-Payroll-TFN-Export.csv",
                Path: "/Shared Documents/FY26-Payroll-TFN-Export.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.PayrollTfnExportCsv).Length,
                LastModifiedAt: recentDate,
                Grants:
                [
                    new("m365-a1-anon", "m365:anonymous:anyone", "Anyone with the link (Anonymous)", "anonymous", "read", "sharing-link-anonymous", "m365:asset:finance-payroll-csv", "Active anonymous 'Anyone with the link' share without expiry", External: true, Anonymous: true, LinkScope: "anonymous"),
                    new("m365-a1-fin", "m365:group:finance-payroll", "Entra Group: Finance-Payroll-Officers", "group", "write", "sharepoint-group", "m365:asset:finance-payroll-csv", "Inherited finance group permission"),
                ],
                OwnerPrincipalId: "m365:user:claire.barton",
                OwnerDisplayName: "Claire Barton (Payroll Lead)",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365:finance:payroll" }),
            new(
                Id: "m365:asset:defence-cabinet-brief",
                CanonicalUri: "https://agencygovau.sharepoint.com/sites/SovereignHosting/Briefings/PROTECTED-Hosting-Transition-Brief.txt",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                RepositoryId: defenceRepoId,
                RepositoryName: "SharePoint: Sovereign Hosting Workspace",
                Name: "PROTECTED-Hosting-Transition-Brief.txt",
                Path: "/Briefings/PROTECTED-Hosting-Transition-Brief.txt",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.CabinetBriefingProtected).Length,
                LastModifiedAt: recentDate,
                Grants:
                [
                    new("m365-a2-all", "m365:group:all-staff", "Entra Group: Agency-All-Staff", "group", "read", "sharepoint-group", "m365:asset:defence-cabinet-brief", "All-staff group (310 members) can read PROTECTED brief"),
                    new("m365-a2-ext", "m365:guest:vendor.auditor", "External Advisory Contractor (Guest)", "external-guest", "read", "sharing-link-external", "m365:asset:defence-cabinet-brief", "External guest shared directly on PROTECTED document", External: true),
                ],
                OwnerPrincipalId: "m365:user:liam.foster",
                OwnerDisplayName: "Liam Foster (Policy Advisor)",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365:defence:briefing" }),
            new(
                Id: "m365:asset:onedrive-payroll-copy",
                CanonicalUri: "https://agencygovau-my.sharepoint.com/personal/claire_barton/Documents/Backup/FY26-Payroll-TFN-Export.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                RepositoryId: onedriveRepoId,
                RepositoryName: "OneDrive: Claire Barton (Personal)",
                Name: "FY26-Payroll-TFN-Export.csv",
                Path: "/Documents/Backup/FY26-Payroll-TFN-Export.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.PayrollTfnExportCsv).Length,
                LastModifiedAt: staleDate,
                Grants:
                [
                    new("m365-a3-owner", "m365:user:claire.barton", "Claire Barton (Payroll Lead)", "user", "admin", "direct", "m365:asset:onedrive-payroll-copy", "Personal OneDrive shadow copy"),
                ],
                OwnerPrincipalId: "m365:user:claire.barton",
                OwnerDisplayName: "Claire Barton (Payroll Lead)",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365:onedrive:claire-payroll" }),
            new(
                Id: "m365:asset:public-faq",
                CanonicalUri: "https://agencygovau.sharepoint.com/sites/SovereignHosting/Public/Agency-FAQ.txt",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.M365SharePoint,
                RepositoryId: defenceRepoId,
                RepositoryName: "SharePoint: Sovereign Hosting Workspace",
                Name: "Agency-FAQ.txt",
                Path: "/Public/Agency-FAQ.txt",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.PublicAgencyFaq).Length,
                LastModifiedAt: recentDate,
                Grants:
                [
                    new("m365-a4-all", "m365:group:all-staff", "Entra Group: Agency-All-Staff", "group", "read", "sharepoint-group", "m365:asset:public-faq", "Public FAQ internal site"),
                ],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "m365:public:faq" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.M365SharePoint,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
