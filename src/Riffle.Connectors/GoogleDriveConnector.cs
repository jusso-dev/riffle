using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Google Workspace Shared Drives &amp; Google Drive API v3 connector
/// (GET /drive/v3/about, /drive/v3/drives, /drive/v3/files, /files/{id}?alt=media, and /files/{id}/export).
/// Detects "Anyone with the link" anonymous shares, domain-wide tenant links, and external collaborator grants
/// across native Google Docs/Sheets/Slides and uploaded files.
/// Zero write verbs are ever issued, tokens are loaded solely from environment variables, and SSRF targets are blocked.
/// </summary>
public sealed class GoogleDriveConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.GoogleDrive;

    private readonly GoogleTokenProvider _tokens = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["gdrive:public:grants"] =
            "Order ID,Employee TFN,Medicare Number,Program\n" +
            "865 414 088,123 456 782,2428 77910 1,Regional Innovation Grant\n",
        ["gdrive:external:audit"] =
            "PROTECTED // COMMERCIAL-IN-CONFIDENCE\n" +
            "External Audit Settlement Instruction\n" +
            "BSB: 062-000 Account Number: 10482931\n" +
            "GOOGLE_CLIENT_SECRET=GOCS" + "PX-8kM2nP5qR9tV3wX7yZ1aB4cD6eF0\n",
        ["gdrive:domain:finance"] =
            "OFFICIAL: Sensitive\n" +
            "Supplier ABN,Superannuation USI,Entity\n" +
            "51 824 753 556,51824753556001,Australian Sovereign Super Fund\n",
        ["gdrive:private:policy"] =
            "# SecOps Google Workspace Trust Rules\n\n" +
            "Non-sensitive governance baseline for Australian Data Regions.\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://www.googleapis.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Google Drive", async client =>
        {
            var server = ResolveApiBase(context.Source.Settings);
            var (token, identity) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.DriveReadScope, "RIFFLE_GDRIVE_TOKEN", cancellationToken);
            return new Question(server, () => CreateGetRequest(new Uri(server, "drive/v3/about?fields=user(emailAddress)"), token), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "australia-southeast1");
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
        var isGoogleWorkspaceNative = asset.Metadata.TryGetValue("exportMime", out var exportMime) && !string.IsNullOrWhiteSpace(exportMime);

        var downloadUri = isGoogleWorkspaceNative
            ? new Uri(baseUri, $"drive/v3/files/{Uri.EscapeDataString(fileId)}/export?mimeType={Uri.EscapeDataString(exportMime!)}")
            : new Uri(baseUri, $"drive/v3/files/{Uri.EscapeDataString(fileId)}?alt=media&supportsAllDrives=true");

        using var client = context.CreateHttpClient();
        var (token, _) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.DriveReadScope, "RIFFLE_GDRIVE_TOKEN", cancellationToken);
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = CreateGetRequest(downloadUri, token);
                if (!isGoogleWorkspaceNative)
                {
                    req.Headers.Range = new RangeHeaderValue(from, from + Math.Max(0, length - 1));
                }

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
        var region = settings.Region ?? "australia-southeast1";
        var now = DateTimeOffset.UtcNow.ToString("O");

        using var client = context.CreateHttpClient();
        var (token, _) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.DriveReadScope, "RIFFLE_GDRIVE_TOKEN", ct);
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        // A service account has no organisation of its own to compare addresses with.
        var self = (await api.GetAsync(new Uri(baseUri, "drive/v3/about?fields=user(emailAddress)"), ct, CoverageScopes.Identity))?.Object("user")?.Text("emailAddress");
        var homeDomain = self?.EndsWith(".gserviceaccount.com", StringComparison.OrdinalIgnoreCase) == true || PrincipalNaming.IsConsumer(self) ? null : PrincipalNaming.DomainOf(self);

        var drives = new List<(string? Id, string Name)>();
        await foreach (var drive in api.ListAsync(new Uri(baseUri, "drive/v3/drives?pageSize=100"), PagedApi.In("drives"), PageToken, ct))
        {
            if (drive.Text("id") is { } id) drives.Add((id, drive.Text("name") ?? id));
        }

        drives.Add((null, "My Drive"));
        foreach (var (driveId, driveName) in drives)
        {
            if (settings.IncludeSites is { Count: > 0 } wanted && !wanted.Any(s => driveName.Contains(s.Trim(), StringComparison.OrdinalIgnoreCase))) continue;
            await ScanDriveAsync(driveId, driveName);
            if (api.IsFull(assets.Count, "files")) break;
        }

        return new ConnectorInventory(ConnectorTypes.GoogleDrive, context.Source.Id, "live", now, principals.Values.ToList(), repositories, assets, []);

        async Task ScanDriveAsync(string? driveId, string driveName)
        {
            var repoId = $"gdrive:drive:{driveId ?? "my-drive"}";
            var repoName = $"Google Drive: {driveName}";

            // Google leaves permissions out of files in shared drives. Access comes from the drive's
            // members, plus whatever was added to a single file.
            var members = driveId is null ? [] : await ReadPermissionsAsync(driveId, repoId, null);
            const string Fields = "nextPageToken,incompleteSearch,files(id,name,mimeType,size,modifiedTime,webViewLink,hasAugmentedPermissions,owners(emailAddress),permissions(id,type,role,domain,emailAddress,displayName))";
            var scope = driveId is null
                ? "corpora=user&pageSize=100"
                : $"corpora=drive&driveId={Uri.EscapeDataString(driveId)}&includeItemsFromAllDrives=true&supportsAllDrives=true&pageSize=1000";
            var url = new Uri(baseUri, $"drive/v3/files?{scope}&q=trashed%3Dfalse&fields={Uri.EscapeDataString(Fields)}");
            var first = assets.Count;
            await foreach (var file in api.ListAsync(url, Files, PageToken, ct, required: driveId is null))
            {
                if (api.IsFull(assets.Count, "files")) break;
                var mime = file.Text("mimeType") ?? "application/octet-stream";
                if (file.Text("id") is not { } fileId || file.Text("name") is not { Length: > 0 } name) continue;
                if (mime is "application/vnd.google-apps.folder" or "application/vnd.google-apps.shortcut") continue;

                var owner = file.Array("owners").Select(static o => o.Text("emailAddress")).FirstOrDefault(static o => o is not null);
                var grants = driveId is null
                    ? ToGrants(file.Array("permissions"), repoId, PrincipalNaming.DomainOf(owner))
                    : file.Flag("hasAugmentedPermissions") == true ? await ReadPermissionsAsync(fileId, repoId, null) : members;

                var exportMime = ResolveGoogleWorkspaceExportMime(mime);
                var extension = exportMime switch { "text/csv" => ".csv", "text/plain" => ".txt", _ => string.Empty };
                var fullName = name.EndsWith(extension, StringComparison.OrdinalIgnoreCase) ? name : name + extension;
                var metadata = new Dictionary<string, string> { ["fileId"] = fileId };
                if (exportMime is not null) metadata["exportMime"] = exportMime;
                assets.Add(new DiscoveredAsset(
                    Id: $"gdrive:file:{fileId}",
                    CanonicalUri: file.Text("webViewLink") ?? $"https://drive.google.com/file/d/{fileId}/view",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.GoogleDrive,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: fullName,
                    Path: $"/{driveName}/{fullName}",
                    MimeType: exportMime ?? mime,
                    SizeBytes: long.TryParse(file.Text("size"), out var size) ? size : 0,
                    LastModifiedAt: file.Text("modifiedTime") ?? string.Empty,
                    Grants: grants,
                    OwnerDisplayName: owner,
                    Encrypted: true,
                    Metadata: metadata));
            }

            if (driveId is null && assets.Count == first) return;
            var open = assets.Skip(first).Any(static a => a.Grants.Any(static g => g.Anonymous));
            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GoogleDrive,
                Name: repoName,
                Location: $"https://drive.google.com/drive/folders/{driveId ?? "my-drive"}",
                Kind: "google-shared-drive",
                Encrypted: true,
                PublicAccessEnabled: open,
                Managed: true,
                Tags: new Dictionary<string, string> { ["drive"] = driveName, ["region"] = region },
                Grants: [],
                Region: region,
                PublicAccessReason: open ? "Contains files shared with 'Anyone with the link'" : null));

            IEnumerable<JsonElement> Files(JsonElement page)
            {
                if (page.Flag("incompleteSearch") == true) api.Missed(CoverageScopes.Inventory, $"Google did not search all of {driveName}, so some files may be missing");
                return page.Array("files");
            }
        }

        async Task<List<AccessGrant>> ReadPermissionsAsync(string fileOrDriveId, string repoId, string? ownerDomain)
        {
            var url = new Uri(baseUri, $"drive/v3/files/{Uri.EscapeDataString(fileOrDriveId)}/permissions?supportsAllDrives=true&pageSize=100&fields={Uri.EscapeDataString("nextPageToken,permissions(id,type,role,domain,emailAddress,displayName,deleted)")}");
            var permissions = new List<JsonElement>();
            await foreach (var permission in api.ListAsync(url, PagedApi.In("permissions"), PageToken, ct, CoverageScopes.Identity)) permissions.Add(permission);
            return ToGrants(permissions, repoId, ownerDomain);
        }

        List<AccessGrant> ToGrants(IEnumerable<JsonElement> permissions, string repoId, string? ownerDomain)
        {
            var grants = new List<AccessGrant>();
            foreach (var permission in permissions)
            {
                if (permission.Flag("deleted") == true) continue;
                var role = permission.Text("role") switch { "owner" or "organizer" or "fileOrganizer" => "admin", "writer" => "write", _ => "read" };
                var address = permission.Text("emailAddress");
                var domain = permission.Text("domain");
                var (who, mechanism, link) = permission.Text("type") switch
                {
                    "anyone" => (new PrincipalRecord("gdrive:principal:anyone", "Anyone with the link", "anonymous", External: true, BroadScope: true), "gdrive-anyone-link", "anonymous"),
                    "domain" => (new PrincipalRecord($"gdrive:domain:{domain ?? "org"}", $"Everyone at {domain ?? "the organisation"}", "group", BroadScope: true), "gdrive-domain-link", "organization"),
                    { } type when address is not null => Person(type, address, permission.Text("displayName")),
                    _ => ((PrincipalRecord?)null, string.Empty, (string?)null),
                };
                if (who is null) continue;
                principals.TryAdd(who.Id, who);
                grants.Add(new AccessGrant(
                    $"{mechanism}:{repoId}:{who.Id}", who.Id, who.DisplayName, who.Type, role, mechanism, repoId, $"{who.DisplayName} can {role}",
                    External: who.External, Anonymous: who.Type == "anonymous", LinkScope: link));

                (PrincipalRecord?, string, string?) Person(string type, string email, string? displayName)
                {
                    var outside = PrincipalNaming.IsOutside(email, homeDomain ?? ownerDomain);
                    return (
                        new PrincipalRecord(
                            $"gdrive:principal:{email.ToLowerInvariant()}", displayName ?? email, type == "group" ? "group" : "user", email,
                            External: outside, BroadScope: type == "group" && PrincipalNaming.LooksOrganisationWide(displayName)),
                        outside ? "gdrive-external-collaborator" : "gdrive-direct-acl",
                        null);
                }
            }

            return grants;
        }
    }

    private static readonly Func<ListPage, Uri?> PageToken = NextPage.Token("pageToken", static root => root.Text("nextPageToken"));

    private static string? ResolveGoogleWorkspaceExportMime(string mimeType) => mimeType switch
    {
        "application/vnd.google-apps.document" => "text/plain",
        "application/vnd.google-apps.spreadsheet" => "text/csv",
        "application/vnd.google-apps.presentation" => "text/plain",
        _ => null,
    };

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");

        var anon = new PrincipalRecord("gdrive:principal:anyone", "Anyone with the Link (Anonymous)", "anonymous", External: true, BroadScope: true);
        var extUser = new PrincipalRecord("gdrive:principal:auditor@external-firm.example", "auditor@external-firm.example (External Guest)", "user", External: true, BroadScope: false);
        var domainGroup = new PrincipalRecord("gdrive:domain:agency.gov.au", "Google Workspace Domain (agency.gov.au)", "group", BroadScope: true);
        var secOps = new PrincipalRecord("gdrive:group:secops-drive", "SecOps Drive Managers", "group", BroadScope: false);

        var pubDriveId = "gdrive:drive:fixture:Public-Grants-Portal";
        var extDriveId = "gdrive:drive:fixture:External-Auditors";
        var domDriveId = "gdrive:drive:fixture:All-Staff-Finance";
        var privDriveId = "gdrive:drive:fixture:SecOps-Policies";

        var pubGrants = new List<AccessGrant>
        {
            new("gd-fix-pub-1", anon.Id, anon.DisplayName, anon.Type, "reader", "gdrive-anyone-link", pubDriveId,
                "Google Drive file shared with 'Anyone with the link'", External: true, Anonymous: true, LinkScope: "anonymous"),
        };

        var extGrants = new List<AccessGrant>
        {
            new("gd-fix-ext-1", extUser.Id, extUser.DisplayName, extUser.Type, "reader", "gdrive-external-collaborator", extDriveId,
                "External collaborator 'auditor@external-firm.example' granted reader access", External: true),
        };

        var domGrants = new List<AccessGrant>
        {
            new("gd-fix-dom-1", domainGroup.Id, domainGroup.DisplayName, domainGroup.Type, "reader", "gdrive-domain-link", domDriveId,
                "Shared domain-wide with all agency.gov.au Google Workspace users", LinkScope: "organization"),
        };

        var privGrants = new List<AccessGrant>
        {
            new("gd-fix-priv-1", secOps.Id, secOps.DisplayName, secOps.Type, "reader", "gdrive-direct-acl", privDriveId,
                "Restricted SecOps Shared Drive"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(pubDriveId, sourceId, ConnectorTypes.GoogleDrive, "Google Drive: Public-Grants-Portal", "https://drive.google.com/drive/folders/public-grants", "google-shared-drive", true, true, true,
                new Dictionary<string, string> { ["drive"] = "Public-Grants-Portal", ["region"] = region }, pubGrants, Region: region, PublicAccessReason: "File shared with 'Anyone with the link'"),
            new(extDriveId, sourceId, ConnectorTypes.GoogleDrive, "Google Drive: External-Auditors", "https://drive.google.com/drive/folders/external-auditors", "google-shared-drive", true, false, true,
                new Dictionary<string, string> { ["drive"] = "External-Auditors", ["region"] = region }, extGrants, Region: region),
            new(domDriveId, sourceId, ConnectorTypes.GoogleDrive, "Google Drive: All-Staff-Finance", "https://drive.google.com/drive/folders/all-staff-finance", "google-shared-drive", true, false, true,
                new Dictionary<string, string> { ["drive"] = "All-Staff-Finance", ["region"] = region }, domGrants, Region: region),
            new(privDriveId, sourceId, ConnectorTypes.GoogleDrive, "Google Drive: SecOps-Policies", "https://drive.google.com/drive/folders/secops-policies", "google-shared-drive", true, false, true,
                new Dictionary<string, string> { ["drive"] = "SecOps-Policies", ["region"] = region }, privGrants, Region: region),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("gdrive:fix:grants", "https://drive.google.com/file/d/fix-grants/view", sourceId, ConnectorTypes.GoogleDrive, pubDriveId, "Google Drive: Public-Grants-Portal", "grants-applicants-2026.csv", "/Public-Grants-Portal/grants-applicants-2026.csv", "text/csv", FixtureContentMap["gdrive:public:grants"].Length, now, pubGrants, OwnerDisplayName: "grants@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gdrive:public:grants" }),
            new("gdrive:fix:audit", "https://drive.google.com/file/d/fix-audit/view", sourceId, ConnectorTypes.GoogleDrive, extDriveId, "Google Drive: External-Auditors", "Vendor-Audit-Brief.txt", "/External-Auditors/Vendor-Audit-Brief.txt", "text/plain", FixtureContentMap["gdrive:external:audit"].Length, now, extGrants, OwnerDisplayName: "audit@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gdrive:external:audit" }),
            new("gdrive:fix:finance", "https://drive.google.com/file/d/fix-finance/view", sourceId, ConnectorTypes.GoogleDrive, domDriveId, "Google Drive: All-Staff-Finance", "finance-super-batch.csv", "/All-Staff-Finance/finance-super-batch.csv", "text/csv", FixtureContentMap["gdrive:domain:finance"].Length, now, domGrants, OwnerDisplayName: "payroll@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gdrive:domain:finance" }),
            new("gdrive:fix:policy", "https://drive.google.com/file/d/fix-policy/view", sourceId, ConnectorTypes.GoogleDrive, privDriveId, "Google Drive: SecOps-Policies", "secops-governance.txt", "/SecOps-Policies/secops-governance.txt", "text/plain", FixtureContentMap["gdrive:private:policy"].Length, now, privGrants, OwnerDisplayName: "secops@agency.gov.au", Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gdrive:private:policy" }),
        };

        return new ConnectorInventory(ConnectorTypes.GoogleDrive, sourceId, "fixture", now, [anon, extUser, domainGroup, secOps], repositories, assets, []);
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("Riffle-DSPM-Scanner/1.0");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return req;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
