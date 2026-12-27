using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Xml.Linq;
using Riffle.Core.Models;
using Riffle.Core.Security;

namespace Riffle.Connectors;

/// <summary>
/// Read-only WebDAV / Nextcloud / OwnCloud document store connector
/// (RFC 4918 PROPFIND Depth:1 recursive traversal + bounded HTTP Range GET reads).
/// Zero write verbs are ever issued, credentials are read only from environment variables,
/// SSRF link-local metadata endpoints are blocked, and made-up Australian
/// Nextcloud fixtures work offline out of the box.
/// </summary>
public sealed class WebDavStoreConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.WebDavStore;

    private static readonly HttpMethod PropfindMethod = new("PROPFIND");
    private static readonly XNamespace DavNs = "DAV:";
    private static readonly XNamespace OcNs = "http://owncloud.org/ns";

    private const string PropfindBody = """
        <?xml version="1.0" encoding="utf-8"?>
        <d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
          <d:prop>
            <d:resourcetype />
            <d:getcontentlength />
            <d:getlastmodified />
            <d:getcontenttype />
            <d:getetag />
            <oc:permissions />
            <oc:share-types />
          </d:prop>
        </d:propfind>
        """;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["webdav:grants:applicants"] = FixturePayloads.PayrollTfnExportCsv,
        ["webdav:infra:tfstate"] =
            "{\n" +
            "  \"version\": 4,\n" +
            "  \"resources\": [\n" +
            "    {\n" +
            "      \"type\": \"aws_db_instance\",\n" +
            "      \"instances\": [\n" +
            "        {\n" +
            "          \"attributes\": {\n" +
            "            \"connection_uri\": \"postgresql://sovereign_admin:S3cur3N3xtcl0ud99!@db.canberra.internal:5432/grants\",\n" +
            "            \"backup_access_key\": \"AKIA" + "4W7E8R9T2Y5U6I3O\"\n" +
            "          }\n" +
            "        }\n" +
            "      ]\n" +
            "    }\n" +
            "  ]\n" +
            "}\n",
        ["webdav:gov:charter"] = FixturePayloads.PublicAgencyFaq,
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "the file server", _ =>
        {
            var server = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
            var (signIn, identity) = ResolveAuthHeader(context.Source.Settings);
            return new Question(server, () => CreatePropfindRequest(server, depth: 0, signIn), identity, NoSignIn: signIn is null);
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
                FixtureContentMap.TryGetValue(key, out var body))
            {
                var bytes = FixturePayloads.Utf8(body);
                return bytes.Skip((int)from).Take(length).ToArray();
            }

            return [];
        }

        var rootUri = ValidateAndNormaliseEndpoint(context.Source.Settings.EndpointUrl);
        if (!Uri.TryCreate(asset.CanonicalUri, UriKind.Absolute, out var targetUri) ||
            !IsConfinedToRoot(targetUri, rootUri))
        {
            throw new UnauthorizedAccessException($"WebDAV asset URI escapes configured endpoint root: '{asset.CanonicalUri}'.");
        }

        var (authHeader, _) = ResolveAuthHeader(context.Source.Settings);

        using var client = context.CreateHttpClient();
        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Get, targetUri);
                req.Headers.Range = new RangeHeaderValue(from, from + Math.Max(0, length - 1));
                if (authHeader is not null) req.Headers.Authorization = authHeader;
                return req;
            },
            cancellationToken: cancellationToken);

        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"WebDAV GET returned HTTP {(int)resp.StatusCode} for '{asset.Path}'.", null, resp.StatusCode);
        }

        return await HttpContentReader.ReadPartAsync(resp, from, length, cancellationToken);
    }

    /// <summary>
    /// Checks a server address from settings. It must be present, because credentials are sent to it.
    /// Allows https:// globally and http:// only for localhost / loopback test servers.
    /// </summary>
    public static Uri ValidateAndNormaliseEndpoint(string? rawEndpoint)
    {
        if (string.IsNullOrWhiteSpace(rawEndpoint))
        {
            throw new ArgumentException("The server address is missing. Add it to the source.");
        }

        if (!Uri.TryCreate(rawEndpoint.Trim(), UriKind.Absolute, out var uri))
        {
            throw new ArgumentException($"'{rawEndpoint}' is not a web address.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException("The server address must not hold a user name or password. Put them in environment variables.");
        }

        var isLoopback = uri.IsLoopback ||
                         uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);

        if (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
        {
            if (!isLoopback)
            {
                throw new ArgumentException("The server address must start with https://. Plain http:// is only allowed for this computer.");
            }
        }
        else if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"The server address must start with https://, not {uri.Scheme}://.");
        }

        var host = uri.Host.ToLowerInvariant();
        if (host is "169.254.169.254" or "metadata.google.internal" or "metadata" or "0.0.0.0" ||
            host.StartsWith("169.254.", StringComparison.Ordinal) ||
            host.Contains("fd00:ec2::254", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"{uri.Host} is a cloud metadata address, which Riffle does not read.");
        }

        var builder = new UriBuilder(uri) { Query = string.Empty, Fragment = string.Empty };
        if (!builder.Path.EndsWith('/'))
        {
            builder.Path += "/";
        }

        return builder.Uri;
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(
        ConnectorContext context,
        CancellationToken cancellationToken)
    {
        var settings = context.Source.Settings;
        var rootUri = ValidateAndNormaliseEndpoint(settings.EndpointUrl);
        var (authHeader, identityLabel) = ResolveAuthHeader(settings);
        var maxDepth = Math.Clamp(settings.MaxDepth ?? 32, 1, 256);
        var encrypted = rootUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        var unauthenticated = authHeader is null;

        var repoId = $"webdav:{SecurityHelpers.Sha256Hex(rootUri.AbsoluteUri)[..12]}";
        var repoName = $"{rootUri.Host}{rootUri.AbsolutePath.TrimEnd('/')}";
        var warnings = new List<string>();
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var repoGrants = new List<AccessGrant>();

        if (unauthenticated || settings.PublicAccess == true)
        {
            var anonId = "principal:webdav:anonymous";
            principals[anonId] = new PrincipalRecord(
                Id: anonId,
                DisplayName: "Anyone on Network (Unauthenticated WebDAV)",
                Type: "anonymous-link",
                External: true,
                BroadScope: true);
            repoGrants.Add(new AccessGrant(
                Id: $"grant:{repoId}:anon",
                PrincipalId: anonId,
                PrincipalName: principals[anonId].DisplayName,
                PrincipalType: "anonymous-link",
                Permission: "read",
                Mechanism: "anonymous-link",
                TargetResourceId: repoId,
                Summary: "WebDAV root permitted unauthenticated PROPFIND access",
                External: true,
                Anonymous: true,
                LinkScope: "anonymous"));
        }
        else
        {
            var svcId = $"principal:webdav:{SecurityHelpers.Sha256Hex(identityLabel)[..10]}";
            principals[svcId] = new PrincipalRecord(
                Id: svcId,
                DisplayName: identityLabel,
                Type: "service-principal",
                External: false,
                BroadScope: false);
            repoGrants.Add(new AccessGrant(
                Id: $"grant:{repoId}:svc",
                PrincipalId: svcId,
                PrincipalName: identityLabel,
                PrincipalType: "service-principal",
                Permission: "read",
                Mechanism: "direct-acl",
                TargetResourceId: repoId,
                Summary: "Authenticated read-only WebDAV access"));
        }

        var assets = new List<DiscoveredAsset>();
        var visitedCollections = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { rootUri.AbsoluteUri };
        using var client = context.CreateHttpClient();
        var api = new PagedApi(client, context, static uri => new HttpRequestMessage(HttpMethod.Get, uri));
        var queue = new Queue<(Uri DirUri, int Depth)>();
        queue.Enqueue((rootUri, 0));

        var anyPublicLink = unauthenticated || settings.PublicAccess == true;

        while (queue.Count > 0 && !api.IsFull(assets.Count, "files"))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (dirUri, depth) = queue.Dequeue();

            HttpResponseMessage resp;
            try
            {
                resp = await RetryHelper.SendWithRetryAsync(
                    client,
                    () => CreatePropfindRequest(dirUri, depth: 1, authHeader),
                    cancellationToken: cancellationToken);
            }
            catch (Exception ex)
            {
                warnings.Add($"WebDAV PROPFIND failed for '{dirUri.AbsolutePath}': {ex.Message}");
                continue;
            }

            using (resp)
            {
                if ((int)resp.StatusCode is not (207 or 200))
                {
                    warnings.Add($"WebDAV PROPFIND returned HTTP {(int)resp.StatusCode} for '{dirUri.AbsolutePath}'.");
                    continue;
                }

                var xmlBody = await resp.Content.ReadAsStringAsync(cancellationToken);
                var entries = ParseMultistatusXml(xmlBody, dirUri, rootUri, warnings);

                foreach (var entry in entries)
                {
                    if (entry.IsCollection)
                    {
                        var normCol = entry.Uri.AbsoluteUri.EndsWith('/')
                            ? entry.Uri
                            : new Uri(entry.Uri.AbsoluteUri + "/");
                        if (!visitedCollections.Add(normCol.AbsoluteUri)) continue;
                        if (depth < maxDepth) queue.Enqueue((normCol, depth + 1));
                        else api.Missed(CoverageScopes.Inventory, $"Folders more than {maxDepth} levels down were not opened. Raise maxDepth on this source to include them");

                        continue;
                    }

                    if (api.IsFull(assets.Count, "files")) break;

                    var relPath = GetRelativePathFromRoot(entry.Uri, rootUri);
                    var assetId = $"webdav:{context.Source.Id}:{SecurityHelpers.Sha256Hex(relPath)[..16]}";
                    var assetGrants = repoGrants.Select(g => g with { TargetResourceId = assetId }).ToList();

                    if (entry.HasPublicShareLink)
                    {
                        anyPublicLink = true;
                        var pubId = "principal:webdav:public-link";
                        principals.TryAdd(pubId, new PrincipalRecord(
                            Id: pubId,
                            DisplayName: "Anyone with Nextcloud / WebDAV Public Link",
                            Type: "anonymous-link",
                            External: true,
                            BroadScope: true));
                        assetGrants.Add(new AccessGrant(
                            Id: $"grant:{assetId}:publink",
                            PrincipalId: pubId,
                            PrincipalName: principals[pubId].DisplayName,
                            PrincipalType: "anonymous-link",
                            Permission: "read",
                            Mechanism: "anonymous-link",
                            TargetResourceId: assetId,
                            Summary: "Nextcloud public link share (oc:share-type=3) allows unauthenticated download",
                            External: true,
                            Anonymous: true,
                            LinkScope: "anonymous"));
                    }

                    if (entry.HasExternalShare)
                    {
                        var extId = "principal:webdav:external-federated";
                        principals.TryAdd(extId, new PrincipalRecord(
                            Id: extId,
                            DisplayName: "External Federated / Guest Share",
                            Type: "external-user",
                            External: true,
                            BroadScope: false));
                        assetGrants.Add(new AccessGrant(
                            Id: $"grant:{assetId}:extshare",
                            PrincipalId: extId,
                            PrincipalName: principals[extId].DisplayName,
                            PrincipalType: "external-user",
                            Permission: "read",
                            Mechanism: "external-share",
                            TargetResourceId: assetId,
                            Summary: "Nextcloud federated or external share active (oc:share-type=6)",
                            External: true,
                            Anonymous: false,
                            LinkScope: "external"));
                    }

                    var metadata = new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["webdavHost"] = rootUri.Host,
                    };
                    if (!string.IsNullOrWhiteSpace(entry.ETag)) metadata["etag"] = entry.ETag!;
                    if (!string.IsNullOrWhiteSpace(entry.OcPermissions)) metadata["ocPermissions"] = entry.OcPermissions!;

                    assets.Add(new DiscoveredAsset(
                        Id: assetId,
                        CanonicalUri: entry.Uri.AbsoluteUri,
                        SourceId: context.Source.Id,
                        ConnectorType: ConnectorTypes.WebDavStore,
                        RepositoryId: repoId,
                        RepositoryName: repoName,
                        Name: Path.GetFileName(relPath),
                        Path: relPath,
                        MimeType: entry.ContentType ?? LocalFilesystemConnector.InferMimeType(Path.GetExtension(relPath)),
                        SizeBytes: entry.ContentLength,
                        LastModifiedAt: entry.LastModifiedIso,
                        Grants: assetGrants,
                        Encrypted: encrypted,
                        Metadata: metadata));
                }
            }
        }

        var repository = new RepositoryRecord(
            Id: repoId,
            SourceId: context.Source.Id,
            ConnectorType: ConnectorTypes.WebDavStore,
            Name: repoName,
            Location: rootUri.AbsoluteUri,
            Kind: "webdav-store",
            Encrypted: encrypted,
            PublicAccessEnabled: anyPublicLink,
            Managed: true,
            Tags: new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["protocol"] = "webdav-rfc4918",
                ["host"] = rootUri.Host,
            },
            Grants: repoGrants,
            Region: settings.Region ?? "sovereign-onprem",
            EncryptionDetails: encrypted ? "HTTPS TLS transport" : "Plaintext HTTP loopback",
            PublicAccessReason: unauthenticated
                ? "WebDAV endpoint permitted unauthenticated PROPFIND access"
                : anyPublicLink
                    ? "One or more assets expose Nextcloud / WebDAV public share links"
                    : null);

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.WebDavStore,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: [repository],
            Assets: assets,
            Warnings: warnings);
    }

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var repoId = $"webdav-repo:{sourceId}:nextcloud-sovereign";
        var baseUrl = "https://files.sovereign-agency.gov.au/remote.php/dav/files/secops";

        var anonPrincipal = new PrincipalRecord(
            "principal:webdav:public-link",
            "Anyone with Nextcloud Public Link",
            "anonymous-link",
            External: true,
            BroadScope: true);
        var contractorPrincipal = new PrincipalRecord(
            "principal:webdav:contractor-ext",
            "External Delivery Contractor (Federated Share)",
            "external-user",
            Email: "devops.partner@external-integrator.example",
            External: true,
            BroadScope: false);
        var staffGroup = new PrincipalRecord(
            "principal:webdav:secops-group",
            "Sovereign Grants & SecOps Team",
            "group",
            MemberCount: 28,
            BroadScope: false);

        var repoGrant = new AccessGrant(
            Id: $"grant:{repoId}:staff",
            PrincipalId: staffGroup.Id,
            PrincipalName: staffGroup.DisplayName,
            PrincipalType: staffGroup.Type,
            Permission: "read",
            Mechanism: "group-acl",
            TargetResourceId: repoId,
            Summary: "Nextcloud internal group ACL");

        var grantsAssetId = $"webdav:{sourceId}:grants-applicants";
        var tfstateAssetId = $"webdav:{sourceId}:contractor-tfstate";
        var charterAssetId = $"webdav:{sourceId}:cyber-charter";

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: grantsAssetId,
                CanonicalUri: $"{baseUrl}/Grants/Community_Grants_2026_Applicants.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.WebDavStore,
                RepositoryId: repoId,
                RepositoryName: "files.sovereign-agency.gov.au/secops",
                Name: "Community_Grants_2026_Applicants.csv",
                Path: "Grants/Community_Grants_2026_Applicants.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["webdav:grants:applicants"]).Length,
                LastModifiedAt: now.AddDays(-12).ToString("O"),
                Grants:
                [
                    repoGrant with { TargetResourceId = grantsAssetId },
                    new AccessGrant(
                        Id: $"grant:{grantsAssetId}:anon",
                        PrincipalId: anonPrincipal.Id,
                        PrincipalName: anonPrincipal.DisplayName,
                        PrincipalType: anonPrincipal.Type,
                        Permission: "read",
                        Mechanism: "anonymous-link",
                        TargetResourceId: grantsAssetId,
                        Summary: "Nextcloud public link share (oc:share-type=3) without expiry",
                        External: true,
                        Anonymous: true,
                        LinkScope: "anonymous"),
                ],
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["fixtureKey"] = "webdav:grants:applicants",
                    ["ocShareTypes"] = "3",
                }),
            new(
                Id: tfstateAssetId,
                CanonicalUri: $"{baseUrl}/Infrastructure/contractor-staging/prod-enclave.tfstate",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.WebDavStore,
                RepositoryId: repoId,
                RepositoryName: "files.sovereign-agency.gov.au/secops",
                Name: "prod-enclave.tfstate",
                Path: "Infrastructure/contractor-staging/prod-enclave.tfstate",
                MimeType: "application/json",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["webdav:infra:tfstate"]).Length,
                LastModifiedAt: now.AddDays(-240).ToString("O"),
                Grants:
                [
                    repoGrant with { TargetResourceId = tfstateAssetId },
                    new AccessGrant(
                        Id: $"grant:{tfstateAssetId}:ext",
                        PrincipalId: contractorPrincipal.Id,
                        PrincipalName: contractorPrincipal.DisplayName,
                        PrincipalType: contractorPrincipal.Type,
                        Permission: "read",
                        Mechanism: "external-share",
                        TargetResourceId: tfstateAssetId,
                        Summary: "Nextcloud federated share with external contractor (oc:share-type=6)",
                        External: true,
                        Anonymous: false,
                        LinkScope: "external"),
                ],
                Encrypted: false,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["fixtureKey"] = "webdav:infra:tfstate",
                    ["ocShareTypes"] = "6",
                }),
            new(
                Id: charterAssetId,
                CanonicalUri: $"{baseUrl}/Governance/Cyber_Hygiene_Charter_2026.md",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.WebDavStore,
                RepositoryId: repoId,
                RepositoryName: "files.sovereign-agency.gov.au/secops",
                Name: "Cyber_Hygiene_Charter_2026.md",
                Path: "Governance/Cyber_Hygiene_Charter_2026.md",
                MimeType: "text/markdown",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["webdav:gov:charter"]).Length,
                LastModifiedAt: now.AddDays(-5).ToString("O"),
                Grants: [repoGrant with { TargetResourceId = charterAssetId }],
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["fixtureKey"] = "webdav:gov:charter",
                }),
        };

        var repository = new RepositoryRecord(
            Id: repoId,
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.WebDavStore,
            Name: "files.sovereign-agency.gov.au/secops",
            Location: baseUrl,
            Kind: "webdav-store",
            Encrypted: true,
            PublicAccessEnabled: true,
            Managed: true,
            Tags: new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["platform"] = "nextcloud-enterprise",
                ["sovereignty"] = "canberra-dc",
            },
            Grants: [repoGrant],
            Region: region,
            EncryptionDetails: "TLS 1.3 + sovereign LUKS volume encryption",
            PublicAccessReason: "Nextcloud public link share active on Community_Grants_2026_Applicants.csv",
            DeclaredClassification: PspfLevels.Official);

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.WebDavStore,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: [anonPrincipal, contractorPrincipal, staffGroup],
            Repositories: [repository],
            Assets: assets,
            Warnings: []);
    }

    private sealed record WebDavEntry(
        Uri Uri,
        bool IsCollection,
        long ContentLength,
        string LastModifiedIso,
        string? ContentType,
        string? ETag,
        string? OcPermissions,
        bool HasPublicShareLink,
        bool HasExternalShare);

    private static List<WebDavEntry> ParseMultistatusXml(
        string xml,
        Uri requestDirUri,
        Uri rootUri,
        List<string> warnings)
    {
        var list = new List<WebDavEntry>();
        if (string.IsNullOrWhiteSpace(xml)) return list;

        XDocument doc;
        try
        {
            doc = XDocument.Parse(xml, LoadOptions.None);
        }
        catch (System.Xml.XmlException ex)
        {
            warnings.Add($"Unable to parse WebDAV multistatus XML at '{requestDirUri.AbsolutePath}': {ex.Message}");
            return list;
        }

        var requestPathNorm = Uri.UnescapeDataString(requestDirUri.AbsolutePath).TrimEnd('/');

        foreach (var responseEl in doc.Descendants(DavNs + "response"))
        {
            var hrefRaw = responseEl.Element(DavNs + "href")?.Value?.Trim();
            if (string.IsNullOrWhiteSpace(hrefRaw)) continue;

            if (!Uri.TryCreate(requestDirUri, hrefRaw, out var itemUri)) continue;
            if (!IsConfinedToRoot(itemUri, rootUri))
            {
                warnings.Add($"Rejected out-of-scope WebDAV href '{hrefRaw}'.");
                continue;
            }

            var itemPathNorm = Uri.UnescapeDataString(itemUri.AbsolutePath).TrimEnd('/');
            if (itemPathNorm.Equals(requestPathNorm, StringComparison.OrdinalIgnoreCase))
            {
                // Skip self entry returned by Depth:1 PROPFIND
                continue;
            }

            var propEl = responseEl.Descendants(DavNs + "prop").FirstOrDefault();
            var isCollection = propEl?.Element(DavNs + "resourcetype")?.Element(DavNs + "collection") is not null ||
                               hrefRaw.EndsWith('/');

            long.TryParse(propEl?.Element(DavNs + "getcontentlength")?.Value, out var contentLength);
            var rawMod = propEl?.Element(DavNs + "getlastmodified")?.Value;
            var lastModIso = DateTimeOffset.TryParse(rawMod, out var parsedMod)
                ? parsedMod.ToUniversalTime().ToString("O")
                : DateTimeOffset.UtcNow.ToString("O");
            var contentType = propEl?.Element(DavNs + "getcontenttype")?.Value?.Trim();
            var etag = propEl?.Element(DavNs + "getetag")?.Value?.Trim().Trim('"');
            var ocPermissions = propEl?.Element(OcNs + "permissions")?.Value?.Trim();

            var shareTypes = propEl?.Element(OcNs + "share-types")?
                .Elements(OcNs + "share-type")
                .Select(static e => e.Value.Trim())
                .ToHashSet(StringComparer.Ordinal) ?? [];

            var hasPublicShareLink = shareTypes.Contains("3");
            var hasExternalShare = shareTypes.Contains("6") || shareTypes.Contains("4");

            list.Add(new WebDavEntry(
                Uri: itemUri,
                IsCollection: isCollection,
                ContentLength: contentLength,
                LastModifiedIso: lastModIso,
                ContentType: string.IsNullOrWhiteSpace(contentType) ? null : contentType,
                ETag: string.IsNullOrWhiteSpace(etag) ? null : etag,
                OcPermissions: string.IsNullOrWhiteSpace(ocPermissions) ? null : ocPermissions,
                HasPublicShareLink: hasPublicShareLink,
                HasExternalShare: hasExternalShare));
        }

        return list;
    }

    private static HttpRequestMessage CreatePropfindRequest(Uri uri, int depth, AuthenticationHeaderValue? auth)
    {
        var req = new HttpRequestMessage(PropfindMethod, uri)
        {
            Content = new StringContent(PropfindBody, Encoding.UTF8, "application/xml"),
        };
        req.Headers.Add("Depth", depth.ToString());
        if (auth is not null)
        {
            req.Headers.Authorization = auth;
        }

        return req;
    }

    private static (AuthenticationHeaderValue? AuthHeader, string IdentityLabel) ResolveAuthHeader(SourceSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.DelegatedTokenEnvVar))
        {
            var token = Environment.GetEnvironmentVariable(settings.DelegatedTokenEnvVar);
            if (!string.IsNullOrWhiteSpace(token))
            {
                return (new AuthenticationHeaderValue("Bearer", token.Trim()), $"bearer-env:{settings.DelegatedTokenEnvVar}");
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
            return (new AuthenticationHeaderValue("Basic", encoded), $"webdav-user:{username.Trim()}");
        }

        return (null, "anonymous-webdav");
    }

    private static bool IsConfinedToRoot(Uri candidate, Uri root)
    {
        if (!candidate.Scheme.Equals(root.Scheme, StringComparison.OrdinalIgnoreCase) ||
            !candidate.Host.Equals(root.Host, StringComparison.OrdinalIgnoreCase) ||
            candidate.Port != root.Port)
        {
            return false;
        }

        var rootPath = Uri.UnescapeDataString(root.AbsolutePath);
        if (!rootPath.EndsWith('/')) rootPath += "/";
        var candPath = Uri.UnescapeDataString(candidate.AbsolutePath);
        return candPath.Equals(rootPath.TrimEnd('/'), StringComparison.OrdinalIgnoreCase) ||
               candPath.StartsWith(rootPath, StringComparison.OrdinalIgnoreCase);
    }

    private static string GetRelativePathFromRoot(Uri itemUri, Uri rootUri)
    {
        var rootPath = Uri.UnescapeDataString(rootUri.AbsolutePath);
        if (!rootPath.EndsWith('/')) rootPath += "/";
        var itemPath = Uri.UnescapeDataString(itemUri.AbsolutePath);
        var rel = itemPath.StartsWith(rootPath, StringComparison.OrdinalIgnoreCase)
            ? itemPath[rootPath.Length..]
            : itemPath.TrimStart('/');
        return rel.TrimStart('/');
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
