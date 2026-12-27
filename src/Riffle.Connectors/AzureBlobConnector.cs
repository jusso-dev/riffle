using System.Net.Http.Headers;
using System.Text.Json;
using System.Xml.Linq;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Azure Blob Storage connector using Native AOT-clean Entra/IMDS,
/// Azure Resource Manager (ARM), RBAC role assignment mapping, and Blob REST APIs,
/// alongside deterministic Australian fixture mode.
/// </summary>
public sealed class AzureBlobConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.AzureBlob;

    public bool ObservesLocation => true;

    private const string Blobs = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs";
    private static readonly AzureWay OwnsBlobs = new($"{Blobs}/manageOwnership/action", OnData: true, "admin", "rbac-role", "grants admin access to blobs");
    private static readonly AzureWay WritesBlobs = new($"{Blobs}/write", OnData: true, "write", "rbac-role", "grants write access to blobs");
    private static readonly AzureWay ReadsBlobs = new($"{Blobs}/read", OnData: true, "read", "rbac-role", "grants read access to blobs");
    private static readonly AzureWay ReadsKeys = new("Microsoft.Storage/storageAccounts/listKeys/action", OnData: false, "admin", "storage-account-key", "can read the account keys, which open every container");

    private const string StorageApiVersion = "2023-11-03";
    private const int ContainerConcurrency = 6;

    private readonly EntraTokenProvider _tokens = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["azure:intake:health-csv"] = FixturePayloads.CitizenIntakeHealthCsv,
        ["azure:intake:cabinet"] = FixturePayloads.CabinetBriefingProtected,
        ["azure:vault:faq"] = FixturePayloads.PublicAgencyFaq,
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        AzureSubscription.TestAsync(context, _tokens, "Azure Blob Storage", "Microsoft.Storage/storageAccounts", "2023-05-01", cancellationToken);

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

        if (asset.Metadata is null || !asset.Metadata.TryGetValue("blobUrl", out var blobUrl))
        {
            return [];
        }

        // Reading an archived blob needs it to be rehydrated first, which a read-only scanner must not start.
        if (asset.Metadata.GetValueOrDefault("accessTier") == "Archive")
        {
            throw new InvalidOperationException("The blob is in the Archive tier and would have to be rehydrated first.");
        }

        using var client = context.CreateHttpClient();
        using var storage = StorageClient(client, context.Source.Settings, new Uri(blobUrl).GetLeftPart(UriPartial.Authority));
        using var response = await storage.SendAsync(blobUrl, CoverageScopes.Content, cancellationToken, request =>
        {
            request.Headers.TryAddWithoutValidation("x-ms-version", StorageApiVersion);
            request.Headers.TryAddWithoutValidation("x-ms-range", $"bytes={from}-{from + Math.Max(0, length - 1)}");
        });
        response.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadPartAsync(response, from, length, cancellationToken);
    }

    private EntraRestClient StorageClient(HttpClient client, SourceSettings settings, string endpoint) =>
        new(client, _tokens, settings, endpoint, "https://storage.azure.com", EntraTokenProvider.AzureSecretVariable);

    private sealed record StorageAccount(
        string Id,
        string Name,
        string Endpoint,
        string? Location,
        bool AllowsPublicAccess,
        bool HttpsOnly,
        string MinimumTls,
        bool SharedKeysAllowed,
        string? DeclaredClassification);

    private sealed record ContainerResult(RepositoryRecord Repository, List<DiscoveredAsset> Assets, List<CoverageGap> Gaps, List<string> Warnings);

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var subscription = settings.SubscriptionId ?? throw new InvalidOperationException("Azure live mode requires Settings.SubscriptionId.");
        using var client = context.CreateHttpClient();
        using var arm = EntraRestClient.ForArm(client, _tokens, settings);
        var directory = new EntraDirectory();
        var access = new AzureAccess(directory, (path, scope) => arm.ListAsync(path, scope, ct));
        var warnings = new List<string>();

        var accounts = await ListAccountsAsync(arm, settings, subscription, ct);
        if (accounts.Count > 0) await access.LoadRolesAsync(subscription);

        var containers = new List<(StorageAccount Account, AzureResourceAccess Access, JsonElement Container)>();
        foreach (var account in accounts)
        {
            if (!account.HttpsOnly)
            {
                warnings.Add($"Azure Storage Account '{account.Name}' allows non-HTTPS traffic (supportsHttpsTrafficOnly=false).");
            }

            if (account.MinimumTls is "TLS1_0" or "TLS1_1")
            {
                warnings.Add($"Azure Storage Account '{account.Name}' permits deprecated TLS version '{account.MinimumTls}' (ISM-1139 asks for the latest version).");
            }

            var accountAccess = await access.ReadAsync(account.Id, account.SharedKeysAllowed ? [OwnsBlobs, ReadsKeys, WritesBlobs, ReadsBlobs] : [OwnsBlobs, WritesBlobs, ReadsBlobs]);
            await foreach (var container in arm.ListAsync($"{account.Id}/blobServices/default/containers?api-version=2023-05-01", CoverageScopes.Inventory, ct))
            {
                containers.Add((account, accountAccess, container));
            }
        }

        var results = await BoundedConcurrency.MapAsync(
            containers,
            ContainerConcurrency,
            (item, _, token) => ScanContainerAsync(context, client, directory, item.Account, item.Access, item.Container, token),
            ct);

        // Names and group members come from Microsoft Graph, which the scanner may not be allowed to use.
        // Access is still reported without it, by object identifier.
        if (access.ObjectIds.Count > 0)
        {
            using var graph = EntraRestClient.ForGraph(client, _tokens, settings, EntraTokenProvider.AzureSecretVariable);
            await directory.ResolveNamesAsync(graph, access.ObjectIds, ct);
            await directory.ExpandGroupsAsync(graph, ct);
        }

        return directory.Complete(new ConnectorInventory(
            ConnectorType: ConnectorTypes.AzureBlob,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: [],
            Repositories: results.Select(static r => r.Repository).ToList(),
            Assets: results.SelectMany(static r => r.Assets).ToList(),
            Warnings: [.. warnings, .. results.SelectMany(static r => r.Warnings)],
            Gaps: results.SelectMany(static r => r.Gaps).ToList()));
    }

    private static async Task<List<StorageAccount>> ListAccountsAsync(EntraRestClient arm, SourceSettings settings, string subscription, CancellationToken ct)
    {
        var accounts = new List<StorageAccount>();
        await foreach (var element in arm.ListAsync(
            $"/subscriptions/{Uri.EscapeDataString(subscription)}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01", CoverageScopes.Inventory, ct, required: true))
        {
            if (element.Text("id") is not { } id || element.Text("name") is not { } name) continue;
            if (settings.StorageAccountAllowlist is { Count: > 0 } allow && !allow.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;

            // Azure treats a missing value as allowed for each of these.
            var properties = element.Object("properties");
            accounts.Add(new StorageAccount(
                id,
                name,
                BlobEndpoint(name, properties?.Object("primaryEndpoints")?.Text("blob")),
                element.Text("location"),
                AllowsPublicAccess: properties?.Flag("allowBlobPublicAccess") ?? true,
                HttpsOnly: properties?.Flag("supportsHttpsTrafficOnly") ?? true,
                MinimumTls: properties?.Text("minimumTlsVersion") ?? "TLS1_2",
                SharedKeysAllowed: properties?.Flag("allowSharedKeyAccess") ?? true,
                DeclaredClassification: ReadDeclaredClassification(element.Object("tags"))));
        }

        return accounts;
    }

    /// <summary>Some accounts use a zone-specific hostname, so the endpoint Azure states is preferred.</summary>
    private static string BlobEndpoint(string account, string? stated) =>
        Uri.TryCreate(stated, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
        (uri.Host.EndsWith(".blob.core.windows.net", StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith(".blob.storage.azure.net", StringComparison.OrdinalIgnoreCase))
            ? uri.GetLeftPart(UriPartial.Authority)
            : $"https://{account}.blob.core.windows.net";

    private static string? ReadDeclaredClassification(JsonElement? tags) =>
        tags?.EnumerateObject()
            .Where(static t => t.Value.ValueKind == JsonValueKind.String && t.Name.ToUpperInvariant() is "PSPF" or "CLASSIFICATION" or "DATACLASSIFICATION")
            .Select(static t => PspfLevels.TryParseLabel(t.Value.GetString()))
            .FirstOrDefault(static level => level is not null);

    private async Task<ContainerResult> ScanContainerAsync(
        ConnectorContext context,
        HttpClient client,
        EntraDirectory directory,
        StorageAccount account,
        AzureResourceAccess access,
        JsonElement container,
        CancellationToken ct)
    {
        var containerName = container.Text("name") ?? string.Empty;
        var repoId = $"azure:blob:{account.Name}/{containerName}";
        var gaps = new List<CoverageGap>();
        var warnings = new List<string>();
        var grants = access.OnAll(repoId).Concat(access.OnlyOn($"blobServices/default/containers/{containerName}", repoId)).ToList();

        var publicAccess = container.Object("properties")?.Text("publicAccess") ?? "None";
        var isPublic = account.AllowsPublicAccess && !publicAccess.Equals("None", StringComparison.OrdinalIgnoreCase);
        if (isPublic)
        {
            const string anonymousId = "azure:anonymous:public-container";
            directory.Principals.TryAdd(anonymousId, new PrincipalRecord(anonymousId, "Anonymous Public Blob Reader", "anonymous", External: true, BroadScope: true));
            grants.Add(new AccessGrant(
                Id: $"azure-pub:{repoId}",
                PrincipalId: anonymousId,
                PrincipalName: "Anonymous Public Blob Reader",
                PrincipalType: "anonymous",
                Permission: "read",
                Mechanism: "container-public-access",
                TargetResourceId: repoId,
                Summary: $"Azure container allows anonymous '{publicAccess}' public read access",
                External: true,
                Anonymous: true));
        }

        var repository = new RepositoryRecord(
            Id: repoId,
            SourceId: context.Source.Id,
            ConnectorType: ConnectorTypes.AzureBlob,
            Name: $"{account.Name}/{containerName}",
            Location: $"{account.Endpoint}/{containerName}",
            Kind: "azure-container",
            Encrypted: account.HttpsOnly,
            PublicAccessEnabled: isPublic,
            Managed: true,
            Tags: new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["location"] = account.Location ?? "unknown",
                ["account"] = account.Name,
                ["httpsOnly"] = account.HttpsOnly ? "true" : "false",
                ["minTlsVersion"] = account.MinimumTls,
                ["allowSharedKeyAccess"] = account.SharedKeysAllowed ? "true" : "false",
            },
            Grants: grants,
            Region: account.Location,
            EncryptionDetails: account.HttpsOnly
                ? $"Azure Storage Service Encryption (AES-256, HTTPS-only, {account.MinimumTls})"
                : "Azure Storage Account allows plaintext HTTP transport (supportsHttpsTrafficOnly=false)",
            PublicAccessReason: isPublic ? $"Container publicAccess='{publicAccess}'" : null,
            DeclaredClassification: account.DeclaredClassification);

        using var storage = StorageClient(client, context.Source.Settings, account.Endpoint);
        var assets = new List<DiscoveredAsset>();
        string? marker = null;
        do
        {
            var path = $"/{Uri.EscapeDataString(containerName)}?restype=container&comp=list&maxresults=5000{(string.IsNullOrEmpty(marker) ? string.Empty : $"&marker={Uri.EscapeDataString(marker)}")}";
            using var response = await storage.SendAsync(path, CoverageScopes.Inventory, ct, static request => request.Headers.TryAddWithoutValidation("x-ms-version", StorageApiVersion));
            if (!response.IsSuccessStatusCode)
            {
                warnings.Add($"Could not list blobs in {repository.Name} (HTTP {(int)response.StatusCode})");
                break;
            }

            var doc = XDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            foreach (var blob in doc.Descendants().Where(static e => e.Name.LocalName == "Blob"))
            {
                var properties = Child(blob, "Properties");

                // Accounts with a hierarchical namespace list folders as if they were blobs.
                if (Child(blob, "Name")?.Value is not { Length: > 0 } blobName || Child(properties, "ResourceType")?.Value == "directory") continue;
                if (assets.Count >= context.MaxItemsPerRepository) break;

                var blobUrl = $"{account.Endpoint}/{Uri.EscapeDataString(containerName)}/{string.Join('/', blobName.Split('/').Select(Uri.EscapeDataString))}";
                var fileName = Path.GetFileName(blobName);
                var metadata = new Dictionary<string, string>(StringComparer.Ordinal) { ["blobUrl"] = blobUrl };
                if (Child(properties, "AccessTier")?.Value is { } tier) metadata["accessTier"] = tier;

                assets.Add(new DiscoveredAsset(
                    Id: $"{repoId}/{blobName}",
                    CanonicalUri: blobUrl,
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.AzureBlob,
                    RepositoryId: repoId,
                    RepositoryName: repository.Name,
                    Name: fileName,
                    Path: blobName,
                    MimeType: LocalFilesystemConnector.InferMimeType(Path.GetExtension(fileName)),
                    SizeBytes: long.TryParse(Child(properties, "Content-Length")?.Value, out var size) ? size : 0L,
                    LastModifiedAt: (DateTimeOffset.TryParse(Child(properties, "Last-Modified")?.Value, out var modified) ? modified.ToUniversalTime() : DateTimeOffset.UtcNow).ToString("O"),
                    Grants: [],
                    Encrypted: account.HttpsOnly,
                    Metadata: metadata));
            }

            marker = doc.Descendants().FirstOrDefault(static e => e.Name.LocalName == "NextMarker")?.Value;
            if (!string.IsNullOrEmpty(marker) && assets.Count >= context.MaxItemsPerRepository)
            {
                gaps.Add(context.ListingStoppedAtLimit(repository.Name));
                break;
            }
        }
        while (!string.IsNullOrEmpty(marker));

        return new ContainerResult(repository, assets, gaps, warnings);
    }

    private static XElement? Child(XElement? element, string name) => element?.Elements().FirstOrDefault(e => e.Name.LocalName == name);

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId)
    {
        var now = DateTimeOffset.UtcNow;
        var recentDate = now.AddDays(-5).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("azure:anonymous:public-container", "Anonymous Public Blob Reader", "anonymous", External: true, BroadScope: true),
            new("azure:group:service-desk-all", "Entra Group: Citizen-Service-Desk-All", "group", MemberIds: ["azure:user:maya.patel"], MemberCount: 145, BroadScope: true),
            new("azure:user:maya.patel", "Maya Patel (Service Desk Lead)", "user", Email: "maya.patel@agency.gov.au"),
        };

        const string intakeRepoId = "azure:blob:agencyauintake/citizen-intake-staging";
        const string vaultRepoId = "azure:blob:agencyauintake/public-forms-archive";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: intakeRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AzureBlob,
                Name: "agencyauintake/citizen-intake-staging",
                Location: "https://agencyauintake.blob.core.windows.net/citizen-intake-staging",
                Kind: "azure-container",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["location"] = "australiaeast" },
                Grants:
                [
                    new("az-g1", "azure:anonymous:public-container", "Anonymous Public Blob Reader", "anonymous", "read", "container-public-access", intakeRepoId, "Azure Blob container publicAccess='Container' enabled", External: true, Anonymous: true),
                    new("az-g2", "azure:group:service-desk-all", "Entra Group: Citizen-Service-Desk-All", "group", "write", "rbac-role", intakeRepoId, "Azure RBAC 'Storage Blob Data Contributor' assigned to 145-member group"),
                ],
                Region: "australiaeast",
                EncryptionDetails: "Azure Storage Service Encryption (AES-256, Australia East)",
                PublicAccessReason: "Container public access level set to 'Container'",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: vaultRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AzureBlob,
                Name: "agencyauintake/public-forms-archive",
                Location: "https://agencyauintake.blob.core.windows.net/public-forms-archive",
                Kind: "azure-container",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["location"] = "australiaeast" },
                Grants:
                [
                    new("az-g3", "azure:user:maya.patel", "Maya Patel (Service Desk Lead)", "user", "read", "rbac-role", vaultRepoId, "Azure RBAC 'Storage Blob Data Reader'"),
                ],
                Region: "australiaeast",
                EncryptionDetails: "Azure Storage Service Encryption (AES-256)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "azure:asset:citizen-intake-health",
                CanonicalUri: "https://agencyauintake.blob.core.windows.net/citizen-intake-staging/uploads/citizen-health-intake.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AzureBlob,
                RepositoryId: intakeRepoId,
                RepositoryName: "agencyauintake/citizen-intake-staging",
                Name: "citizen-health-intake.csv",
                Path: "uploads/citizen-health-intake.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.CitizenIntakeHealthCsv).Length,
                LastModifiedAt: recentDate,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "azure:asset:citizen-intake-health" }).ToList(),
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "azure:intake:health-csv" }),
            new(
                Id: "azure:asset:spilled-cabinet-brief",
                CanonicalUri: "https://agencyauintake.blob.core.windows.net/citizen-intake-staging/misc/PROTECTED-Hosting-Brief.txt",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AzureBlob,
                RepositoryId: intakeRepoId,
                RepositoryName: "agencyauintake/citizen-intake-staging",
                Name: "PROTECTED-Hosting-Brief.txt",
                Path: "misc/PROTECTED-Hosting-Brief.txt",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.CabinetBriefingProtected).Length,
                LastModifiedAt: recentDate,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "azure:asset:spilled-cabinet-brief" }).ToList(),
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "azure:intake:cabinet" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AzureBlob,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
