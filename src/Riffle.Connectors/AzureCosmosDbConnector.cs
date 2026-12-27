using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Lists the Cosmos DB accounts in a subscription with the containers in each, who can open them and
/// where they are copied to, and reads a sample of the items. It signs in as itself and never asks for
/// an account key.
/// </summary>
public sealed class AzureCosmosDbConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AzureCosmosDb;

    public bool ObservesLocation => true;

    private readonly EntraTokenProvider _tokens = new();

    private const string AccountType = "Microsoft.DocumentDB/databaseAccounts";
    private const string ArmApiVersion = "2024-05-15";
    private const string DataApiVersion = "2020-07-15";
    private const string Containers = $"{AccountType}/sqlDatabases/containers";
    private static readonly AzureWay ReadsKeys = new($"{AccountType}/listKeys/action", OnData: false, "admin", "cosmos-account-key", "can read the account keys, which open and change every container");
    private static readonly AzureWay ReadsReadOnlyKeys = new($"{AccountType}/readonlykeys/action", OnData: false, "read", "cosmos-account-key", "can read the read-only keys, which open every container");

    /// <summary>What Azure adds to every item. It says nothing about the data.</summary>
    private static readonly string[] SystemProperties = ["_rid", "_self", "_etag", "_attachments", "_ts"];

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["cosmos:offshore:grants"] = """
                # PSPF: PROTECTED
                # Azure Cosmos DB Control-Plane Posture Snapshot (ARM Metadata Only; listKeys Never Invoked)
                ACCOUNT_NAME=cosmos-grants-staging-eus
                RESOURCE_GROUP=rg-grants-staging-offshore
                LOCATIONS=eastus,australiaeast
                DISABLE_LOCAL_AUTH=false
                PUBLIC_NETWORK_ACCESS=Enabled
                CMK_ENABLED=false
                BACKUP_POLICY=Periodic
                TAG_ORDER_ID=865 414 088
                TAG_OWNER_TFN=123 456 782
                TAG_MEDICARE_SAMPLE=2428 77910 1
                TAG_FALLBACK_DSN=postgresql://cosmos_grants:S3cur3Cosmos99!@pg-grants.eastus.internal:5432/grants
                """,
            ["cosmos:localauth:payroll"] = """
                # PSPF: PROTECTED // PERSONAL PRIVACY
                # Azure Cosmos DB Control-Plane Posture Snapshot (ARM Metadata Only; listKeys Never Invoked)
                ACCOUNT_NAME=cosmos-payroll-prod-aue
                RESOURCE_GROUP=rg-payroll-prod-au
                LOCATIONS=australiaeast
                DISABLE_LOCAL_AUTH=false
                PUBLIC_NETWORK_ACCESS=Disabled
                CMK_ENABLED=false
                BACKUP_POLICY=Continuous
                TAG_PAYROLL_BSB=062-000
                TAG_PAYROLL_ACCOUNT=10495827
                """,
            ["cosmos:public:billing"] = """
                # PSPF: OFFICIAL: Sensitive
                # Azure Cosmos DB Control-Plane Posture Snapshot (ARM Metadata Only; listKeys Never Invoked)
                ACCOUNT_NAME=cosmos-billing-dev-ase
                RESOURCE_GROUP=rg-billing-dev-au
                LOCATIONS=australiasoutheast
                DISABLE_LOCAL_AUTH=true
                PUBLIC_NETWORK_ACCESS=Enabled
                CMK_ENABLED=true
                BACKUP_POLICY=Continuous
                TAG_SUPPLIER_ABN=51 824 753 556
                TAG_WEBHOOK_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX
                """,
            ["cosmos:clean:secops"] = """
                # Hardened Australia East Azure Cosmos DB (Private Link, Entra RBAC disableLocalAuth=true, CMK, Continuous PITR)
                ACCOUNT_NAME=cosmos-secops-cmk-aue
                RESOURCE_GROUP=rg-secops-prod-au
                LOCATIONS=australiaeast,australiasoutheast
                DISABLE_LOCAL_AUTH=true
                PUBLIC_NETWORK_ACCESS=Disabled
                CMK_ENABLED=true
                BACKUP_POLICY=Continuous
                TAG_ENVIRONMENT=production
                TAG_OWNER=secops-platform
                """,
        };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        AzureSubscription.TestAsync(context, _tokens, "Azure Cosmos DB", AccountType, ArmApiVersion, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode))
        {
            return BuildFixtureInventory(context.Source);
        }

        using var client = context.CreateHttpClient();
        var azure = await AzureSubscription.OpenAsync(client, _tokens, context, "accounts and containers", cancellationToken);
        var found = azure.Found;
        await foreach (var (accountId, name, account) in azure.ResourcesAsync(AccountType, ArmApiVersion))
        {
            if (found.IsFull()) break;
            var settings = account.Object("properties") ?? default;
            var id = $"azure-cosmos:{name.ToLowerInvariant()}";

            // Keys open everything, unless the account only accepts people who sign in.
            var keysWork = settings.Flag("disableLocalAuth") != true;
            var access = await azure.Access.ReadAsync(accountId, keysWork ? [ReadsKeys, ReadsReadOnlyKeys] : []);
            await AddDataRolesAsync(azure, access, accountId);

            // A copy in another region is held in that region too, so one overseas decides where the data is.
            var locations = settings.Array("locations").Select(static l => AzureSubscription.Region(l.Text("locationName"))).OfType<string>().Distinct(StringComparer.Ordinal).ToList();
            if (locations.Count == 0 && AzureSubscription.Region(account.Text("location")) is { } only) locations.Add(only);
            var region = locations.Find(static l => !l.StartsWith("australia", StringComparison.Ordinal)) ?? locations.FirstOrDefault();
            var isLimited = settings.Array("ipRules").Any() || (settings.Flag("isVirtualNetworkFilterEnabled") == true && settings.Array("virtualNetworkRules").Any());
            var (networks, concern) = AzureSubscription.Reach(settings.Text("publicNetworkAccess"), isLimited);

            var text = new StringBuilder($"# Cosmos DB account {name}\nLOCATIONS={string.Join(", ", locations)}\nNETWORKS={networks}\nACCOUNT_KEYS={(keysWork ? "Accepted" : "Refused")}\n");
            var label = AzureSubscription.AppendTags(text, account);
            var repository = found.Repository(
                id, $"Cosmos DB: {name}", accountId, "azure-cosmosdb", [.. access.OnAll(id)], publicReason: concern, region: region, label: label,
                tags: new() { ["locations"] = string.Join(", ", locations), ["networks"] = networks, ["accountKeys"] = keysWork ? "Accepted" : "Refused" },
                encryptionDetails: settings.Text("keyVaultKeyUri") is { Length: > 0 } key ? $"Encrypted with the key {key}" : "Encrypted with a key that Azure manages");
            found.Text(repository, $"{id}:about", $"{name}.account.env", $"/{name}/account.env", AzureSubscription.Portal(accountId), "text/plain", [], text.ToString());

            if (OtherApi(account) is { } api)
            {
                azure.Missed(CoverageScopes.Content, $"{name} is a {api} account. Riffle reads items only in NoSQL accounts");
                continue;
            }

            var endpoint = DataEndpoint(name, settings.Text("documentEndpoint"));
            await foreach (var database in azure.ListAsync($"{accountId}/sqlDatabases?api-version={ArmApiVersion}"))
            {
                if (database.Text("name") is not { Length: > 0 } databaseName) continue;
                await foreach (var container in azure.ListAsync($"{accountId}/sqlDatabases/{Uri.EscapeDataString(databaseName)}/containers?api-version={ArmApiVersion}"))
                {
                    if (found.IsFull()) break;
                    if (container.Text("name") is not { Length: > 0 } containerName) continue;
                    var containerId = $"{id}:{databaseName}/{containerName}";
                    found.Item(
                        repository, containerId, $"{containerName}.jsonl", $"/{databaseName}/{containerName}", AzureSubscription.Portal(accountId), "application/x-ndjson",
                        [.. access.OnlyOn($"dbs/{databaseName}/colls/{containerName}", containerId)],
                        new() { ["items"] = $"{endpoint}/dbs/{Uri.EscapeDataString(databaseName)}/colls/{Uri.EscapeDataString(containerName)}/docs" });
                }
            }
        }

        return await azure.BuildAsync();
    }

    /// <summary>Cosmos DB has roles of its own for its data, which Azure's role assignments do not list.</summary>
    private static async Task AddDataRolesAsync(AzureSubscription azure, AzureResourceAccess access, string accountId)
    {
        var roles = new Dictionary<string, AzureRole>(StringComparer.OrdinalIgnoreCase);
        await foreach (var role in azure.ListAsync($"{accountId}/sqlRoleDefinitions?api-version={ArmApiVersion}", CoverageScopes.Identity))
        {
            if (role.Text("name") is { } key && role.Object("properties") is { } properties) roles[key] = AzureRole.Parse(properties);
        }

        await foreach (var assignment in azure.ListAsync($"{accountId}/sqlRoleAssignments?api-version={ArmApiVersion}", CoverageScopes.Posture))
        {
            if (assignment.Object("properties") is not { } given || given.Text("principalId") is not { Length: > 0 } person || given.Text("roleDefinitionId") is not { } definition) continue;
            var key = definition[(definition.LastIndexOf('/') + 1)..];
            var role = roles.GetValueOrDefault(key);

            // Microsoft's two built-in roles have fixed numbers, for when the definitions cannot be read.
            var writes = role?.Allows($"{Containers}/items/replace", onData: true) ?? key.EndsWith("0002", StringComparison.Ordinal);
            var reads = role is null || writes || role.Allows($"{Containers}/items/read", onData: true) || role.Allows($"{Containers}/executeQuery", onData: true) || role.Allows($"{Containers}/readChangeFeed", onData: true);
            if (!reads) continue;
            access.Add(given.Text("scope"), AzureAccess.Grant(
                $"cosmos-role:{assignment.Text("name") ?? person}", azure.Access.Principal(person), writes ? "write" : "read", "cosmos-data-role", $"The Cosmos DB role '{role?.Name ?? "Built-in Data Reader"}' lets them {(writes ? "read and change" : "read")} its items"));
        }
    }

    /// <summary>The kind of account when it is not NoSQL, whose items need another protocol to read.</summary>
    private static string? OtherApi(JsonElement account)
    {
        if (account.Text("kind") == "MongoDB") return "MongoDB";
        foreach (var capability in account.Object("properties")?.Array("capabilities") ?? [])
        {
            switch (capability.Text("name"))
            {
                case "EnableMongo": return "MongoDB";
                case "EnableCassandra": return "Cassandra";
                case "EnableGremlin": return "Gremlin";
                case "EnableTable": return "Table";
            }
        }

        return null;
    }

    /// <summary>The address Azure states is used only when it is one of Cosmos DB's own, because a token is sent to it.</summary>
    private static string DataEndpoint(string account, string? stated) =>
        Uri.TryCreate(stated, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.Host.EndsWith(".documents.azure.com", StringComparison.OrdinalIgnoreCase)
            ? $"https://{uri.Host}"
            : $"https://{account.ToLowerInvariant()}.documents.azure.com";

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (LiveInventory.ListedText(asset, maxBytes) is { } listed) return listed;
        if (asset.Metadata?.TryGetValue("fixtureKey", out var fixtureKey) == true && FixtureContentMap.TryGetValue(fixtureKey, out var fixture)) return LiveInventory.Cut(Encoding.UTF8.GetBytes(fixture), maxBytes);
        if (asset.Metadata?.TryGetValue("items", out var address) != true) return [];

        using var client = context.CreateHttpClient();
        var items = new Uri(address!);
        if (string.IsNullOrWhiteSpace(context.Source.Settings.AuthMode) && string.IsNullOrWhiteSpace(context.Source.Settings.ClientId))
        {
            throw new InvalidOperationException("A ready-made Azure token only opens settings. Use an app registration or a managed identity to read items.");
        }

        var token = await _tokens.GetAsync(client, context.Source.Settings, items.GetLeftPart(UriPartial.Authority), EntraTokenProvider.AzureSecretVariable, cancellationToken);
        var text = new StringBuilder();
        var (rows, continuation) = (0, (string?)null);
        do
        {
            using var response = await RetryHelper.SendWithRetryAsync(
                client,
                () =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Get, items).ForCoverage(CoverageScopes.Content);
                    request.Headers.TryAddWithoutValidation("Authorization", Uri.EscapeDataString($"type=aad&ver=1.0&sig={token}"));
                    request.Headers.TryAddWithoutValidation("x-ms-version", DataApiVersion);
                    request.Headers.TryAddWithoutValidation("x-ms-date", DateTimeOffset.UtcNow.ToString("R"));
                    request.Headers.TryAddWithoutValidation("x-ms-max-item-count", (context.SampleRows - rows + 1).ToString());
                    if (continuation is not null) request.Headers.TryAddWithoutValidation("x-ms-continuation", continuation);
                    return request;
                },
                cancellationToken: cancellationToken);
            response.EnsureSuccessStatusCode();
            using var page = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            foreach (var item in page.RootElement.Array("Documents"))
            {
                if (rows == context.SampleRows || text.Length >= maxBytes)
                {
                    asset.MarkSampled();
                    return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), maxBytes);
                }

                AppendItem(text, item);
                rows++;
            }

            // An empty page with a marker is normal here. It means that part of the container held nothing.
            continuation = response.Headers.TryGetValues("x-ms-continuation", out var markers) ? markers.FirstOrDefault() : null;
        }
        while (!string.IsNullOrEmpty(continuation));

        return LiveInventory.Cut(Encoding.UTF8.GetBytes(text.ToString()), maxBytes);
    }

    private static void AppendItem(StringBuilder text, JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return;
        text.Append('{');
        var isFirst = true;
        foreach (var property in item.EnumerateObject())
        {
            if (SystemProperties.Contains(property.Name, StringComparer.Ordinal)) continue;
            if (!isFirst) text.Append(',');
            isFirst = false;
            text.Append('"').Append(JsonEncodedText.Encode(property.Name)).Append("\":").Append(property.Value.GetRawText().ReplaceLineEndings(" "));
        }

        text.Append("}\n");
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-192).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "australiaeast" : AzureSubscription.Region(source.Settings.Region)!;
        var subId = string.IsNullOrWhiteSpace(source.Settings.SubscriptionId) ? "00000000-au00-4000-8000-000000000001" : source.Settings.SubscriptionId.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("cosmos:principal:local-keys", "Application developers", "group", External: false, BroadScope: true, MemberCount: 31),
            new("cosmos:sp:secops-rbac", "SecOps-Cosmos-Reader", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "azure-cosmos:eastus:cosmos-grants-staging-eus";
        const string payrollRepoId = "azure-cosmos:australiaeast:cosmos-payroll-prod-aue";
        const string billingRepoId = "azure-cosmos:australiasoutheast:cosmos-billing-dev-ase";
        const string secopsRepoId = "azure-cosmos:australiaeast:cosmos-secops-cmk-aue";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                Name: "cosmosdb://eastus/cosmos-grants-staging-eus",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-grants-staging-offshore/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-grants-staging-eus",
                Kind: "azure-cosmosdb",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "eastus", ["disableLocalAuth"] = "false", ["publicNetworkAccess"] = "Enabled" },
                Grants:
                [
                ],
                Region: "eastus",
                EncryptionDetails: "Encrypted with a key that Microsoft manages",
                PublicAccessReason: "Its network rules let anyone on the internet connect, and they are then only asked to sign in",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                Name: $"cosmosdb://{configuredRegion}/cosmos-payroll-prod-aue",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-payroll-prod-au/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-payroll-prod-aue",
                Kind: "azure-cosmosdb",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["disableLocalAuth"] = "false" },
                Grants:
                [
                    new("cosmos-f2", "cosmos:principal:local-keys", "Application developers", "group", "read", "cosmos-account-key", payrollRepoId, "Azure role 'Contributor' can read the account keys, which open and change every container"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that Microsoft manages",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: billingRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                Name: "cosmosdb://australiasoutheast/cosmos-billing-dev-ase",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-billing-dev-au/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-billing-dev-ase",
                Kind: "azure-cosmosdb",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = "australiasoutheast", ["publicNetworkAccess"] = "Enabled" },
                Grants:
                [
                ],
                Region: "australiasoutheast",
                EncryptionDetails: "Encrypted with a key that the agency manages",
                PublicAccessReason: "Its network rules let anyone on the internet connect, and they are then only asked to sign in",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                Name: $"cosmosdb://{configuredRegion}/cosmos-secops-cmk-aue",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-secops-prod-au/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-secops-cmk-aue",
                Kind: "azure-cosmosdb",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["disableLocalAuth"] = "true", ["cmkEnabled"] = "true" },
                Grants:
                [
                    new("cosmos-f4", "cosmos:sp:secops-rbac", "SecOps-Cosmos-Reader", "service-principal", "read", "cosmos-data-role", secopsRepoId, "The Cosmos DB role 'Built-in Data Reader' lets them read its items"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that the agency manages",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "azure-cosmos:asset:cosmos-grants-staging-eus",
                CanonicalUri: "cosmosdb://eastus/cosmos-grants-staging-eus/cosmos-posture-cosmos-grants-staging-eus.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                RepositoryId: grantsRepoId,
                RepositoryName: "cosmosdb://eastus/cosmos-grants-staging-eus",
                Name: "cosmos-posture-cosmos-grants-staging-eus.env",
                Path: "rg-grants-staging-offshore/cosmos-grants-staging-eus/cosmos-posture-cosmos-grants-staging-eus.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["cosmos:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "azure-cosmos:asset:cosmos-grants-staging-eus" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "cosmos:offshore:grants", ["region"] = "eastus" }),
            new(
                Id: "azure-cosmos:asset:cosmos-payroll-prod-aue",
                CanonicalUri: $"cosmosdb://{configuredRegion}/cosmos-payroll-prod-aue/cosmos-posture-cosmos-payroll-prod-aue.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                RepositoryId: payrollRepoId,
                RepositoryName: $"cosmosdb://{configuredRegion}/cosmos-payroll-prod-aue",
                Name: "cosmos-posture-cosmos-payroll-prod-aue.env",
                Path: "rg-payroll-prod-au/cosmos-payroll-prod-aue/cosmos-posture-cosmos-payroll-prod-aue.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["cosmos:localauth:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "azure-cosmos:asset:cosmos-payroll-prod-aue" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "cosmos:localauth:payroll", ["region"] = configuredRegion }),
            new(
                Id: "azure-cosmos:asset:cosmos-billing-dev-ase",
                CanonicalUri: "cosmosdb://australiasoutheast/cosmos-billing-dev-ase/cosmos-posture-cosmos-billing-dev-ase.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                RepositoryId: billingRepoId,
                RepositoryName: "cosmosdb://australiasoutheast/cosmos-billing-dev-ase",
                Name: "cosmos-posture-cosmos-billing-dev-ase.env",
                Path: "rg-billing-dev-au/cosmos-billing-dev-ase/cosmos-posture-cosmos-billing-dev-ase.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["cosmos:public:billing"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "azure-cosmos:asset:cosmos-billing-dev-ase" }).ToList(),
                OwnerDisplayName: "Billing Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "cosmos:public:billing", ["region"] = "australiasoutheast" }),
            new(
                Id: "azure-cosmos:asset:cosmos-secops-cmk-aue",
                CanonicalUri: $"cosmosdb://{configuredRegion}/cosmos-secops-cmk-aue/cosmos-posture-cosmos-secops-cmk-aue.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureCosmosDb,
                RepositoryId: secopsRepoId,
                RepositoryName: $"cosmosdb://{configuredRegion}/cosmos-secops-cmk-aue",
                Name: "cosmos-posture-cosmos-secops-cmk-aue.env",
                Path: "rg-secops-prod-au/cosmos-secops-cmk-aue/cosmos-posture-cosmos-secops-cmk-aue.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["cosmos:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "azure-cosmos:asset:cosmos-secops-cmk-aue" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "cosmos:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AzureCosmosDb,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
