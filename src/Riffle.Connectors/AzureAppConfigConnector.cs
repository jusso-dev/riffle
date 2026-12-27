using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads the settings kept in one Azure App Configuration store. References to Key Vault are left
/// alone, because the secret itself is not here. Given the subscription, it also finds out who can read
/// the store and where it is.
/// </summary>
public sealed class AzureAppConfigConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AzureAppConfig;

    public bool ObservesLocation => true;

    private const string StoreType = "Microsoft.AppConfiguration/configurationStores";
    private const string TokenResource = "https://azconfig.io";
    private const string TokenVariable = "RIFFLE_AZURE_APPCONFIG_TOKEN";
    private const string VaultReference = "keyvaultref+json";
    private static readonly AzureWay[] ByRole =
    [
        new($"{StoreType}/keyValues/write", OnData: true, "write", "rbac-role", "can read and change the settings"),
        new($"{StoreType}/keyValues/read", OnData: true, "read", "rbac-role", "can read the settings"),
    ];

    private static readonly AzureWay ByKey = new($"{StoreType}/listKeys/action", OnData: false, "admin", "appconfig-access-key", "can read the access keys, which open and change every setting");

    private readonly EntraTokenProvider _tokens = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["appconfig:offshore:grants"] =
            "# Azure App Configuration Label: grants-staging (Region: eastus, PublicNetworkAccess=Enabled, Plaintext KV)\n" +
            "ORDER_ID=865 414 088\n" +
            "DEFAULT_TFN=123 456 782\n" +
            "MEDICARE_SAMPLE=2428 77910 1\n" +
            "SQL_CONNECTION=Server=sql-grants-us.database.windows.net;Database=Grants;User Id=svc_grants;Password=S3cur3AzCfg99!;\n",
        ["appconfig:broad:payroll"] =
            "# PROTECTED // PERSONAL PRIVACY\n" +
            "PAYROLL_BSB=062-000\n" +
            "PAYROLL_ACCOUNT=10482931\n" +
            "STORAGE_CONN=DefaultEndpointsProtocol=https;AccountName=agencypayrollsyd;Acco" + "untKey=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2mN5pQ8rS1tV4wX7yZ0aB3cD5eF7gH9jK1mN3pQ5rS7tV9w==;EndpointSuffix=core.windows.net\n",
        ["appconfig:ext:billing"] =
            "# OFFICIAL: Sensitive\n" +
            "SUPPLIER_ABN=51 824 753 556\n" +
            "STRIPE_WEBHOOK_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\n",
        ["appconfig:clean:secops"] =
            "# Scoped Australia East App Configuration (Private Endpoint, Local Auth Disabled, Key Vault References Only)\n" +
            "LOG_LEVEL=Information\n" +
            "ENABLE_TELEMETRY_SCRUBBING=true\n",
    };

    public static Uri ResolveEndpoint(SourceSettings settings) =>
        WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "Azure App Configuration", async client =>
        {
            var (api, endpoint) = await OpenAsync(client, context, cancellationToken);
            await foreach (var _ in api.ListAsync(new Uri(endpoint, "kv?api-version=1.0"), PagedApi.In("items"), NextPage.None, cancellationToken, required: true)) break;
            return endpoint.Host;
        }, cancellationToken);

    private async Task<(PagedApi Api, Uri Endpoint)> OpenAsync(HttpClient client, ConnectorContext context, CancellationToken ct)
    {
        var endpoint = ResolveEndpoint(context.Source.Settings);
        var (token, _) = await _tokens.GetWithEnvironmentTokenAsync(client, context.Source.Settings, TokenResource, TokenVariable, ct);
        return (new PagedApi(client, context, uri =>
        {
            var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            return request;
        }), endpoint);
    }

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var settings = context.Source.Settings;
        using var client = context.CreateHttpClient();
        var (api, endpoint) = await OpenAsync(client, context, cancellationToken);
        var id = $"azure-appcfg:{endpoint.Host}";

        // The store does not say who can read it. Azure Resource Manager does.
        AzureSubscription? azure = null;
        (string Id, JsonElement Store)? known = null;
        if (!string.IsNullOrWhiteSpace(settings.SubscriptionId) && !(string.IsNullOrWhiteSpace(settings.AuthMode) && string.IsNullOrWhiteSpace(settings.ClientId)))
        {
            azure = await AzureSubscription.OpenAsync(client, _tokens, context with { Source = context.Source with { Settings = settings with { EndpointUrl = null } } }, "groups of settings", cancellationToken);
            await foreach (var (storeId, _, store) in azure.ResourcesAsync(StoreType, "2024-05-01"))
            {
                if (Uri.TryCreate(store.Object("properties")?.Text("endpoint"), UriKind.Absolute, out var address) && address.Host.Equals(endpoint.Host, StringComparison.OrdinalIgnoreCase)) known = (storeId, store);
            }

            if (known is null) azure.Missed(CoverageScopes.Identity, $"{endpoint.Host} is not in the subscription given, so who can read it is not known");
        }
        else
        {
            api.Missed(CoverageScopes.Identity, "Who can read the store is not known. Give the ID of its Azure subscription to find out");
        }

        var found = azure?.Found ?? new LiveInventory(context, api, "groups of settings");
        List<AccessGrant> grants;
        var text = new StringBuilder($"# App Configuration store {endpoint.Host}\n");
        string? label = null, concern = null, region = settings.Region, encryption = "Encrypted with a key that Azure manages";
        if (azure is not null && known is var (resourceId, resource))
        {
            var about = resource.Object("properties") ?? default;
            var keysWork = about.Flag("disableLocalAuth") != true;
            grants = [.. (await azure.Access.ReadAsync(resourceId, keysWork ? [ByKey, .. ByRole] : ByRole)).OnAll(id)];
            region = AzureSubscription.Region(resource.Text("location")) ?? region;
            concern = AzureSubscription.Reach(about.Text("publicNetworkAccess"), isLimited: false).Concern;
            label = AzureSubscription.AppendTags(text, resource);
            if (about.Object("encryption")?.Object("keyVaultProperties")?.Text("keyIdentifier") is { Length: > 0 } key) encryption = $"Encrypted with the key {key}";
        }
        else
        {
            grants = [found.Grant(new PrincipalRecord($"{id}:readers", "People and applications that App Configuration lets read this", "group"), "appconfig-permission", id)];
        }

        var repository = found.Repository(id, $"App Configuration: {endpoint.Host}", endpoint.AbsoluteUri, "azure-appconfig", grants, publicReason: concern, region: region, label: label, encryptionDetails: encryption, tags: new() { ["host"] = endpoint.Host });
        if (known is not null) found.Text(repository, $"{id}:about", "store.env", "/store.env", AzureSubscription.Portal(known.Value.Id), "text/plain", [], text.ToString());

        var only = string.IsNullOrWhiteSpace(settings.ProjectId) ? string.Empty : $"&label={Uri.EscapeDataString(settings.ProjectId.Trim())}";
        var prefixes = (settings.IncludeSites ?? []).Select(static p => p.Trim()).Where(static p => p.Length > 0).ToList();
        var groups = new SortedDictionary<string, (StringBuilder Text, string? Modified)>(StringComparer.Ordinal);
        await foreach (var setting in api.ListAsync(new Uri(endpoint, $"kv?api-version=1.0{only}"), PagedApi.In("items"), static page => page.Root.Text("@nextLink") is { Length: > 0 } next ? new Uri(page.Uri, next) : null, cancellationToken, required: true))
        {
            if (setting.Text("key") is not { Length: > 0 } key || setting.Text("value") is not { Length: > 0 } value) continue;
            if (setting.Text("content_type")?.Contains(VaultReference, StringComparison.OrdinalIgnoreCase) == true) continue;
            if (prefixes.Count > 0 && !prefixes.Exists(p => key.StartsWith(p, StringComparison.OrdinalIgnoreCase))) continue;

            // Settings for one application are read together, because one often explains the next.
            var name = $"{(setting.Text("label") is { Length: > 0 } given ? given : "no label")}/{Prefix(key)}";
            var group = groups.GetValueOrDefault(name, (new StringBuilder(), null));
            group.Text.Append(AwsAccount.Key(key)).Append('=').Append(value.ReplaceLineEndings(" ")).Append('\n');
            var modified = setting.Text("last_modified");
            groups[name] = (group.Text, string.CompareOrdinal(modified, group.Modified) > 0 ? modified : group.Modified);
        }

        foreach (var (name, group) in groups)
        {
            if (found.IsFull()) break;
            found.Text(repository, $"{id}:{name}", $"{name[(name.LastIndexOf('/') + 1)..]}.env", $"/{name}.env", $"{endpoint}kv?label={Uri.EscapeDataString(name.Split('/')[0])}", "text/plain", [], group.Text.ToString(), group.Modified);
        }

        return azure is null ? found.Build() : await azure.BuildAsync();
    }

    /// <summary>"Payroll" in "Payroll:Database:Host".</summary>
    private static string Prefix(string key)
    {
        var end = key.IndexOfAny([':', '/', '.']);
        return end > 0 ? key[..end].Trim() : "settings";
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(LiveInventory.ListedText(asset, maxBytes) ??
                        (asset.Metadata?.TryGetValue("fixtureKey", out var key) == true && FixtureContentMap.TryGetValue(key, out var fixture) ? LiveInventory.Cut(Encoding.UTF8.GetBytes(fixture), maxBytes) : []));

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-210).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "australiaeast" : source.Settings.Region.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("azure-appcfg:rbac:all-app-readers", "Platform engineers", "group", MemberCount: 62, BroadScope: true),
            new("azure-appcfg:rbac:vendor-billing", "Billing vendor", "service-principal", External: true),
            new("azure-appcfg:rbac:secops-mi", "SecOps-Config-Reader", "service-principal", BroadScope: false),
        };

        const string grantsRepoId = "azure-appcfg:agency-grants-us-dev:grants-staging";
        const string payrollRepoId = "azure-appcfg:agency-payroll-aue:payroll-prod";
        const string billingRepoId = "azure-appcfg:agency-billing-aue:billing-partner";
        const string secopsRepoId = "azure-appcfg:agency-secops-aue:secops-prod";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                Name: "agency-grants-us-dev.azconfig.io/grants-staging",
                Location: "https://agency-grants-us-dev.azconfig.io/kv?label=grants-staging",
                Kind: "azure-appconfig-label",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "eastus", ["publicNetworkAccess"] = "Enabled" },
                Grants:
                [
                    new("appcfg-f1", "azure-appcfg:rbac:all-app-readers", "Platform engineers", "group", "read", "rbac-role", grantsRepoId, "Azure role 'App Configuration Data Reader' can read the settings"),
                ],
                Region: "eastus",
                EncryptionDetails: "Encrypted with a key that Microsoft manages, and shown as plain text to anyone allowed to read them",
                PublicAccessReason: "Its network rules let anyone on the internet connect, and they are then only asked to sign in",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                Name: "agency-payroll-aue.azconfig.io/payroll-prod",
                Location: "https://agency-payroll-aue.azconfig.io/kv?label=payroll-prod",
                Kind: "azure-appconfig-label",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion },
                Grants:
                [
                    new("appcfg-f2", "azure-appcfg:rbac:all-app-readers", "Platform engineers", "group", "read", "rbac-role", payrollRepoId, "Azure role 'App Configuration Data Reader' can read the settings"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that Microsoft manages, and shown as plain text to anyone allowed to read them",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: billingRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                Name: "agency-billing-aue.azconfig.io/billing-partner",
                Location: "https://agency-billing-aue.azconfig.io/kv?label=billing-partner",
                Kind: "azure-appconfig-label",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion },
                Grants:
                [
                    new("appcfg-f3", "azure-appcfg:rbac:vendor-billing", "Billing vendor", "service-principal", "read", "rbac-role", billingRepoId, "Azure role 'App Configuration Data Reader' can read the settings", External: true),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that Microsoft manages, and shown as plain text to anyone allowed to read them",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                Name: "agency-secops-aue.azconfig.io/secops-prod",
                Location: "https://agency-secops-aue.azconfig.io/kv?label=secops-prod",
                Kind: "azure-appconfig-label",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["privateEndpoint"] = "Enabled" },
                Grants:
                [
                    new("appcfg-f4", "azure-appcfg:rbac:secops-mi", "SecOps-Config-Reader", "service-principal", "read", "rbac-role", secopsRepoId, "Azure role 'App Configuration Data Reader' can read the settings"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Azure Key Vault CMK References + Private Link (australiaeast)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "azure-appcfg:asset:grants-offshore",
                CanonicalUri: "https://agency-grants-us-dev.azconfig.io/kv/grants-staging/appconfig-grants-offshore.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                RepositoryId: grantsRepoId,
                RepositoryName: "agency-grants-us-dev.azconfig.io/grants-staging",
                Name: "appconfig-grants-offshore.env",
                Path: "grants-staging/appconfig-grants-offshore.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["appconfig:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "azure-appcfg:asset:grants-offshore" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "appconfig:offshore:grants", ["region"] = "eastus" }),
            new(
                Id: "azure-appcfg:asset:payroll-prod",
                CanonicalUri: "https://agency-payroll-aue.azconfig.io/kv/payroll-prod/appconfig-payroll-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                RepositoryId: payrollRepoId,
                RepositoryName: "agency-payroll-aue.azconfig.io/payroll-prod",
                Name: "appconfig-payroll-prod.env",
                Path: "payroll-prod/appconfig-payroll-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["appconfig:broad:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "azure-appcfg:asset:payroll-prod" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "appconfig:broad:payroll", ["region"] = configuredRegion }),
            new(
                Id: "azure-appcfg:asset:billing-partner",
                CanonicalUri: "https://agency-billing-aue.azconfig.io/kv/billing-partner/appconfig-billing-partner.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                RepositoryId: billingRepoId,
                RepositoryName: "agency-billing-aue.azconfig.io/billing-partner",
                Name: "appconfig-billing-partner.env",
                Path: "billing-partner/appconfig-billing-partner.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["appconfig:ext:billing"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "azure-appcfg:asset:billing-partner" }).ToList(),
                OwnerDisplayName: "Billing Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "appconfig:ext:billing", ["region"] = configuredRegion }),
            new(
                Id: "azure-appcfg:asset:secops-prod",
                CanonicalUri: "https://agency-secops-aue.azconfig.io/kv/secops-prod/appconfig-secops-keyvault-refs.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureAppConfig,
                RepositoryId: secopsRepoId,
                RepositoryName: "agency-secops-aue.azconfig.io/secops-prod",
                Name: "appconfig-secops-keyvault-refs.env",
                Path: "secops-prod/appconfig-secops-keyvault-refs.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["appconfig:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "azure-appcfg:asset:secops-prod" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "appconfig:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AzureAppConfig,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
