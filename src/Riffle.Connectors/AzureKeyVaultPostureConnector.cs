using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Lists the key vaults in a subscription, the secrets each one holds, and who can read them. It asks
/// only Azure Resource Manager, which knows a secret's name, dates and tags but never its value.
/// </summary>
public sealed class AzureKeyVaultPostureConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AzureKeyVaultPosture;

    public bool ObservesLocation => true;

    private readonly EntraTokenProvider _tokens = new();

    private const string VaultType = "Microsoft.KeyVault/vaults";
    private const string ArmApiVersion = "2023-07-01";
    private static readonly AzureWay ReadsSecrets = new($"{VaultType}/secrets/getSecret/action", OnData: true, "read", "rbac-role", "can read the secrets in this vault");
    private static readonly AzureWay ChangesPolicies = new($"{VaultType}/accessPolicies/write", OnData: false, "admin", "keyvault-policy-change", "can change the access policies, and so give itself the secrets");

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["akv:offshore:grants"] = """
                # PSPF: PROTECTED
                # Azure Key Vault Control-Plane Posture Snapshot (ARM Metadata Only; Data-Plane Secret Values Never Read)
                VAULT_NAME=kv-grants-staging-eus
                RESOURCE_GROUP=rg-grants-staging-offshore
                LOCATION=eastus
                SKU_NAME=standard
                ENABLE_RBAC_AUTHORIZATION=false
                ENABLE_PURGE_PROTECTION=false
                ENABLE_SOFT_DELETE=true
                PUBLIC_NETWORK_ACCESS=Enabled
                NETWORK_ACLS_DEFAULT_ACTION=Allow
                ACCESS_POLICY_COUNT=3
                TAG_DATA_CLASSIFICATION=PROTECTED
                TAG_OWNER_TFN=123 456 782
                TAG_FALLBACK_DSN=postgresql://kv_grants_ro:S3cur3GrantsVault99!@pg-grants.eastus.internal:5432/grants
                """,
            ["akv:rbac:payroll"] = """
                # PSPF: OFFICIAL: Sensitive
                # Azure Key Vault Control-Plane Posture Snapshot (ARM Metadata Only; Data-Plane Secret Values Never Read)
                VAULT_NAME=kv-payroll-prod-aue
                RESOURCE_GROUP=rg-payroll-prod-au
                LOCATION=australiaeast
                SKU_NAME=standard
                ENABLE_RBAC_AUTHORIZATION=false
                ENABLE_PURGE_PROTECTION=false
                ENABLE_SOFT_DELETE=true
                PUBLIC_NETWORK_ACCESS=Enabled
                NETWORK_ACLS_DEFAULT_ACTION=Allow
                ACCESS_POLICY_COUNT=4
                TAG_PAYROLL_CONTACT_MEDICARE=2123 45670 1
                TAG_DISBURSEMENT_BSB=062-000
                TAG_DISBURSEMENT_ACCOUNT=10495827
                """,
            ["akv:public:billing"] = """
                # PSPF: OFFICIAL: Sensitive
                # Azure Key Vault Control-Plane Posture Snapshot (ARM Metadata Only; Data-Plane Secret Values Never Read)
                VAULT_NAME=kv-billing-dev-ase
                RESOURCE_GROUP=rg-billing-dev-au
                LOCATION=australiasoutheast
                SKU_NAME=standard
                ENABLE_RBAC_AUTHORIZATION=true
                ENABLE_PURGE_PROTECTION=true
                ENABLE_SOFT_DELETE=true
                PUBLIC_NETWORK_ACCESS=Enabled
                NETWORK_ACLS_DEFAULT_ACTION=Allow
                ACCESS_POLICY_COUNT=0
                TAG_WEBHOOK_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz
                """,
            ["akv:clean:secops"] = """
                # Hardened Australia East Premium HSM Key Vault (Private Link, Entra RBAC, Purge Protection; Data-Plane Secret Values Never Read)
                VAULT_NAME=kv-secops-hsm-aue
                RESOURCE_GROUP=rg-secops-prod-au
                LOCATION=australiaeast
                SKU_NAME=premium
                ENABLE_RBAC_AUTHORIZATION=true
                ENABLE_PURGE_PROTECTION=true
                ENABLE_SOFT_DELETE=true
                PUBLIC_NETWORK_ACCESS=Disabled
                NETWORK_ACLS_DEFAULT_ACTION=Deny
                ACCESS_POLICY_COUNT=0
                TAG_ENVIRONMENT=production
                TAG_OWNER=secops-platform
                """,
        };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        AzureSubscription.TestAsync(context, _tokens, "Azure Key Vault", VaultType, ArmApiVersion, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode))
        {
            return BuildFixtureInventory(context.Source);
        }

        using var client = context.CreateHttpClient();
        var azure = await AzureSubscription.OpenAsync(client, _tokens, context, "vaults and secrets", cancellationToken);
        var found = azure.Found;
        var (lasting, unprotected) = (0, 0);
        await foreach (var (vaultId, name, vault) in azure.ResourcesAsync(VaultType, ArmApiVersion))
        {
            if (found.IsFull()) break;
            var settings = vault.Object("properties") ?? default;
            var id = $"azure-kv:{name.ToLowerInvariant()}";

            // A vault listens to either roles or its own access policies, never both.
            var usesRoles = settings.Flag("enableRbacAuthorization") == true;
            var access = await azure.Access.ReadAsync(vaultId, usesRoles ? [ReadsSecrets] : [ChangesPolicies]);
            foreach (var policy in usesRoles ? [] : settings.Array("accessPolicies"))
            {
                var allowed = policy.Object("permissions")?.Strings("secrets") ?? [];
                if (policy.Text("objectId") is not { Length: > 0 } person || !Allows("get")) continue;
                access.Add(null, AzureAccess.Grant($"azure-kv-policy:{person}", azure.Access.Principal(person), Allows("set") ? "write" : "read", "keyvault-access-policy", "An access policy on the vault lets them read its secrets"));

                bool Allows(string action) => allowed.Contains(action, StringComparer.OrdinalIgnoreCase) || allowed.Contains("all", StringComparer.OrdinalIgnoreCase);
            }

            var region = AzureSubscription.Region(vault.Text("location"));
            var (networks, concern) = AzureSubscription.Reach(settings.Text("publicNetworkAccess"), string.Equals(settings.Object("networkAcls")?.Text("defaultAction"), "Deny", StringComparison.OrdinalIgnoreCase));
            var isProtected = settings.Flag("enablePurgeProtection") == true;
            if (!isProtected) unprotected++;
            var text = new StringBuilder($"# Key vault {name} ({region})\nNETWORKS={networks}\nWHO_CAN_READ={(usesRoles ? "Azure roles" : "Access policies on the vault")}\nPURGE_PROTECTION={(isProtected ? "On" : "Off")}\n");
            var label = AzureSubscription.AppendTags(text, vault);
            var repository = found.Repository(
                id, $"Key vault: {name}", vaultId, "azure-key-vault", [.. access.OnAll(id)], publicReason: concern, region: region, label: label,
                tags: new() { ["networks"] = networks, ["purgeProtection"] = isProtected ? "On" : "Off" }, encryptionDetails: "Encrypted with a key that Azure manages");
            found.Text(repository, $"{id}:about", $"{name}.vault.env", $"/{name}/vault.env", AzureSubscription.Portal(vaultId), "text/plain", [], text.ToString());

            await foreach (var secret in azure.ListAsync($"{vaultId}/secrets?api-version={ArmApiVersion}"))
            {
                if (found.IsFull()) break;
                if (secret.Text("name") is not { Length: > 0 } secretName) continue;
                var about = secret.Object("properties") ?? default;
                var dates = about.Object("attributes") ?? default;
                if (dates.Whole("exp") is null && dates.Flag("enabled") != false) lasting++;

                // The value is never asked for. People do put things that matter in the name, the type and the tags.
                var lines = new StringBuilder($"# Secret {secretName} in {name}\n");
                if (about.Text("contentType") is { Length: > 0 } type) lines.Append("CONTENT_TYPE=").Append(type.ReplaceLineEndings(" ")).Append('\n');
                AzureSubscription.AppendTags(lines, secret);
                var secretId = $"{id}:secret:{secretName}";
                found.Text(
                    repository, secretId, $"{secretName}.secret.env", $"/{name}/secrets/{secretName}.env", AzureSubscription.Portal(vaultId), "text/plain",
                    [.. access.OnlyOn($"secrets/{secretName}", secretId)], lines.ToString(), Date(dates.Whole("updated")), Date(dates.Whole("created")));
            }
        }

        if (lasting > 0) found.Warnings.Add($"{lasting:N0} {(lasting == 1 ? "secret has" : "secrets have")} no expiry date, so nothing prompts anyone to change {(lasting == 1 ? "it" : "them")}.");
        if (unprotected > 0) found.Warnings.Add($"{unprotected:N0} {(unprotected == 1 ? "vault does" : "vaults do")} not have purge protection, so deleted secrets can be removed for good straight away.");
        return await azure.BuildAsync();
    }

    private static string? Date(long? seconds) => seconds is { } time ? DateTimeOffset.FromUnixTimeSeconds(time).ToString("O") : null;

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(LiveInventory.ListedText(asset, maxBytes) ??
                        (asset.Metadata?.TryGetValue("fixtureKey", out var key) == true && FixtureContentMap.TryGetValue(key, out var fixture) ? LiveInventory.Cut(Encoding.UTF8.GetBytes(fixture), maxBytes) : []));

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-175).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "australiaeast" : source.Settings.Region.Trim().ToLowerInvariant();
        var subId = string.IsNullOrWhiteSpace(source.Settings.SubscriptionId) ? "00000000-au00-4000-8000-000000000001" : source.Settings.SubscriptionId.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("akv:group:legacy-contractors", "Entra Group: AU-Grants-Contractors", "group", External: true, BroadScope: true, MemberCount: 42),
            new("akv:group:payroll-legacy-ap", "Entra Group: AU-Payroll-Ops", "group", External: false, BroadScope: true, MemberCount: 28),
            new("akv:sp:secops-hsm", "Managed Identity: SecOps-HSM-KeyVault-Auditor", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "azure-kv:eastus:kv-grants-staging-eus";
        const string payrollRepoId = "azure-kv:australiaeast:kv-payroll-prod-aue";
        const string billingRepoId = "azure-kv:australiasoutheast:kv-billing-dev-ase";
        const string secopsRepoId = "azure-kv:australiaeast:kv-secops-hsm-aue";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                Name: "keyvault://eastus/kv-grants-staging-eus",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-grants-staging-offshore/providers/Microsoft.KeyVault/vaults/kv-grants-staging-eus",
                Kind: "azure-key-vault",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["location"] = "eastus", ["enableRbacAuthorization"] = "false", ["enablePurgeProtection"] = "false" },
                Grants:
                [
                    new("akv-f1b", "akv:group:legacy-contractors", "Entra Group: AU-Grants-Contractors", "group", "read", "keyvault-access-policy", grantsRepoId, "Legacy Access Policy grants secrets:all to 42 external contractors", External: true),
                ],
                Region: "eastus",
                EncryptionDetails: "Standard SKU | PurgeProtection=false | EntraRBAC=false (offshore eastus)",
                PublicAccessReason: "Its network rules let anyone on the internet connect, and they are then only asked to sign in",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                Name: $"keyvault://{configuredRegion}/kv-payroll-prod-aue",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-payroll-prod-au/providers/Microsoft.KeyVault/vaults/kv-payroll-prod-aue",
                Kind: "azure-key-vault",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["location"] = configuredRegion, ["enableRbacAuthorization"] = "false", ["enablePurgeProtection"] = "false" },
                Grants:
                [
                    new("akv-f2", "akv:group:payroll-legacy-ap", "Entra Group: AU-Payroll-Ops", "group", "read", "keyvault-access-policy", payrollRepoId, "Legacy Access Policy enabled instead of Entra RBAC with PurgeProtection=false"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Standard SKU | PurgeProtection=false | EntraRBAC=false",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: billingRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                Name: "keyvault://australiasoutheast/kv-billing-dev-ase",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-billing-dev-au/providers/Microsoft.KeyVault/vaults/kv-billing-dev-ase",
                Kind: "azure-key-vault",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: true,
                Tags: new Dictionary<string, string> { ["location"] = "australiasoutheast", ["enableRbacAuthorization"] = "true", ["enablePurgeProtection"] = "true" },
                Grants:
                [
                ],
                Region: "australiasoutheast",
                EncryptionDetails: "Standard SKU | PurgeProtection=true | EntraRBAC=true | Public Firewall Allow",
                PublicAccessReason: "Its network rules let anyone on the internet connect, and they are then only asked to sign in",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                Name: $"keyvault://{configuredRegion}/kv-secops-hsm-aue",
                Location: $"/subscriptions/{subId}/resourceGroups/rg-secops-prod-au/providers/Microsoft.KeyVault/vaults/kv-secops-hsm-aue",
                Kind: "azure-key-vault",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["location"] = configuredRegion, ["sku"] = "premium", ["enableRbacAuthorization"] = "true", ["enablePurgeProtection"] = "true" },
                Grants:
                [
                    new("akv-f4", "akv:sp:secops-hsm", "Managed Identity: SecOps-HSM-KeyVault-Auditor", "service-principal", "read", "rbac-role", secopsRepoId, "Hardened Premium HSM vault with Private Link, Purge Protection, and Entra RBAC"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Premium HSM SKU | PurgeProtection=true | EntraRBAC=true | Private Endpoint Only",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "azure-kv:asset:kv-grants-staging-eus",
                CanonicalUri: "keyvault://eastus/kv-grants-staging-eus/vault-posture-kv-grants-staging-eus.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                RepositoryId: grantsRepoId,
                RepositoryName: "keyvault://eastus/kv-grants-staging-eus",
                Name: "vault-posture-kv-grants-staging-eus.env",
                Path: "rg-grants-staging-offshore/kv-grants-staging-eus/vault-posture-kv-grants-staging-eus.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["akv:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "azure-kv:asset:kv-grants-staging-eus" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "akv:offshore:grants", ["region"] = "eastus" }),
            new(
                Id: "azure-kv:asset:kv-payroll-prod-aue",
                CanonicalUri: $"keyvault://{configuredRegion}/kv-payroll-prod-aue/vault-posture-kv-payroll-prod-aue.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                RepositoryId: payrollRepoId,
                RepositoryName: $"keyvault://{configuredRegion}/kv-payroll-prod-aue",
                Name: "vault-posture-kv-payroll-prod-aue.env",
                Path: "rg-payroll-prod-au/kv-payroll-prod-aue/vault-posture-kv-payroll-prod-aue.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["akv:rbac:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "azure-kv:asset:kv-payroll-prod-aue" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "akv:rbac:payroll", ["region"] = configuredRegion }),
            new(
                Id: "azure-kv:asset:kv-billing-dev-ase",
                CanonicalUri: "keyvault://australiasoutheast/kv-billing-dev-ase/vault-posture-kv-billing-dev-ase.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                RepositoryId: billingRepoId,
                RepositoryName: "keyvault://australiasoutheast/kv-billing-dev-ase",
                Name: "vault-posture-kv-billing-dev-ase.env",
                Path: "rg-billing-dev-au/kv-billing-dev-ase/vault-posture-kv-billing-dev-ase.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["akv:public:billing"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "azure-kv:asset:kv-billing-dev-ase" }).ToList(),
                OwnerDisplayName: "Billing Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "akv:public:billing", ["region"] = "australiasoutheast" }),
            new(
                Id: "azure-kv:asset:kv-secops-hsm-aue",
                CanonicalUri: $"keyvault://{configuredRegion}/kv-secops-hsm-aue/vault-posture-kv-secops-hsm-aue.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
                RepositoryId: secopsRepoId,
                RepositoryName: $"keyvault://{configuredRegion}/kv-secops-hsm-aue",
                Name: "vault-posture-kv-secops-hsm-aue.env",
                Path: "rg-secops-prod-au/kv-secops-hsm-aue/vault-posture-kv-secops-hsm-aue.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["akv:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "azure-kv:asset:kv-secops-hsm-aue" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "akv:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AzureKeyVaultPosture,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
