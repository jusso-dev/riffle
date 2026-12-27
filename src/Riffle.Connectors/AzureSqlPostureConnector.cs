using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Lists the Azure SQL servers in a subscription with the databases on each, who administers them and
/// which networks can connect. It reads settings from Azure Resource Manager, and no rows.
/// </summary>
public sealed class AzureSqlPostureConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.AzureSqlPosture;

    public bool ObservesLocation => true;

    private readonly EntraTokenProvider _tokens = new();

    private const string ServerType = "Microsoft.Sql/servers";
    private const string ArmApiVersion = "2021-11-01";

    /// <summary>A firewall rule for this many addresses, 16 million, is open in all but name.</summary>
    private const uint WideRange = 1u << 24;

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["azsql:offshore:grants"] = """
                # PSPF: PROTECTED
                # Azure SQL Server Control-Plane Posture Snapshot (ARM Metadata Only; SQL Data Plane Never Connected)
                SERVER_NAME=sql-grants-staging-eus
                RESOURCE_GROUP=rg-grants-staging-offshore
                LOCATION=eastus
                PUBLIC_NETWORK_ACCESS=Enabled
                ENTRA_ONLY_AUTH=false
                MINIMAL_TLS_VERSION=1.0
                FIREWALL_OPEN_INTERNET=true
                TAG_ORDER_ID=865 414 088
                TAG_OWNER_TFN=123 456 782
                TAG_MEDICARE_SAMPLE=2428 77910 1
                TAG_FALLBACK_DSN=Server=sql-grants-staging-eus.database.windows.net;Database=Grants;User Id=sqladmin;Password=S3cur3AzSql99!;
                """,
            ["azsql:sqlauth:payroll"] = """
                # PSPF: PROTECTED // PERSONAL PRIVACY
                # Azure SQL Server Control-Plane Posture Snapshot (ARM Metadata Only)
                SERVER_NAME=sql-payroll-prod-aue
                RESOURCE_GROUP=rg-payroll-prod-au
                LOCATION=australiaeast
                PUBLIC_NETWORK_ACCESS=Disabled
                ENTRA_ONLY_AUTH=false
                MINIMAL_TLS_VERSION=1.2
                FIREWALL_OPEN_INTERNET=false
                TAG_PAYROLL_BSB=062-000
                TAG_PAYROLL_ACCOUNT=10495827
                """,
            ["azsql:public:billing"] = """
                # PSPF: OFFICIAL: Sensitive
                # Azure SQL Server Control-Plane Posture Snapshot (ARM Metadata Only)
                SERVER_NAME=sql-billing-dev-ase
                RESOURCE_GROUP=rg-billing-dev-au
                LOCATION=australiasoutheast
                PUBLIC_NETWORK_ACCESS=Enabled
                ENTRA_ONLY_AUTH=true
                MINIMAL_TLS_VERSION=1.2
                FIREWALL_OPEN_INTERNET=true
                TAG_SUPPLIER_ABN=51 824 753 556
                TAG_WEBHOOK_SECRET=whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX
                """,
            ["azsql:clean:secops"] = """
                # Hardened Australia East Azure SQL Server (Private Endpoint, Entra-Only Auth, TLS 1.2, No Public Firewall)
                SERVER_NAME=sql-secops-prod-aue
                RESOURCE_GROUP=rg-secops-prod-au
                LOCATION=australiaeast
                PUBLIC_NETWORK_ACCESS=Disabled
                ENTRA_ONLY_AUTH=true
                MINIMAL_TLS_VERSION=1.2
                FIREWALL_OPEN_INTERNET=false
                TAG_ENVIRONMENT=production
                TAG_OWNER=secops-platform
                """,
        };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        AzureSubscription.TestAsync(context, _tokens, "Azure SQL", ServerType, ArmApiVersion, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        if (SourceModes.IsSample(context.Source.Settings.Mode))
        {
            return BuildFixtureInventory(context.Source);
        }

        using var client = context.CreateHttpClient();
        var azure = await AzureSubscription.OpenAsync(client, _tokens, context, "databases", cancellationToken);
        var found = azure.Found;
        await foreach (var (serverId, server, settings) in azure.ResourcesAsync(ServerType, ArmApiVersion))
        {
            if (found.IsFull()) break;
            var properties = settings.Object("properties") ?? default;
            var concern = string.Equals(properties.Text("publicNetworkAccess"), "Disabled", StringComparison.OrdinalIgnoreCase) ? null : await OpenRuleAsync(azure, serverId);
            var weakTls = properties.Text("minimalTlsVersion") is "1.0" or "1.1" or "None" ? properties.Text("minimalTlsVersion") : null;
            if (weakTls is not null) found.Warnings.Add($"{server} still accepts {(weakTls == "None" ? "connections of any TLS version" : $"TLS {weakTls}")}. Set the lowest version to 1.2.");

            await foreach (var database in azure.ListAsync($"{serverId}/databases?api-version={ArmApiVersion}"))
            {
                if (found.IsFull()) break;

                // Every server has a "master" database, which holds settings and no data of its own.
                if (database.Text("name") is not { Length: > 0 } name || name == "master") continue;
                var databaseId = database.Text("id") ?? $"{serverId}/databases/{name}";
                var id = $"azure-sql:{server.ToLowerInvariant()}/{name}";
                var about = database.Object("properties") ?? default;
                var encryption = (await azure.GetAsync($"{serverId}/databases/{Uri.EscapeDataString(name)}/transparentDataEncryption/current?api-version={ArmApiVersion}", CoverageScopes.Posture))?.Object("properties")?.Text("state");

                var region = AzureSubscription.Region(database.Text("location") ?? settings.Text("location"));
                var text = new StringBuilder($"# Azure SQL database {name} on {server} ({region})\n");
                if (properties.Text("administratorLogin") is { Length: > 0 } login) text.Append("ADMINISTRATOR_LOGIN=").Append(login).Append('\n');
                var label = Higher(AzureSubscription.AppendTags(text, settings), AzureSubscription.AppendTags(text, database));
                var repository = found.Repository(
                    id, $"Azure SQL: {server}/{name}", databaseId, "azure-sql-database", [.. Administrators(azure, found, properties, server, id)],
                    encrypted: encryption != "Disabled", publicReason: concern, region: region, label: label,
                    tags: new() { ["server"] = server, ["passwords"] = IsEntraOnly(properties) ? "Refused" : "Accepted" },
                    encryptionDetails: encryption switch { "Enabled" => "Its files and backups are encrypted", "Disabled" => "Its files and backups are not encrypted", _ => null },
                    unverified: encryption is null ? ["encryption"] : null);
                found.Text(repository, $"{id}:about", $"{name}.database.env", $"/{server}/{name}.env", AzureSubscription.Portal(databaseId), "text/plain", [], text.ToString(), created: about.Text("creationDate"));
            }
        }

        if (found.HasItems) found.Warnings.Add("Riffle reads the settings and tags of Azure SQL databases, and not the rows in them.");
        return await azure.BuildAsync();
    }

    private static bool IsEntraOnly(JsonElement properties) => properties.Object("administrators")?.Flag("azureADOnlyAuthentication") == true;

    /// <summary>The administrators Azure knows of. Everyone else is only named inside the database.</summary>
    private static IEnumerable<AccessGrant> Administrators(AzureSubscription azure, LiveInventory found, JsonElement properties, string server, string target)
    {
        if (properties.Object("administrators") is { } entra && entra.Text("sid") is { Length: > 0 } person)
        {
            var who = azure.Access.Principal(person, entra.Text("principalType"), entra.Text("login"));
            yield return AzureAccess.Grant($"azure-sql-admin:{target}", who, "admin", "sql-entra-admin", "The server's Microsoft Entra administrator can read and change every database") with { TargetResourceId = target };
        }

        if (IsEntraOnly(properties)) yield break;
        if (properties.Text("administratorLogin") is { Length: > 0 } login)
        {
            yield return found.Grant(new PrincipalRecord($"azure-sql:login:{server.ToLowerInvariant()}/{login}", $"{login}, the SQL administrator of {server}", "user"), "sql-login", target, "admin", "Anyone who knows this password can read and change every database");
        }

        yield return found.Grant(new PrincipalRecord($"azure-sql:accounts:{target}", "People and services with an account in this database", "group"), "database-account", target);
    }

    /// <summary>Why the firewall is a concern, or null when it only lets in chosen addresses.</summary>
    private static async Task<string?> OpenRuleAsync(AzureSubscription azure, string serverId)
    {
        var azureServices = false;
        await foreach (var rule in azure.ListAsync($"{serverId}/firewallRules?api-version={ArmApiVersion}", CoverageScopes.Posture))
        {
            if (rule.Object("properties") is not { } range || Address(range.Text("startIpAddress")) is not { } start || Address(range.Text("endIpAddress")) is not { } end) continue;

            // Azure uses this one address to mean "anything running in Azure", whoever owns it.
            if (start == 0 && end == 0) azureServices = true;
            else if (end >= start && end - start >= WideRange) return $"Its firewall rule '{rule.Text("name")}' lets {(start == 0 && end == uint.MaxValue ? "anyone on the internet" : $"{end - start + 1:N0} internet addresses")} connect, and they are then only asked to sign in";
        }

        return azureServices ? "Its firewall lets anything running in Azure connect, including other organisations' machines, and they are then only asked to sign in" : null;
    }

    private static uint? Address(string? text) =>
        IPAddress.TryParse(text, out var address) && address.GetAddressBytes() is { Length: 4 } bytes ? BinaryPrimitives.ReadUInt32BigEndian(bytes) : null;

    private static string? Higher(string? one, string? other) => PspfLevels.Rank(one) >= PspfLevels.Rank(other) ? one : other;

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
        var stale = now.AddDays(-196).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "australiaeast" : AzureSubscription.Region(source.Settings.Region)!;
        var subId = string.IsNullOrWhiteSpace(source.Settings.SubscriptionId) ? "00000000-au00-4000-8000-000000000001" : source.Settings.SubscriptionId.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("azsql:principal:sql-auth", "Application developers", "group", External: false, BroadScope: true, MemberCount: 26),
            new("azsql:sp:secops", "SecOps-Database-Admins", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "azure-sql:eastus:sql-grants-staging-eus";
        const string payrollRepoId = "azure-sql:australiaeast:sql-payroll-prod-aue";
        const string billingRepoId = "azure-sql:australiasoutheast:sql-billing-dev-ase";
        const string secopsRepoId = "azure-sql:australiaeast:sql-secops-prod-aue";

        var repositories = new List<RepositoryRecord>
        {
            new(grantsRepoId, source.Id, ConnectorTypes.AzureSqlPosture, "azuresql://eastus/sql-grants-staging-eus", $"/subscriptions/{subId}/resourceGroups/rg-grants-staging-offshore/providers/Microsoft.Sql/servers/sql-grants-staging-eus", "azure-sql-server", Encrypted: false, PublicAccessEnabled: true, Managed: false,
                Tags: new Dictionary<string, string> { ["location"] = "eastus", ["minimalTlsVersion"] = "1.0", ["entraOnlyAuth"] = "false" },
                Grants: [],
                Region: "eastus", EncryptionDetails: "Its files and backups are not encrypted", PublicAccessReason: "Its firewall rule 'temp-open' lets anyone on the internet connect, and they are then only asked to sign in", DeclaredClassification: PspfLevels.Official),
            new(payrollRepoId, source.Id, ConnectorTypes.AzureSqlPosture, $"azuresql://{configuredRegion}/sql-payroll-prod-aue", $"/subscriptions/{subId}/resourceGroups/rg-payroll-prod-au/providers/Microsoft.Sql/servers/sql-payroll-prod-aue", "azure-sql-server", Encrypted: true, PublicAccessEnabled: false, Managed: false,
                Tags: new Dictionary<string, string> { ["location"] = configuredRegion, ["entraOnlyAuth"] = "false" },
                Grants: [new("azsql-f2", "azsql:principal:sql-auth", "Application developers", "group", "read", "database-account", payrollRepoId, "They sign in to the database with a password")],
                Region: configuredRegion, EncryptionDetails: "Its files and backups are encrypted", DeclaredClassification: PspfLevels.Official),
            new(billingRepoId, source.Id, ConnectorTypes.AzureSqlPosture, "azuresql://australiasoutheast/sql-billing-dev-ase", $"/subscriptions/{subId}/resourceGroups/rg-billing-dev-au/providers/Microsoft.Sql/servers/sql-billing-dev-ase", "azure-sql-server", Encrypted: true, PublicAccessEnabled: true, Managed: true,
                Tags: new Dictionary<string, string> { ["location"] = "australiasoutheast", ["publicNetworkAccess"] = "Enabled" },
                Grants: [],
                Region: "australiasoutheast", EncryptionDetails: "Its files and backups are encrypted", PublicAccessReason: "Its firewall lets anything running in Azure connect, including other organisations' machines, and they are then only asked to sign in", DeclaredClassification: PspfLevels.Official),
            new(secopsRepoId, source.Id, ConnectorTypes.AzureSqlPosture, $"azuresql://{configuredRegion}/sql-secops-prod-aue", $"/subscriptions/{subId}/resourceGroups/rg-secops-prod-au/providers/Microsoft.Sql/servers/sql-secops-prod-aue", "azure-sql-server", Encrypted: true, PublicAccessEnabled: false, Managed: true,
                Tags: new Dictionary<string, string> { ["location"] = configuredRegion, ["entraOnlyAuth"] = "true", ["minimalTlsVersion"] = "1.2" },
                Grants: [new("azsql-f4", "azsql:sp:secops", "SecOps-Database-Admins", "service-principal", "read", "sql-entra-admin", secopsRepoId, "The server's Microsoft Entra administrator can read and change every database")],
                Region: configuredRegion, EncryptionDetails: "Its files and backups are encrypted", DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new("azure-sql:asset:grants-staging", "azuresql://eastus/sql-grants-staging-eus/sql-posture-sql-grants-staging-eus.env", source.Id, ConnectorTypes.AzureSqlPosture, grantsRepoId, "azuresql://eastus/sql-grants-staging-eus", "sql-posture-sql-grants-staging-eus.env", "rg-grants-staging-offshore/sql-grants-staging-eus/sql-posture-sql-grants-staging-eus.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["azsql:offshore:grants"]), stale, repositories[0].Grants.Select(g => g with { TargetResourceId = "azure-sql:asset:grants-staging" }).ToList(), OwnerDisplayName: "Grants Staging Platform", Encrypted: false, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "azsql:offshore:grants", ["region"] = "eastus" }),
            new("azure-sql:asset:payroll-prod", $"azuresql://{configuredRegion}/sql-payroll-prod-aue/sql-posture-sql-payroll-prod-aue.env", source.Id, ConnectorTypes.AzureSqlPosture, payrollRepoId, $"azuresql://{configuredRegion}/sql-payroll-prod-aue", "sql-posture-sql-payroll-prod-aue.env", $"rg-payroll-prod-au/sql-payroll-prod-aue/sql-posture-sql-payroll-prod-aue.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["azsql:sqlauth:payroll"]), recent, repositories[1].Grants.Select(g => g with { TargetResourceId = "azure-sql:asset:payroll-prod" }).ToList(), OwnerDisplayName: "Payroll Engineering", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "azsql:sqlauth:payroll", ["region"] = configuredRegion }),
            new("azure-sql:asset:billing-dev", "azuresql://australiasoutheast/sql-billing-dev-ase/sql-posture-sql-billing-dev-ase.env", source.Id, ConnectorTypes.AzureSqlPosture, billingRepoId, "azuresql://australiasoutheast/sql-billing-dev-ase", "sql-posture-sql-billing-dev-ase.env", "rg-billing-dev-au/sql-billing-dev-ase/sql-posture-sql-billing-dev-ase.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["azsql:public:billing"]), recent, repositories[2].Grants.Select(g => g with { TargetResourceId = "azure-sql:asset:billing-dev" }).ToList(), OwnerDisplayName: "Billing Engineering", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "azsql:public:billing", ["region"] = "australiasoutheast" }),
            new("azure-sql:asset:secops-prod", $"azuresql://{configuredRegion}/sql-secops-prod-aue/sql-posture-sql-secops-prod-aue.env", source.Id, ConnectorTypes.AzureSqlPosture, secopsRepoId, $"azuresql://{configuredRegion}/sql-secops-prod-aue", "sql-posture-sql-secops-prod-aue.env", $"rg-secops-prod-au/sql-secops-prod-aue/sql-posture-sql-secops-prod-aue.env", "text/plain", Encoding.UTF8.GetByteCount(FixtureContentMap["azsql:clean:secops"]), recent, repositories[3].Grants.Select(g => g with { TargetResourceId = "azure-sql:asset:secops-prod" }).ToList(), OwnerDisplayName: "SecOps Platform", Encrypted: true, Metadata: new Dictionary<string, string> { ["fixtureKey"] = "azsql:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(ConnectorTypes.AzureSqlPosture, source.Id, "fixture", now.ToString("O"), principals, repositories, assets, []);
    }
}
