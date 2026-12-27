using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>What Riffle reports about the vaults and databases in an Azure subscription, and who can open them.</summary>
[Collection("EnvVarSerial")]
public sealed class AzureSubscriptionTests : IDisposable
{
    private const string Group = "/subscriptions/sub/resourceGroups/rg/providers";
    private const string Casey = "11111111-aaaa-0000-0000-000000000001";
    private const string Analysts = "22222222-bbbb-0000-0000-000000000002";
    private const string App = "33333333-cccc-0000-0000-000000000003";
    private static readonly SourceSettings Live = new(Mode: "live", TenantId: "tenant", ClientId: "client", SubscriptionId: "sub");

    public AzureSubscriptionTests() => Environment.SetEnvironmentVariable(EntraTokenProvider.AzureSecretVariable, "test-only-secret");

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(EntraTokenProvider.AzureSecretVariable, null);
        Environment.SetEnvironmentVariable("RIFFLE_AZURE_ARM_TOKEN", null);
    }

    /// <summary>Azure answering from a table of paths. Anything else is not found, as Azure would say.</summary>
    private sealed class Azure : HttpMessageHandler
    {
        private readonly List<string> _assignments = [];

        public Dictionary<string, object> Answers { get; } = new(StringComparer.OrdinalIgnoreCase)
        {
            ["graph.microsoft.com/v1.0/directoryObjects/getByIds"] = $$"""
                {"value":[
                    {"@odata.type":"#microsoft.graph.user","id":"{{Casey}}","displayName":"Casey Lee","userPrincipalName":"casey@agency.gov.au"},
                    {"@odata.type":"#microsoft.graph.group","id":"{{Analysts}}","displayName":"Payroll Analysts"},
                    {"@odata.type":"#microsoft.graph.servicePrincipal","id":"{{App}}","displayName":"Payroll App"}]}
                """,
            [$"graph.microsoft.com/v1.0/groups/{Analysts}/members"] = $$"""{"value":[{"@odata.type":"#microsoft.graph.user","id":"{{Casey}}","displayName":"Casey Lee"}]}""",
        };

        public ConcurrentQueue<HttpRequestMessage> Requests { get; } = new();

        /// <summary>Gives a role by the number Microsoft publishes for it.</summary>
        public void Assign(string role, string who, string scope, string kind = "User") =>
            _assignments.Add($$"""{"name":"a{{_assignments.Count}}","properties":{"scope":"{{scope}}","principalId":"{{who}}","principalType":"{{kind}}","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/{{role}}"} }""");

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Enqueue(request);
            var uri = request.RequestUri!;
            var path = uri.Host == "management.azure.com" ? uri.AbsolutePath : uri.Host + uri.AbsolutePath;
            if (uri.Query.Contains("page=", StringComparison.Ordinal)) path += "?" + uri.Query[uri.Query.IndexOf("page=", StringComparison.Ordinal)..];
            object? answer = uri.Host == "login.microsoftonline.com" ? """{"access_token":"tok","expires_in":3600}"""
                : path.EndsWith("Microsoft.Authorization/roleAssignments", StringComparison.Ordinal) ? $$"""{"value":[{{string.Join(',', _assignments)}}]}"""
                : Answers.GetValueOrDefault(Uri.UnescapeDataString(path));
            return Task.FromResult(answer switch
            {
                string body => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") },
                Func<HttpRequestMessage, HttpResponseMessage> reply => reply(request),
                HttpStatusCode status => new HttpResponseMessage(status),
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            });
        }
    }

    private static ConnectorContext Context(string type, Azure azure, SourceSettings? settings = null) =>
        new(new DataSourceConfig("src", "Azure", type, true, settings ?? Live, "2026-01-01", "2026-01-01"), HttpHandler: azure);

    private static IEnumerable<string> Access(IEnumerable<AccessGrant> grants) => grants.Select(static g => $"{g.PrincipalName} {g.Permission} {g.Mechanism}").Order(StringComparer.Ordinal);

    // Key Vault

    private const string Vaults = "/subscriptions/sub/providers/Microsoft.KeyVault/vaults";
    private const string Vault = $"{Group}/Microsoft.KeyVault/vaults/kv-pay";
    private const string SecretsUser = "4633458b-17de-408a-b874-0445c86b69e6";
    private const string VaultReader = "21090545-7ca7-4776-b22c-e363652d74d2";
    private const string VaultContributor = "f25e0fa2-a7c8-4377-a976-54943a77a395";

    private static Azure WithVault(string settings) => new()
    {
        Answers =
        {
            [Vaults] = $$"""{"value":[{"id":"{{Vault}}","name":"kv-pay","location":"Australia East","properties":{ {{settings}} },"tags":{"OwnerTfn":"123 456 782"} }],"nextLink":"https://management.azure.com{{Vaults}}?api-version=2023-07-01&page=2"}""",
            [$"{Vaults}?page=2"] = """{"value":[]}""",
            [$"{Vault}/secrets"] = """{"value":[{"name":"payroll-db","properties":{"contentType":"for jo@example.gov.au","attributes":{"enabled":true,"created":1700000000,"updated":1710000000} } }]}""",
        },
    };

    [Fact]
    public async Task KeyVault_WithRoles_NamesOnlyPeopleWhoCanReadSecrets()
    {
        var azure = WithVault("""
            "enableRbacAuthorization":true,"enablePurgeProtection":true,"networkAcls":{"defaultAction":"Deny"},"accessPolicies":[{"objectId":"left-over","permissions":{"secrets":["all"]} }]
            """);
        azure.Assign(SecretsUser, Analysts, "/subscriptions/sub", "Group");
        azure.Assign(SecretsUser, App, $"{Vault}/secrets/payroll-db", "ServicePrincipal");
        azure.Assign(VaultReader, Casey, Vault);
        azure.Assign(VaultContributor, Casey, Vault);

        var context = Context(ConnectorTypes.AzureKeyVaultPosture, azure);
        var connector = new AzureKeyVaultPostureConnector();
        var inventory = await connector.DiscoverAsync(context);

        var vault = Assert.Single(inventory.Repositories);
        Assert.Equal(["Payroll Analysts read rbac-role"], Access(vault.Grants));
        Assert.Equal("australiaeast", vault.Region);
        Assert.False(vault.PublicAccessEnabled);
        var secret = Assert.Single(inventory.Assets, static a => a.Name == "payroll-db.secret.env");
        Assert.Equal(["Payroll App read rbac-role"], Access(secret.Grants));
        Assert.StartsWith("2024-03-09", secret.LastModifiedAt, StringComparison.Ordinal);
        Assert.Contains("CONTENT_TYPE=for jo@example.gov.au", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, secret, 1000)), StringComparison.Ordinal);
        Assert.Contains(EntraDirectory.UserId(Casey), inventory.Principals.Single(static p => p.DisplayName == "Payroll Analysts").MemberIds!);
        Assert.Contains(inventory.Warnings, static w => w.StartsWith("1 secret has no expiry date", StringComparison.Ordinal));
        Assert.All(azure.Requests, static r => Assert.DoesNotContain("vault.azure.net", r.RequestUri!.Host, StringComparison.Ordinal));
    }

    [Fact]
    public async Task KeyVault_WithAccessPolicies_NamesThePeopleInThemAndWhoCanChangeThem()
    {
        var azure = WithVault($$"""
            "accessPolicies":[
                {"objectId":"{{App}}","permissions":{"secrets":["Get","List"]} },
                {"objectId":"{{Analysts}}","permissions":{"secrets":["all"]} },
                {"objectId":"{{Casey}}","permissions":{"keys":["get"],"secrets":["list"]} }]
            """);
        azure.Assign(VaultContributor, Casey, Vault);
        azure.Assign(SecretsUser, App, Vault, "ServicePrincipal");

        var inventory = await new AzureKeyVaultPostureConnector().DiscoverAsync(Context(ConnectorTypes.AzureKeyVaultPosture, azure));

        var vault = Assert.Single(inventory.Repositories);
        Assert.Equal(["Casey Lee admin keyvault-policy-change", "Payroll Analysts write keyvault-access-policy", "Payroll App read keyvault-access-policy"], Access(vault.Grants));
        Assert.All(vault.Grants, g => Assert.Contains(inventory.Principals, p => p.Id == g.PrincipalId));
        Assert.DoesNotContain(inventory.Principals, static p => p.Id.StartsWith(EntraDirectory.UnknownId(""), StringComparison.Ordinal));
        Assert.Contains("anyone on the internet", vault.PublicAccessReason, StringComparison.Ordinal);
        Assert.Contains(inventory.Warnings, static w => w.Contains("purge protection", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ReadyMadeToken_ReportsAccessByNumberAndSaysSo()
    {
        Environment.SetEnvironmentVariable("RIFFLE_AZURE_ARM_TOKEN", "test-only-token");
        var azure = WithVault("\"enableRbacAuthorization\":true");
        azure.Assign(SecretsUser, Casey, Vault);
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: azure);
        engine.CreateSource(new CreateSourceRequest("Azure", ConnectorTypes.AzureKeyVaultPosture, true, new SourceSettings(Mode: "live", SubscriptionId: "sub")));

        var scan = await engine.RunScanAsync();

        // Role definitions are not found either, so Microsoft's published ones stand in.
        var gaps = scan.Scan.SourceOutcomes!.Single().Gaps;
        Assert.All(gaps, static g => Assert.Equal(CoverageScopes.Identity, g.Scope));
        Assert.Contains(gaps, static g => g.Detail.Contains("ready-made Azure token", StringComparison.Ordinal));
        Assert.Contains(scan.Findings, static f => f.ReachablePrincipals.Any(static p => p.DisplayName == "Entra user 11111111"));
        Assert.DoesNotContain(azure.Requests, static r => r.RequestUri!.Host == "graph.microsoft.com");
    }

    // Cosmos DB

    private const string Accounts = "/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts";
    private const string Account = $"{Group}/Microsoft.DocumentDB/databaseAccounts/cosmos-pay";
    private const string AccountContributor = "5bd9cd88-fe45-4216-938b-f97437e15450";
    private const string AccountReader = "fbdf93bf-df7d-467e-a4d2-9458aa1360c8";

    private static Azure WithCosmos(string settings, string kind = "GlobalDocumentDB") => new()
    {
        Answers =
        {
            [Accounts] = $$"""{"value":[{"id":"{{Account}}","name":"cosmos-pay","kind":"{{kind}}","location":"Australia East","properties":{ {{settings}} },"tags":{"Classification":"PROTECTED"} }]}""",
            [$"{Account}/sqlDatabases"] = """{"value":[{"name":"hr"}]}""",
            [$"{Account}/sqlDatabases/hr/containers"] = """{"value":[{"name":"people"},{"name":"menus"}]}""",
            [$"{Account}/sqlRoleDefinitions"] = """
                {"value":[
                    {"name":"r-read","properties":{"roleName":"People reader","permissions":[{"dataActions":["Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read"]}]} },
                    {"name":"r-meta","properties":{"roleName":"Metadata only","permissions":[{"dataActions":["Microsoft.DocumentDB/databaseAccounts/readMetadata"]}]} },
                    {"name":"r-all","properties":{"roleName":"Built-in Data Contributor","permissions":[{"dataActions":["Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/*","Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/*"]}]} }]}
                """,
            [$"{Account}/sqlRoleAssignments"] = $$"""
                {"value":[
                    {"name":"1","properties":{"principalId":"{{App}}","roleDefinitionId":"{{Account}}/sqlRoleDefinitions/r-all","scope":"{{Account}}"} },
                    {"name":"2","properties":{"principalId":"{{Casey}}","roleDefinitionId":"{{Account}}/sqlRoleDefinitions/r-read","scope":"{{Account}}/dbs/hr/colls/people"} },
                    {"name":"3","properties":{"principalId":"{{Casey}}","roleDefinitionId":"{{Account}}/sqlRoleDefinitions/r-meta","scope":"{{Account}}"} }]}
                """,
        },
    };

    [Fact]
    public async Task CosmosDb_StatesWhoCanOpenEachContainerAndWhereItIsCopied()
    {
        var azure = WithCosmos("""
            "disableLocalAuth":false,"documentEndpoint":"https://cosmos-pay.documents.azure.com:443/","locations":[{"locationName":"Australia East"},{"locationName":"East US"}]
            """);
        azure.Assign(AccountContributor, Analysts, "/subscriptions/sub", "Group");
        azure.Assign(AccountReader, Casey, Account);

        var inventory = await new AzureCosmosDbConnector().DiscoverAsync(Context(ConnectorTypes.AzureCosmosDb, azure));

        var account = Assert.Single(inventory.Repositories);
        Assert.Equal(["Casey Lee read cosmos-account-key", "Payroll Analysts admin cosmos-account-key", "Payroll App write cosmos-data-role"], Access(account.Grants));
        Assert.Equal("eastus", account.Region);
        Assert.Equal(PspfLevels.Protected, account.DeclaredClassification);
        Assert.Contains("anyone on the internet", account.PublicAccessReason, StringComparison.Ordinal);
        Assert.Equal(["Casey Lee read cosmos-data-role"], Access(inventory.Assets.Single(static a => a.Path == "/hr/people").Grants));
        Assert.Empty(inventory.Assets.Single(static a => a.Path == "/hr/menus").Grants);
        Assert.All(azure.Requests, static r => Assert.DoesNotContain("listKeys", r.RequestUri!.AbsolutePath, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task CosmosDb_WithoutAccountKeys_IsOpenOnlyToItsOwnRoles()
    {
        var azure = WithCosmos("""
            "disableLocalAuth":true,"ipRules":[{"ipAddressOrRange":"203.0.113.7"}]
            """);
        azure.Assign(AccountContributor, Analysts, "/subscriptions/sub", "Group");

        var account = Assert.Single((await new AzureCosmosDbConnector().DiscoverAsync(Context(ConnectorTypes.AzureCosmosDb, azure))).Repositories);

        Assert.Equal(["Payroll App write cosmos-data-role"], Access(account.Grants));
        Assert.Null(account.PublicAccessReason);
    }

    [Fact]
    public async Task CosmosDb_ReadsItemsPageByPageUpToTheLimit()
    {
        var azure = WithCosmos("\"disableLocalAuth\":true");
        var markers = new List<string?>();
        azure.Answers["cosmos-pay.documents.azure.com/dbs/hr/colls/people/docs"] = (HttpRequestMessage request) =>
        {
            Assert.Equal("type=aad&ver=1.0&sig=tok", Uri.UnescapeDataString(request.Headers.NonValidated["Authorization"].ToString()));
            markers.Add(request.Headers.TryGetValues("x-ms-continuation", out var sent) ? sent.Single() : null);
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(markers.Count switch
                {
                    1 => """{"Documents":[{"id":"1","tfn":"123 456 782","_rid":"x","_ts":1}]}""",
                    2 => """{"Documents":[]}""",
                    _ => """{"Documents":[{"id":"2"},{"id":"3"}]}""",
                }),
            };
            if (markers.Count < 3) response.Headers.TryAddWithoutValidation("x-ms-continuation", $"after-{markers.Count}");
            return response;
        };
        var connector = new AzureCosmosDbConnector();
        var context = Context(ConnectorTypes.AzureCosmosDb, azure, Live with { MaxSampleRows = 2 });
        var people = (await connector.DiscoverAsync(context)).Assets.Single(static a => a.Path == "/hr/people");

        var text = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, people, 10_000));

        Assert.Equal("{\"id\":\"1\",\"tfn\":\"123 456 782\"}\n{\"id\":\"2\"}\n", text);
        Assert.Equal([null, "after-1", "after-2"], markers);
        Assert.Contains(DiscoveredAsset.SampledKey, people.Metadata!.Keys);

        azure.Answers["cosmos-pay.documents.azure.com/dbs/hr/colls/menus/docs"] = HttpStatusCode.Forbidden;
        var menus = (await connector.DiscoverAsync(context)).Assets.Single(static a => a.Path == "/hr/menus");
        await Assert.ThrowsAsync<HttpRequestException>(() => connector.ReadAssetSampleAsync(context, menus, 10_000));
    }

    [Fact]
    public async Task CosmosDb_ForMongo_SaysThatItsItemsWereNotRead()
    {
        var azure = WithCosmos("\"disableLocalAuth\":true", kind: "MongoDB");
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: azure);
        engine.CreateSource(new CreateSourceRequest("Azure", ConnectorTypes.AzureCosmosDb, true, Live));

        var scan = await engine.RunScanAsync();

        Assert.Contains(scan.Scan.SourceOutcomes!.Single().Gaps, static g => g.Scope == CoverageScopes.Content && g.Detail.Contains("MongoDB account", StringComparison.Ordinal));
        Assert.Single(scan.Assets);
    }

    // Azure SQL

    private const string Servers = "/subscriptions/sub/providers/Microsoft.Sql/servers";
    private const string Server = $"{Group}/Microsoft.Sql/servers/sql-pay";

    private static Azure WithSql(string settings, string rules) => new()
    {
        Answers =
        {
            [Servers] = $$"""{"value":[{"id":"{{Server}}","name":"sql-pay","location":"australiaeast","properties":{"administratorLogin":"sqladmin",{{settings}} } }]}""",
            [$"{Server}/firewallRules"] = $$"""{"value":[{{rules}}]}""",
            [$"{Server}/databases"] = $$"""{"value":[{"id":"{{Server}}/databases/master","name":"master"},{"id":"{{Server}}/databases/payroll","name":"payroll","location":"australiaeast","tags":{"Contact":"jo@example.gov.au"} }]}""",
            [$"{Server}/databases/payroll/transparentDataEncryption/current"] = """{"properties":{"state":"Enabled"} }""",
        },
    };

    private static string Rule(string name, string start, string end) => $$"""{"name":"{{name}}","properties":{"startIpAddress":"{{start}}","endIpAddress":"{{end}}"} }""";

    [Fact]
    public async Task AzureSql_NamesItsAdministratorsAndLeavesOutTheMasterDatabase()
    {
        var azure = WithSql($$"""
            "minimalTlsVersion":"1.0","administrators":{"sid":"{{Analysts}}","login":"DBA Team","principalType":"Group","azureADOnlyAuthentication":false}
            """, Rule("office", "203.0.113.0", "203.0.113.255"));

        var inventory = await new AzureSqlPostureConnector().DiscoverAsync(Context(ConnectorTypes.AzureSqlPosture, azure));

        var payroll = Assert.Single(inventory.Repositories);
        Assert.Equal("Azure SQL: sql-pay/payroll", payroll.Name);
        Assert.Equal(["Payroll Analysts admin sql-entra-admin", "People and services with an account in this database read database-account", "sqladmin, the SQL administrator of sql-pay admin sql-login"], Access(payroll.Grants));
        Assert.True(payroll.Encrypted);
        Assert.Null(payroll.PublicAccessReason);
        Assert.Contains(inventory.Warnings, static w => w.Contains("TLS 1.0", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Enabled", "0.0.0.0", "255.255.255.255", "anyone on the internet")]
    [InlineData("Enabled", "0.0.0.0", "0.0.0.0", "anything running in Azure")]
    [InlineData("Enabled", "20.0.0.0", "31.255.255.255", "201,326,592 internet addresses")]
    [InlineData("Enabled", "203.0.113.0", "203.0.113.255", null)]
    [InlineData("Disabled", "0.0.0.0", "255.255.255.255", null)]
    public async Task AzureSql_FirewallIsAConcernOnlyWhenItLetsInStrangers(string access, string start, string end, string? expected)
    {
        var azure = WithSql($"\"publicNetworkAccess\":\"{access}\",\"administrators\":{{\"azureADOnlyAuthentication\":true}}", Rule("rule", start, end));

        var payroll = Assert.Single((await new AzureSqlPostureConnector().DiscoverAsync(Context(ConnectorTypes.AzureSqlPosture, azure))).Repositories);

        if (expected is null) Assert.Null(payroll.PublicAccessReason);
        else Assert.Contains(expected, payroll.PublicAccessReason, StringComparison.Ordinal);
        Assert.DoesNotContain(payroll.Grants, static g => g.Mechanism == "sql-login");
    }

    [Theory]
    [InlineData("""{"properties":{"state":"Disabled"} }""", false, false)]
    [InlineData(null, true, true)]
    public async Task AzureSql_EncryptionThatCannotBeReadIsNotCalledMissing(string? answer, bool encrypted, bool unverified)
    {
        var azure = WithSql("\"publicNetworkAccess\":\"Disabled\"", "");
        azure.Answers[$"{Server}/databases/payroll/transparentDataEncryption/current"] = answer ?? (object)HttpStatusCode.Forbidden;

        var payroll = Assert.Single((await new AzureSqlPostureConnector().DiscoverAsync(Context(ConnectorTypes.AzureSqlPosture, azure))).Repositories);

        Assert.Equal(encrypted, payroll.Encrypted);
        Assert.Equal(unverified, payroll.UnverifiedPosture?.Contains("encryption") == true);
    }

    // App Configuration

    private const string Stores = "/subscriptions/sub/providers/Microsoft.AppConfiguration/configurationStores";
    private const string Store = $"{Group}/Microsoft.AppConfiguration/configurationStores/pay-config";
    private const string ConfigContributor = "fe86443c-f201-4fc4-9d2a-ac61149fbda0";
    private const string ConfigReader = "516239f1-63e1-4d78-a4de-a74fb236a071";

    private static Azure WithStore(string settings = "") => new()
    {
        Answers =
        {
            [Stores] = $$"""{"value":[{"id":"{{Store}}","name":"pay-config","location":"Australia Southeast","properties":{"endpoint":"https://pay-config.azconfig.io"{{settings}} } }]}""",
            ["pay-config.azconfig.io/kv"] = """
                {"items":[
                    {"key":"Payroll:Tfn","label":"prod","value":"123 456 782","last_modified":"2026-01-01T00:00:00Z"},
                    {"key":"Payroll:Password","label":"prod","value":"{\"uri\":\"https://v.vault.azure.net/secrets/db\"}","content_type":"application/vnd.microsoft.appconfig.keyvaultref+json;charset=utf-8"},
                    {"key":"Canteen.Menu","value":"soup"}],
                 "@nextLink":"/kv?api-version=1.0&page=2"}
                """,
            ["pay-config.azconfig.io/kv?page=2"] = """{"items":[{"key":"Payroll:Owner","label":"prod","value":"Jo","last_modified":"2026-02-01T00:00:00Z"}]}""",
        },
    };

    private static readonly SourceSettings LiveStore = Live with { EndpointUrl = "https://pay-config.azconfig.io/" };

    [Fact]
    public async Task AppConfiguration_GroupsSettingsAndNamesWhoCanReadThem()
    {
        var azure = WithStore();
        azure.Assign(ConfigContributor, Casey, Store);
        azure.Assign(ConfigReader, App, "/subscriptions/sub", "ServicePrincipal");
        var context = Context(ConnectorTypes.AzureAppConfig, azure, LiveStore);
        var connector = new AzureAppConfigConnector();

        var inventory = await connector.DiscoverAsync(context);

        var store = Assert.Single(inventory.Repositories);
        Assert.Equal(["Casey Lee admin appconfig-access-key", "Payroll App read rbac-role"], Access(store.Grants));
        Assert.Equal("australiasoutheast", store.Region);
        Assert.Equal(["/no label/Canteen.env", "/prod/Payroll.env", "/store.env"], inventory.Assets.Select(static a => a.Path).Order(StringComparer.Ordinal));
        var payroll = inventory.Assets.Single(static a => a.Path == "/prod/Payroll.env");
        Assert.Equal("2026-02-01T00:00:00Z", payroll.LastModifiedAt);
        Assert.Equal("PAYROLL_TFN=123 456 782\nPAYROLL_OWNER=Jo\n", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, payroll, 1000)));
    }

    [Fact]
    public async Task AppConfiguration_ThatRefusesKeys_IsClosedToPeopleWhoOnlyManageIt()
    {
        var azure = WithStore(",\"disableLocalAuth\":true,\"publicNetworkAccess\":\"Disabled\"");
        azure.Assign(ConfigContributor, Casey, Store);

        var store = Assert.Single((await new AzureAppConfigConnector().DiscoverAsync(Context(ConnectorTypes.AzureAppConfig, azure, LiveStore))).Repositories);

        Assert.Empty(store.Grants);
        Assert.Null(store.PublicAccessReason);
    }

    [Fact]
    public async Task AppConfiguration_WithoutItsSubscription_SaysThatAccessIsNotKnown()
    {
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: WithStore());
        engine.CreateSource(new CreateSourceRequest("Azure", ConnectorTypes.AzureAppConfig, true, LiveStore with { SubscriptionId = null }));

        var scan = await engine.RunScanAsync();

        Assert.Contains("subscription", Assert.Single(scan.Scan.SourceOutcomes!.Single().Gaps).Detail, StringComparison.Ordinal);
        Assert.Contains(scan.Findings, static f => f.AssetName == "Payroll.env" && f.ReachablePrincipals.Single().DisplayName.StartsWith("People and applications", StringComparison.Ordinal));
    }

    [Fact]
    public void AnotherAzureCloud_CannotBeTheServersOwnMetadataService() =>
        Assert.Throws<ArgumentException>(() => AzureSubscription.Endpoint(new SourceSettings(Mode: "live", EndpointUrl: "http://169.254.169.254/")));
}
