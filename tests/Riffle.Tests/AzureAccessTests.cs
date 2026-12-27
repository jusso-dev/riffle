using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Who can open a blob, judged by what each Azure role really allows.</summary>
[Collection("EnvVarSerial")]
public sealed class AzureAccessTests : IDisposable
{
    private const string AccountId = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/records";
    private const string Containers = $"{AccountId}/blobServices/default/containers";
    private const string Casey = "11111111-aaaa-0000-0000-000000000001";
    private const string Analysts = "22222222-bbbb-0000-0000-000000000002";
    private const string Sam = "33333333-cccc-0000-0000-000000000003";

    public AzureAccessTests()
    {
        Environment.SetEnvironmentVariable(EntraTokenProvider.AzureSecretVariable, "test-only-secret");
        Environment.SetEnvironmentVariable(EntraTokenProvider.GraphSecretVariable, "test-only-secret");
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(EntraTokenProvider.AzureSecretVariable, null);
        Environment.SetEnvironmentVariable(EntraTokenProvider.GraphSecretVariable, null);
    }

    /// <summary>Azure and Graph answering from a table. The longest matching prefix wins.</summary>
    private sealed class FakeAzure : HttpMessageHandler
    {
        public string AccountProperties { get; set; } = "";
        public string Location { get; set; } = "\"location\":\"australiaeast\",";
        public string BlobHost { get; set; } = "records.blob.core.windows.net";
        public string Blobs { get; set; } = Blob("payroll.txt");
        public List<string> Assignments { get; } = [];
        public Dictionary<string, object> Graph { get; } = new(StringComparer.Ordinal);
        public ConcurrentQueue<Uri> Requests { get; } = new();

        public static string Blob(string name, string properties = "") => $"<Blob><Name>{name}</Name><Properties><Content-Length>40</Content-Length>{properties}</Properties></Blob>";

        public void Assign(string role, string principal, string type = "User", string scope = AccountId, string extra = "") =>
            Assignments.Add($$"""{"name":"a{{Assignments.Count}}","properties":{"scope":"{{scope}}","principalId":"{{principal}}","principalType":"{{type}}","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/{{role}}"{{extra}} } }""");

        private static string Role(string name, string permissions) => $$"""{"name":"{{name}}","properties":{"roleName":"{{name}}","permissions":[{{permissions}}]} }""";

        private static readonly string Roles = string.Join(',',
            Role("reader", """{"actions":["*/read"]}"""),
            Role("contributor", """{"actions":["*"],"notActions":["Microsoft.Authorization/*/Write"]}"""),
            Role("contributor-without-keys", """{"actions":["*"],"notActions":["Microsoft.Storage/storageAccounts/listKeys/action"]}"""),
            Role("blob-reader", """{"dataActions":["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"]}"""),
            Role("blob-everything-but-read", """{"dataActions":["Microsoft.Storage/*"],"notDataActions":["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"]}"""));

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Enqueue(request.RequestUri!);
            return Task.FromResult(Respond(request.RequestUri!));
        }

        private HttpResponseMessage Respond(Uri uri)
        {
            static HttpResponseMessage Ok(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            var path = Uri.UnescapeDataString(uri.PathAndQuery);
            if (uri.Host == "login.microsoftonline.com") return Ok("""{"access_token":"tok","expires_in":3600}""");
            if (uri.Host == "graph.microsoft.com")
            {
                return Graph.Where(r => path.StartsWith("/v1.0" + r.Key, StringComparison.Ordinal)).OrderByDescending(static r => r.Key.Length).Select(static r => r.Value).FirstOrDefault() switch
                {
                    string body => Ok(body),
                    HttpStatusCode status => new HttpResponseMessage(status),
                    _ => new HttpResponseMessage(HttpStatusCode.NotFound),
                };
            }

            if (uri.Host == BlobHost)
            {
                return path.Contains("comp=list", StringComparison.Ordinal)
                    ? Ok($"<R><Blobs>{Blobs}</Blobs><NextMarker/></R>")
                    : Ok("Tax file number (TFN): 865 414 088");
            }

            if (path.Contains("/roleDefinitions", StringComparison.Ordinal)) return Ok($$"""{"value":[{{Roles}}]}""");
            if (path.Contains("/roleAssignments", StringComparison.Ordinal)) return Ok($$"""{"value":[{{string.Join(',', Assignments)}}]}""");
            if (path.StartsWith(Containers, StringComparison.Ordinal)) return Ok("""{"value":[{"name":"hr"},{"name":"canteen"}]}""");
            if (path.Contains("/storageAccounts", StringComparison.Ordinal))
            {
                return Ok($$"""{"value":[{"id":"{{AccountId}}","name":"records",{{Location}}"properties":{"primaryEndpoints":{"blob":"https://{{BlobHost}}/"}{{AccountProperties}} } }]}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private static readonly SourceSettings Live = new(Mode: "live", TenantId: "tenant", ClientId: "client", SubscriptionId: "sub");

    private static Task<ConnectorInventory> DiscoverAsync(FakeAzure azure) =>
        new AzureBlobConnector().DiscoverAsync(new ConnectorContext(new DataSourceConfig("src", "Azure", ConnectorTypes.AzureBlob, true, Live, "2026-01-01", "2026-01-01"), HttpHandler: azure));

    private static IReadOnlyList<AccessGrant> GrantsOn(ConnectorInventory inventory, string container) =>
        inventory.Repositories.Single(r => r.Name == $"records/{container}").Grants;

    [Theory]
    [InlineData("reader", null, null)]
    [InlineData("contributor-without-keys", null, null)]
    [InlineData("blob-everything-but-read", null, null)]
    [InlineData("blob-reader", "read", "rbac-role")]
    [InlineData("contributor", "admin", "storage-account-key")]
    public async Task Role_CountsOnlyIfItOpensBlobs(string role, string? permission, string? mechanism)
    {
        var azure = new FakeAzure();
        azure.Assign(role, Casey);

        var grant = GrantsOn(await DiscoverAsync(azure), "hr").SingleOrDefault();

        Assert.Equal(permission, grant?.Permission);
        Assert.Equal(mechanism, grant?.Mechanism);
    }

    [Fact]
    public async Task AccountKeys_GiveNoAccessWhenTheAccountRefusesThem()
    {
        var azure = new FakeAzure { AccountProperties = ",\"allowSharedKeyAccess\":false" };
        azure.Assign("contributor", Casey);

        Assert.Empty(GrantsOn(await DiscoverAsync(azure), "hr"));
    }

    [Fact]
    public async Task ContainerAssignment_AppliesOnlyToThatContainer()
    {
        var azure = new FakeAzure();
        azure.Assign("blob-reader", Casey, scope: $"{Containers}/hr", extra: ",\"condition\":\"@Resource[...]\"");
        azure.Assign("blob-reader", Sam, scope: "/subscriptions/sub");

        var inventory = await DiscoverAsync(azure);

        Assert.Equal(2, GrantsOn(inventory, "hr").Count);
        Assert.Contains(GrantsOn(inventory, "hr"), static g => g.Summary.EndsWith("subject to a condition", StringComparison.Ordinal));
        Assert.Equal(EntraDirectory.UserId(Sam), Assert.Single(GrantsOn(inventory, "canteen")).PrincipalId);
    }

    [Fact]
    public async Task UnstatedLocation_IsUnknownRatherThanAustralian()
    {
        var inventory = await DiscoverAsync(new FakeAzure { Location = "" });

        Assert.All(inventory.Repositories, static r => Assert.Null(r.Region));
    }

    [Fact]
    public async Task ZoneEndpointFoldersAndArchivedBlobs_AreHandled()
    {
        var azure = new FakeAzure
        {
            BlobHost = "records.z01.blob.storage.azure.net",
            Blobs = FakeAzure.Blob("folder", "<ResourceType>directory</ResourceType>") + FakeAzure.Blob("old.txt", "<AccessTier>Archive</AccessTier>") + FakeAzure.Blob("new.txt"),
        };
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: azure);
        engine.CreateSource(new CreateSourceRequest("Azure", ConnectorTypes.AzureBlob, true, Live));

        var scan = await engine.RunScanAsync();

        Assert.Equal(["new.txt", "new.txt", "old.txt", "old.txt"], scan.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));
        Assert.All(scan.Assets, static a => Assert.Equal(a.Name == "old.txt" ? InspectionStatuses.Unreadable : null, a.InspectionStatus));
        Assert.DoesNotContain(azure.Requests, static u => u.AbsolutePath.EndsWith("/old.txt", StringComparison.Ordinal));
    }

    [Fact]
    public async Task OnePersonsReach_AddsUpAcrossSharePointAndAzure()
    {
        var azure = new FakeAzure();
        azure.Assign("blob-reader", Analysts, "Group", $"{Containers}/hr");
        azure.Graph["/organization"] = """{"value":[{"verifiedDomains":[{"name":"agency.gov.au"}]}]}""";
        azure.Graph["/sites/getAllSites"] = """{"value":[{"id":"s1","displayName":"Records","webUrl":"https://agency.sharepoint.com/sites/records"}]}""";
        azure.Graph["/sites/s1/drives"] = """{"value":[{"id":"d1"}]}""";
        azure.Graph["/drives/d1/root/delta"] = """{"value":[{"id":"f1","name":"brief.txt","file":{} }]}""";
        azure.Graph["/drives/d1/items/f1/content"] = "Tax file number (TFN): 123 456 782";
        azure.Graph["/drives/d1/items/f1/permissions"] = $$"""{"value":[{"id":"p1","roles":["read"],"grantedToV2":{"user":{"id":"{{Casey}}","displayName":"Casey Lee","email":"casey@agency.gov.au"} } }]}""";
        azure.Graph["/directoryObjects/getByIds"] = $$"""{"value":[{"@odata.type":"#microsoft.graph.group","id":"{{Analysts}}","displayName":"Payroll Analysts"}]}""";
        // Casey is the last of 6,001 in the group, and is found all the same.
        var others = string.Concat(Enumerable.Range(0, 6_000).Select(static i => $$"""{"@odata.type":"#microsoft.graph.user","id":"u{{i}}","displayName":"Person {{i}}"},"""));
        azure.Graph[$"/groups/{Analysts}/members"] = $$"""{"value":[{{others}}{"@odata.type":"#microsoft.graph.user","id":"{{Casey}}","displayName":"Casey Lee","userPrincipalName":"casey@agency.gov.au"}]}""";

        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: azure);
        engine.CreateSource(new CreateSourceRequest("Azure", ConnectorTypes.AzureBlob, true, Live with { StorageAccountAllowlist = ["records"] }));
        engine.CreateSource(new CreateSourceRequest("M365", ConnectorTypes.M365SharePoint, true, Live));
        var scan = await engine.RunScanAsync();

        var casey = engine.GetIdentityDetail($"entra:user:{Casey}")!;
        Assert.Equal((2, 2), (casey.TotalReachablePaths, casey.Identity.ReachableSensitiveAssetCount));
        Assert.Contains(casey.Paths, static p => p.ConnectorType == ConnectorTypes.AzureBlob && p.Hops.Contains("Payroll Analysts"));
        Assert.Contains(casey.Paths, static p => p.ConnectorType == ConnectorTypes.M365SharePoint);
    }

    /// <summary>Microsoft 365 lists a notebook as neither a file nor a folder.</summary>
    [Fact]
    public async Task Notebook_IsReadLikeAFolderOrReportedAsNotRead()
    {
        var azure = new FakeAzure();
        azure.Graph["/organization"] = """{"value":[{"verifiedDomains":[{"name":"agency.gov.au"}]}]}""";
        azure.Graph["/sites/getAllSites"] = """{"value":[{"id":"s1","displayName":"Records","webUrl":"https://agency.sharepoint.com/sites/records"}]}""";
        azure.Graph["/sites/s1/drives"] = """{"value":[{"id":"d1"}]}""";
        azure.Graph["/drives/d1/root/delta"] = """{"value":[{"id":"n1","name":"Payroll notes","package":{"type":"oneNote"}},{"id":"n2","name":"Other notes","package":{"type":"oneNote"}},{"id":"g1","name":"Old","folder":{},"parentReference":{"id":"n1"}},{"id":"f1","name":"Section.txt","file":{},"parentReference":{"id":"g1"}}]}""";
        azure.Graph["/drives/d1/items/f1/content"] = "Tax file number (TFN): 123 456 782";
        azure.Graph["/drives/d1/items/f1/permissions"] = """{"value":[]}""";
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: azure);
        engine.CreateSource(new CreateSourceRequest("M365", ConnectorTypes.M365SharePoint, true, Live));

        var scan = await engine.RunScanAsync();

        Assert.Equal("/Payroll notes/Old/Section.txt", Assert.Single(scan.Assets).Path);
        Assert.Contains(scan.Scan.SourceOutcomes!.Single().Gaps, static g => g.Detail == "The notebook 'Other notes' in Records was not read, because Microsoft 365 did not list its sections");
    }

    [Fact]
    public async Task WithoutGraphPermission_AccessIsStillReportedAndTheGapIsStated()
    {
        var azure = new FakeAzure();
        azure.Assign("blob-reader", Casey);
        azure.Graph["/directoryObjects/getByIds"] = HttpStatusCode.Forbidden;
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: azure);
        engine.CreateSource(new CreateSourceRequest("Azure", ConnectorTypes.AzureBlob, true, Live));

        var scan = await engine.RunScanAsync();

        Assert.Contains(scan.Findings[0].ReachablePrincipals, static p => p.DisplayName == "Entra user 11111111");
        Assert.Equal(CoverageScopes.Identity, Assert.Single(scan.Scan.SourceOutcomes!.Single().Gaps).Scope);
    }
}
