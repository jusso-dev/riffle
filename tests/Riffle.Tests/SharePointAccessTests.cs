using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Who can reach a SharePoint or OneDrive file, across every way Graph describes access.</summary>
[Collection("EnvVarSerial")]
public sealed class SharePointAccessTests : IDisposable
{
    private const string SecretVariable = "RIFFLE_TEST_SP_SECRET";
    private const string GroupA = "aaaaaaaa-0000-0000-0000-000000000001";
    private const string GroupB = "bbbbbbbb-0000-0000-0000-000000000002";

    public SharePointAccessTests() => Environment.SetEnvironmentVariable(SecretVariable, "test-only-secret");

    public void Dispose() => Environment.SetEnvironmentVariable(SecretVariable, null);

    /// <summary>A Graph tenancy answering from a table of path prefixes. The longest match wins.</summary>
    private sealed class FakeGraph : HttpMessageHandler
    {
        public Dictionary<string, object> Routes { get; } = new(StringComparer.Ordinal)
        {
            ["/organization"] = """{"value":[{"displayName":"Agency","verifiedDomains":[{"name":"agency.gov.au"},{"name":"agency.onmicrosoft.com"}]}]}""",
            ["/sites/getAllSites"] = """{"value":[{"id":"s1","displayName":"Records","webUrl":"https://agency.sharepoint.com/sites/records","isPersonalSite":false}]}""",
            ["/sites/s1/drives"] = """{"value":[{"id":"d1","name":"Documents"}]}""",
            ["/drives/d1/root/delta"] = Delta(("f1", "payroll.txt", "root")),
        };

        public ConcurrentQueue<string> Requests { get; } = new();

        public static string Delta(params (string Id, string Name, string Parent)[] files) =>
            $$$"""{"value":[{"id":"root","root":{},"folder":{}},{{{string.Join(',', files.Select(static f => $$$"""{"id":"{{{f.Id}}}","name":"{{{f.Name}}}","size":40,"webUrl":"https://agency.sharepoint.com/{{{f.Id}}}","file":{"mimeType":"text/plain"},"parentReference":{"id":"{{{f.Parent}}}"}}"""))}}}]}""";

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Enqueue(uri.AbsoluteUri);
            if (uri.Host == "login.microsoftonline.com") return Task.FromResult(Json("""{"access_token":"tok","expires_in":3600}"""));
            Assert.Equal("graph.microsoft.com", uri.Host);
            Assert.Equal("Bearer tok", request.Headers.Authorization!.ToString());

            var path = Uri.UnescapeDataString(uri.PathAndQuery)["/v1.0".Length..];
            if (path.EndsWith("/content", StringComparison.Ordinal)) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("Tax file number (TFN): 865 414 088") });
            var match = Routes.Where(r => path.StartsWith(r.Key, StringComparison.Ordinal)).OrderByDescending(static r => r.Key.Length).Select(static r => r.Value).FirstOrDefault();
            return Task.FromResult(match switch
            {
                string body => Json(body),
                HttpStatusCode status => new HttpResponseMessage(status),
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            });
        }

        private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private static SourceSettings Settings(bool oneDrive = false, string? region = null) => new(
        Mode: "live", TenantId: "tenant", ClientId: "client", ClientSecretEnvVar: SecretVariable, IncludeOneDrive: oneDrive, Region: region);

    private static async Task<(ConnectorInventory Inventory, CoverageRecorder Coverage)> DiscoverAsync(FakeGraph graph, SourceSettings? settings = null)
    {
        var coverage = new CoverageRecorder();
        var source = new DataSourceConfig("src", "M365", ConnectorTypes.M365SharePoint, true, settings ?? Settings(), "2026-01-01", "2026-01-01");
        return (await new M365SharePointConnector().DiscoverAsync(new ConnectorContext(source, HttpHandler: graph, Coverage: coverage)), coverage);
    }

    private static async Task<(List<string> Exposures, List<AccessGrant> Grants)> ExposuresForAsync(string permissions)
    {
        var graph = new FakeGraph { Routes = { ["/drives/d1/items/f1/permissions"] = $$"""{"value":[{{permissions}}]}""" } };
        var (inventory, _) = await DiscoverAsync(graph);
        var asset = Assert.Single(inventory.Assets);
        var exposures = ExposureAnalyser.Analyse(asset, inventory.Repositories.Single(), inventory.Principals.ToDictionary(static p => p.Id, StringComparer.Ordinal), ["*"]);
        return (exposures.Select(static e => e.Type).ToList(), asset.Grants.ToList());
    }

    [Fact]
    public async Task AnonymousLinkWithNoExpiry_IsReported()
    {
        // Graph reports "never expires" as the minimum date.
        var (exposures, grants) = await ExposuresForAsync("""{"id":"p1","roles":["read"],"expirationDateTime":"0001-01-01T00:00:00Z","link":{"scope":"anonymous"}}""");

        Assert.Contains("anonymous-link", exposures);
        Assert.Contains("never expires", Assert.Single(grants).Summary, StringComparison.Ordinal);
        Assert.Null(grants[0].ExpiresAt);
    }

    [Theory]
    [InlineData("""{"user":{"id":"u1","displayName":"Vendor","email":"pat@vendor.example"}}""", true)]
    [InlineData("""{"user":{"id":"u1","displayName":"Guest","email":"pat_vendor.example#EXT#@agency.onmicrosoft.com"}}""", true)]
    [InlineData("""{"siteUser":{"id":"9","displayName":"Guest","loginName":"i:0#.f|membership|pat_vendor.example#ext#@agency.onmicrosoft.com"}}""", true)]
    [InlineData("""{"user":{"id":"u1","displayName":"Casey","email":"casey@agency.gov.au"}}""", false)]
    public async Task SpecificPeopleLink_ShowsWhoItWasSharedWith(string identity, bool external)
    {
        var (exposures, grants) = await ExposuresForAsync($$"""{"id":"p1","roles":["write"],"link":{"scope":"users"},"grantedToIdentitiesV2":[{{identity}}]}""");

        Assert.Equal(external, Assert.Single(grants).External);
        Assert.Equal("write", grants[0].Permission);
        Assert.Equal(external, exposures.Contains("external-share"));
    }

    [Theory]
    [InlineData("""{"siteUser":{"id":"4","displayName":"Everyone except external users","loginName":"c:0-.f|rolemanager|spo-grid-all-users/tenant"}}""", "overly-broad-group")]
    [InlineData("""{"siteUser":{"id":"4","displayName":"Tout le monde sauf les utilisateurs externes","loginName":"c:0-.f|rolemanager|spo-grid-all-users/tenant"}}""", "overly-broad-group")]
    [InlineData("""{"siteUser":{"id":"3","displayName":"Everyone","loginName":"c:0(.s|true"}}""", "external-share")]
    public async Task TenantWideClaims_AreRecognised(string identity, string expected)
    {
        var (exposures, _) = await ExposuresForAsync($$"""{"id":"p1","roles":["read"],"grantedToV2":{{identity}}}""");

        Assert.Contains(expected, exposures);
    }

    [Fact]
    public async Task NestedGroups_LeadToTheirMembersAcrossPages()
    {
        static string People(string prefix, int count) => string.Join(',', Enumerable.Range(1, count).Select(i => $$"""{"@odata.type":"#microsoft.graph.user","id":"{{prefix}}{{i}}","displayName":"{{prefix}} {{i}}","userPrincipalName":"{{prefix}}{{i}}@agency.gov.au","userType":"Member"}"""));
        var graph = new FakeGraph
        {
            Routes =
            {
                // Access through a security group that appears only as a login claim.
                ["/drives/d1/items/f1/permissions"] = """{"value":[{"id":"p1","roles":["read"],"grantedToV2":{"siteUser":{"id":"7","displayName":"Payroll Team","loginName":"c:0t.c|tenant|GROUP"}}}]}""".Replace("GROUP", GroupA, StringComparison.Ordinal),
                [$"/groups/{GroupA}/members"] = $$"""{"value":[{"@odata.type":"#microsoft.graph.group","id":"{{GroupB}}","displayName":"Contractors"}]}""",
                [$"/groups/{GroupB}/members"] = $$"""{"value":[{{People("staff", 30)}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/groups/page2"}""",
                ["/groups/page2"] = $$"""{"value":[{{People("more", 29)}},{"@odata.type":"#microsoft.graph.user","id":"guest","displayName":"Outside Contractor","userType":"Guest"},{"@odata.type":"#microsoft.graph.group","id":"{{GroupA}}","displayName":"Payroll Team"}]}""",
            },
        };
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: graph);
        engine.CreateSource(new CreateSourceRequest("M365", ConnectorTypes.M365SharePoint, true, Settings(region: "AUS")));

        var scan = await engine.RunScanAsync();

        Assert.True(scan.Scan.CoverageComplete);
        var asset = Assert.Single(scan.Assets);
        Assert.Equal(62, asset.ReachablePrincipalCount);
        Assert.True(asset.ExternalReachable, "A guest two groups deep can reach the file.");
        Assert.Contains(scan.Graph.Paths, static p => p.IdentityName == "Outside Contractor" && p.Hops.Contains("Contractors") && p.Hops.Contains("Payroll Team"));
    }

    [Fact]
    public async Task SiteGroups_WithTheSameNumberOnDifferentSites_StaySeparate()
    {
        var graph = new FakeGraph
        {
            Routes =
            {
                ["/sites/getAllSites"] = """{"value":[{"id":"s1","displayName":"Records","webUrl":"https://agency.sharepoint.com/sites/records"},{"id":"s2","displayName":"Canteen","webUrl":"https://agency.sharepoint.com/sites/canteen"}]}""",
                ["/sites/s2/drives"] = """{"value":[{"id":"d2"}]}""",
                ["/drives/d2/root/delta"] = FakeGraph.Delta(("f2", "menu.txt", "root")),
                ["/drives/d1/items/f1/permissions"] = """{"value":[{"id":"p","roles":["read"],"grantedToV2":{"siteGroup":{"id":"5","displayName":"Records Members"}}}]}""",
                ["/drives/d2/items/f2/permissions"] = """{"value":[{"id":"p","roles":["read"],"grantedToV2":{"siteGroup":{"id":"5","displayName":"Canteen Members"}}}]}""",
            },
        };

        var (inventory, _) = await DiscoverAsync(graph);

        Assert.Equal(["Canteen Members", "Records Members"], inventory.Principals.Select(static p => p.DisplayName).Order(StringComparer.Ordinal));
        Assert.Equal(2, inventory.Assets.Select(static a => Assert.Single(a.Grants).PrincipalId).Distinct().Count());
    }

    [Fact]
    public async Task OneDrives_AreFoundFromTheSiteList_IncludingFormerStaff()
    {
        var graph = new FakeGraph
        {
            Routes =
            {
                ["/sites/getAllSites"] = """
                    {"value":[
                      {"id":"root","displayName":"Home","webUrl":"https://agency.sharepoint.com","siteCollection":{"hostname":"agency.sharepoint.com","dataLocationCode":"AUS"}},
                      {"id":"s1","displayName":"Records","webUrl":"https://agency.sharepoint.com/sites/records"},
                      {"id":"od","displayName":"Former Staff","webUrl":"https://agency-my.sharepoint.com/personal/former","isPersonalSite":true}]}
                    """,
                ["/sites/od/drives"] = """{"value":[{"id":"d9","owner":{"user":{"id":"u9","displayName":"Former Staff","email":"former@agency.gov.au"}}}]}""",
                ["/drives/d9/root/delta"] = FakeGraph.Delta(("f9", "copy.txt", "root")),
            },
        };

        var (without, _) = await DiscoverAsync(graph);
        Assert.DoesNotContain(without.Repositories, static r => r.Kind == "onedrive");

        var (with, _) = await DiscoverAsync(graph, Settings(oneDrive: true));
        var drive = with.Repositories.Single(static r => r.Kind == "onedrive");
        Assert.Equal("OneDrive: Former Staff", drive.Name);
        Assert.Equal("entra:user:u9", Assert.Single(drive.Grants).PrincipalId);

        // Location is stated once per hostname, applies to that hostname only, and is otherwise unknown.
        Assert.Equal("AUS", with.Repositories.Single(static r => r.Name == "Records").Region);
        Assert.Null(drive.Region);
    }

    [Fact]
    public async Task DeeplyNestedFile_IsFoundWithItsFullPath()
    {
        var folders = string.Join(',', Enumerable.Range(1, 12).Select(static i => $$$"""{"id":"l{{{i}}}","name":"L{{{i}}}","folder":{},"parentReference":{"id":"{{{(i == 1 ? "root" : $"l{i - 1}")}}}"}}"""));
        var graph = new FakeGraph { Routes = { ["/drives/d1/root/delta"] = FakeGraph.Delta(("f1", "deep.txt", "l12")).Replace("""{"value":[""", $$"""{"value":[{{folders}},""", StringComparison.Ordinal) } };

        var (inventory, _) = await DiscoverAsync(graph);

        Assert.Equal("/L1/L2/L3/L4/L5/L6/L7/L8/L9/L10/L11/L12/deep.txt", Assert.Single(inventory.Assets).Path);
    }

    [Fact]
    public async Task ListingThatFailsPartway_IsReportedAsAGap()
    {
        var graph = new FakeGraph
        {
            Routes =
            {
                ["/sites/getAllSites"] = """{"value":[{"id":"s1","displayName":"Records","webUrl":"https://agency.sharepoint.com/sites/records"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/sites/page2"}""",
                ["/sites/page2"] = HttpStatusCode.Forbidden,
            },
        };

        var (inventory, coverage) = await DiscoverAsync(graph);

        Assert.Single(inventory.Assets);
        Assert.Equal(CoverageScopes.Inventory, Assert.Single(coverage.Summarise()).Scope);
    }

    [Fact]
    public async Task PageLinkToAnotherHost_IsNeverFollowed()
    {
        var graph = new FakeGraph { Routes = { ["/drives/d1/root/delta"] = """{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/x"}""" } };

        await Assert.ThrowsAsync<InvalidOperationException>(() => DiscoverAsync(graph));
        Assert.DoesNotContain(graph.Requests, static r => r.Contains("attacker", StringComparison.Ordinal));
    }

    [Fact]
    public async Task OneTokenServesAWholeScan()
    {
        var graph = new FakeGraph { Routes = { ["/drives/d1/root/delta"] = FakeGraph.Delta([.. Enumerable.Range(1, 40).Select(static i => ($"f{i}", $"file{i}.txt", "root"))]) } };
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: graph);
        engine.CreateSource(new CreateSourceRequest("M365", ConnectorTypes.M365SharePoint, true, Settings()));

        Assert.Equal(40, (await engine.RunScanAsync()).Scan.AssetsScanned);
        Assert.Single(graph.Requests, static r => r.Contains("oauth2", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CertificateCredential_IsSignedByTheCertificateKey()
    {
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=riffle-test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(path, $"{certificate.ExportCertificatePem()}\n{key.ExportPkcs8PrivateKeyPem()}");
            var parts = EntraTokenProvider.SignAssertion(path, "https://login.example/token", "client").Split('.');
            static byte[] Decode(string value) => System.Buffers.Text.Base64Url.DecodeFromChars(value);

            using var header = JsonDocument.Parse(Decode(parts[0]));
            using var claims = JsonDocument.Parse(Decode(parts[1]));
            Assert.Equal("PS256", header.RootElement.GetProperty("alg").GetString());
            Assert.Equal(SHA256.HashData(certificate.RawData), Decode(header.RootElement.GetProperty("x5t#S256").GetString()!));
            Assert.Equal("client", claims.RootElement.GetProperty("sub").GetString());
            Assert.True(key.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), Decode(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
