using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

public sealed class GoogleStorageTests : IDisposable
{
    private const string TokenVariable = "RIFFLE_TEST_GOOGLE_TOKEN";
    private const string KeyVariable = "RIFFLE_TEST_GOOGLE_KEY";

    public GoogleStorageTests() => Environment.SetEnvironmentVariable(TokenVariable, "made-up-token");

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(TokenVariable, null);
        Environment.SetEnvironmentVariable(KeyVariable, null);
    }

    /// <summary>Answers like Google does for one project. Replies are chosen by the start of the path.</summary>
    private sealed class FakeGoogle : HttpMessageHandler
    {
        public Dictionary<string, string> Replies { get; } = new(StringComparer.Ordinal)
        {
            ["/v3/projects/agency:getIamPolicy"] = """{"bindings":[{"role":"roles/owner","members":["user:lead@agency.gov.au"]}]}""",
            ["/v1/roles/storage.objectViewer"] = """{"includedPermissions":["storage.objects.get","storage.objects.list"]}""",
            ["/v1/roles/storage.legacyBucketReader"] = """{"includedPermissions":["storage.objects.list","storage.buckets.get"]}""",
            ["/v1/roles/owner"] = """{"includedPermissions":["storage.buckets.list"]}""",
            ["/storage/v1/b/files/iam"] = """{"bindings":[]}""",
            ["/storage/v1/b/files/managedFolders"] = "{}",
            ["/storage/v1/b/files/o"] = """{"items":[{"name":"payroll.csv","size":"9","contentType":"text/csv","updated":"2026-12-01T00:00:00Z"}]}""",
            ["/storage/v1/b"] = Bucket(uniform: true),
        };

        public Dictionary<string, HttpStatusCode> Refuse { get; } = new(StringComparer.Ordinal);
        public ConcurrentQueue<Uri> Requests { get; } = [];
        public ConcurrentQueue<string> Forms { get; } = [];

        public static string Bucket(bool uniform, string prevention = "inherited", string name = "files") =>
            $$$"""{"items":[{"name":"{{{name}}}","projectNumber":"42","location":"AUSTRALIA-SOUTHEAST1","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":{{{(uniform ? "true" : "false")}}}},"publicAccessPrevention":"{{{prevention}}}"}}]}""";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Enqueue(uri);
            if (uri.Host == "oauth2.googleapis.com")
            {
                Forms.Enqueue(await request.Content!.ReadAsStringAsync(cancellationToken));
                return Json("""{"access_token":"from-key","expires_in":3600}""");
            }

            foreach (var (part, status) in Refuse)
            {
                if (uri.PathAndQuery.Contains(part, StringComparison.Ordinal)) return new HttpResponseMessage(status);
            }

            if (uri.Query.Contains("alt=media", StringComparison.Ordinal)) return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("0123456789") };
            var reply = Replies.Where(r => uri.AbsolutePath == r.Key || uri.PathAndQuery == r.Key).OrderByDescending(static r => r.Key.Length).Select(static r => r.Value).FirstOrDefault();
            return reply is null ? new HttpResponseMessage(HttpStatusCode.NotFound) : Json(reply);
        }

        private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private static ConnectorContext Context(FakeGoogle google, SourceSettings? settings = null) => new(
        new DataSourceConfig("src", "Google", ConnectorTypes.GcsBucket, true, settings ?? new SourceSettings(Mode: "live", ProjectId: "agency", DelegatedTokenEnvVar: TokenVariable), "", ""),
        HttpHandler: google,
        Coverage: new CoverageRecorder());

    [Fact]
    public async Task ARoleOnTheProject_ReachesEveryBucket()
    {
        var google = new FakeGoogle();
        google.Replies["/v3/projects/agency:getIamPolicy"] = """
            {"bindings":[
              {"role":"roles/storage.objectViewer","members":["group:analysts@agency.gov.au"]},
              {"role":"roles/storage.legacyBucketReader","members":["user:lister@agency.gov.au"]},
              {"role":"roles/owner","members":["user:lead@agency.gov.au"]}]}
            """;

        var bucket = Assert.Single((await new GcsStorageConnector().DiscoverAsync(Context(google))).Repositories);

        // Listing names is not reading, and a project owner is not given files by that role alone.
        var grant = Assert.Single(bucket.Grants);
        Assert.Equal(("gcp:group:analysts@agency.gov.au", "gcp-project-role", "read"), (grant.PrincipalId, grant.Mechanism, grant.Permission));
        Assert.False(bucket.PublicAccessEnabled);
    }

    [Fact]
    public async Task ProjectOwners_AreExpandedToThePeopleWhoAreOwners()
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b/files/iam"] = """{"bindings":[{"role":"roles/storage.legacyObjectOwner","members":["projectOwner:agency","deleted:user:gone@agency.gov.au?uid=1"]}]}""";

        var inventory = await new GcsStorageConnector().DiscoverAsync(Context(google));

        var grant = Assert.Single(Assert.Single(inventory.Repositories).Grants);
        Assert.Equal(["gcp:user:lead@agency.gov.au"], inventory.Principals.Single(p => p.Id == grant.PrincipalId).MemberIds);
    }

    [Theory]
    [InlineData("roles/storage.objectViewer", "inherited", true)]
    [InlineData("roles/storage.objectViewer", "enforced", false)]
    [InlineData("roles/storage.legacyBucketReader", "inherited", false)]
    [InlineData("projects/agency/roles/unknown", "inherited", true)]
    public async Task ABucketIsPublic_OnlyIfAnyoneCanReadItsFiles(string role, string prevention, bool expected)
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b"] = FakeGoogle.Bucket(uniform: true, prevention);
        google.Replies["/storage/v1/b/files/iam"] = $$"""{"bindings":[{"role":"{{role}}","members":["allUsers"]}]}""";

        var bucket = Assert.Single((await new GcsStorageConnector().DiscoverAsync(Context(google))).Repositories);

        Assert.Equal(expected, bucket.PublicAccessEnabled);
        Assert.Equal(expected, bucket.Grants.Any(static g => g.Anonymous));
    }

    [Fact]
    public async Task OnePublicFile_IsFoundInABucketThatIsNotPublic()
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b"] = FakeGoogle.Bucket(uniform: false);
        google.Replies["/storage/v1/b/files/o"] = """
            {"items":[
              {"name":"open.csv","acl":[{"entity":"allUsers","role":"READER"},{"entity":"project-owners-42","role":"OWNER"}]},
              {"name":"closed.csv","acl":[{"entity":"user-robot@agency.iam.gserviceaccount.com","role":"OWNER"}]}]}
            """;

        var inventory = await new GcsStorageConnector().DiscoverAsync(Context(google));

        Assert.False(Assert.Single(inventory.Repositories).PublicAccessEnabled);
        var open = inventory.Assets.Single(static a => a.Name == "open.csv");
        Assert.Contains(open.Grants, static g => g is { Anonymous: true, Mechanism: "object-permission-public" });
        Assert.Contains(open.Grants, static g => g.PrincipalId == "gcp:projectOwner:agency");
        Assert.Equal("gcp:serviceAccount:robot@agency.iam.gserviceaccount.com", Assert.Single(inventory.Assets.Single(static a => a.Name == "closed.csv").Grants).PrincipalId);
        Assert.Contains("projection=full", google.Requests.Last(static r => r.AbsolutePath.EndsWith("/o", StringComparison.Ordinal)).Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FilePermissionsThatCannotBeRead_AreAGapAndTheFilesAreStillListed()
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b"] = FakeGoogle.Bucket(uniform: false);
        google.Refuse["projection=full"] = HttpStatusCode.Forbidden;

        var context = Context(google);
        var inventory = await new GcsStorageConnector().DiscoverAsync(context);

        Assert.Single(inventory.Assets);
        Assert.Contains("storage.objects.getIamPolicy", Assert.Single(inventory.Gaps!).Detail, StringComparison.Ordinal);
        Assert.Empty(context.Coverage!.Summarise());
    }

    [Fact]
    public async Task AFolderPolicy_AppliesOnlyInsideTheFolder()
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b/files/managedFolders"] = """{"items":[{"name":"shared/"}]}""";
        google.Replies["/storage/v1/b/files/managedFolders/shared%2F/iam"] = """{"bindings":[{"role":"roles/storage.objectViewer","members":["user:guest@gmail.com"]}]}""";
        google.Replies["/storage/v1/b/files/o"] = """{"items":[{"name":"shared/a.csv"},{"name":"other/b.csv"}]}""";

        var assets = (await new GcsStorageConnector().DiscoverAsync(Context(google))).Assets;

        Assert.True(Assert.Single(assets.Single(static a => a.Name == "a.csv").Grants).External);
        Assert.Empty(assets.Single(static a => a.Name == "b.csv").Grants);
    }

    [Fact]
    public async Task EveryPageIsRead_AndStoppingAtTheLimitIsAGap()
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b"] = """{"nextPageToken":"p2","items":[]}""";
        google.Replies["/storage/v1/b?project=agency&maxResults=1000&pageToken=p2"] = FakeGoogle.Bucket(uniform: true);
        google.Replies["/storage/v1/b/files/o"] = """{"nextPageToken":"o2","items":[{"name":"1"},{"name":"2"}]}""";
        google.Replies["/storage/v1/b/files/o?maxResults=1000&projection=noAcl&fields=nextPageToken,items(name,size,updated,contentType)&pageToken=o2"] = """{"items":[{"name":"3"},{"name":"4"}]}""";

        var all = await new GcsStorageConnector().DiscoverAsync(Context(google));
        Assert.Equal(["1", "2", "3", "4"], all.Assets.Select(static a => a.Name));
        Assert.Empty(all.Gaps!);

        var limited = await new GcsStorageConnector().DiscoverAsync(Context(google, new SourceSettings(Mode: "live", ProjectId: "agency", DelegatedTokenEnvVar: TokenVariable, MaxItemsPerRepository: 3)));
        Assert.Equal(3, limited.Assets.Count);
        Assert.Contains("holds more than 3 items", Assert.Single(limited.Gaps!).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NamedBuckets_AreOpenedWithoutListingTheRest()
    {
        var google = new FakeGoogle();
        google.Replies["/storage/v1/b/files"] = """{"name":"files","location":"US"}""";

        var inventory = await new GcsStorageConnector().DiscoverAsync(Context(google, new SourceSettings(Mode: "live", ProjectId: "agency", DelegatedTokenEnvVar: TokenVariable, BucketAllowlist: ["files", "missing"])));

        Assert.Equal("gs://files", Assert.Single(inventory.Repositories).Name);
        Assert.Contains("missing could not be opened", Assert.Single(inventory.Gaps!).Detail, StringComparison.Ordinal);
        Assert.DoesNotContain(google.Requests, static r => r.AbsolutePath == "/storage/v1/b");
    }

    [Fact]
    public async Task RolesThatCannotBeRead_AreAGapUnlessTheirNamesSayEnough()
    {
        var google = new FakeGoogle();
        google.Replies.Remove("/v1/roles/storage.objectViewer");
        google.Replies["/v3/projects/agency:getIamPolicy"] = """
            {"bindings":[
              {"role":"roles/storage.objectViewer","members":["user:a@agency.gov.au"]},
              {"role":"projects/agency/roles/custom","members":["user:b@agency.gov.au"]}]}
            """;

        var inventory = await new GcsStorageConnector().DiscoverAsync(Context(google));

        Assert.Equal("gcp:user:a@agency.gov.au", Assert.Single(Assert.Single(inventory.Repositories).Grants).PrincipalId);
        Assert.Contains("projects/agency/roles/custom", Assert.Single(inventory.Gaps!).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AServiceAccountKey_SignsInOnceAndAsksForAccessToPermissions()
    {
        using var rsa = RSA.Create(2048);
        var key = new Dictionary<string, string>
        {
            ["client_email"] = "scanner@agency.iam.gserviceaccount.com", ["private_key"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["private_key_id"] = "k1", ["token_uri"] = "https://oauth2.googleapis.com/token",
        };
        Environment.SetEnvironmentVariable(KeyVariable, JsonSerializer.Serialize(key));
        var google = new FakeGoogle();
        var context = Context(google, new SourceSettings(Mode: "live", ProjectId: "agency", ServiceAccountJsonEnvVar: KeyVariable));
        var connector = new GcsStorageConnector();

        Assert.Equal("scanner@agency.iam.gserviceaccount.com", (await connector.TestConnectionAsync(context)).Identity);
        var asset = Assert.Single((await connector.DiscoverAsync(context)).Assets);
        Assert.Equal("01234", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, asset, 5)));

        // Google refuses the read-only storage scope when Riffle asks who can open a bucket.
        var assertion = Uri.UnescapeDataString(Assert.Single(google.Forms).Split("assertion=")[1]).Split('.');
        using var claims = JsonDocument.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(assertion[1]));
        Assert.Equal("https://www.googleapis.com/auth/cloud-platform", claims.RootElement.GetProperty("scope").GetString());
        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes($"{assertion[0]}.{assertion[1]}"), System.Buffers.Text.Base64Url.DecodeFromChars(assertion[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"client_email":"a@b","private_key":"k","token_uri":"http://attacker.example/token"}""")]
    public void AnUnusableKey_IsRefused(string json) =>
        Assert.Throws<InvalidOperationException>(() => GoogleTokenProvider.ParseServiceAccount(json));

    private static async Task<(ConnectorInventory Inventory, IReadOnlyList<CoverageGap> Gaps)> DiscoverAsync(IDataConnector connector, FakeGoogle google, SourceSettings? settings = null)
    {
        var context = new ConnectorContext(
            new DataSourceConfig("src", "Google", connector.ConnectorType, true, settings ?? new SourceSettings(Mode: "live", ProjectId: "agency", DelegatedTokenEnvVar: TokenVariable), "", ""),
            HttpHandler: google,
            Coverage: new CoverageRecorder());
        return (await connector.DiscoverAsync(context), context.Coverage!.Summarise());
    }

    [Fact]
    public async Task BigQuery_ListsEveryTableAndEveryoneAddedToADataset()
    {
        var google = new FakeGoogle();
        google.Replies["/v1/roles/owner"] = """{"includedPermissions":["bigquery.tables.getData"]}""";
        google.Replies["/bigquery/v2/projects/agency/datasets"] = """{"nextPageToken":"d2","datasets":[]}""";
        google.Replies["/bigquery/v2/projects/agency/datasets?maxResults=1000&pageToken=d2"] = """{"datasets":[{"datasetReference":{"datasetId":"hr"}}]}""";
        google.Replies["/bigquery/v2/projects/agency/datasets/hr"] = """
            {"location":"US","access":[
              {"role":"READER","userByEmail":"mina@agency.gov.au"},
              {"role":"WRITER","userByEmail":"etl@agency.iam.gserviceaccount.com"},
              {"role":"roles/bigquery.metadataViewer","userByEmail":"names@agency.gov.au"},
              {"role":"OWNER","specialGroup":"projectOwners"},
              {"view":{"tableId":"v"}}]}
            """;
        google.Replies["/bigquery/v2/projects/agency/datasets/hr/tables"] = """{"nextPageToken":"t2","tables":[{"type":"TABLE","tableReference":{"tableId":"one"}},{"type":"VIEW","tableReference":{"tableId":"v"}}]}""";
        google.Replies["/bigquery/v2/projects/agency/datasets/hr/tables?maxResults=1000&pageToken=t2"] = """{"tables":[{"type":"TABLE","tableReference":{"tableId":"two"}}]}""";

        var (inventory, gaps) = await DiscoverAsync(new BigQueryWarehouseConnector(), google);

        Assert.Equal(["hr-one.jsonl", "hr-two.jsonl"], inventory.Assets.Select(static a => a.Name));
        Assert.Equal(
            [("gcp:projectOwner:agency", "admin"), ("gcp:serviceAccount:etl@agency.iam.gserviceaccount.com", "write"), ("gcp:user:lead@agency.gov.au", "read"), ("gcp:user:mina@agency.gov.au", "read")],
            Assert.Single(inventory.Repositories).Grants.Select(static g => (g.PrincipalId, g.Permission)).Order());
        Assert.Empty(gaps);
    }

    [Fact]
    public async Task BigQuery_ReadsNestedRecordsUnderTheirNamesUntilItHasEnoughRows()
    {
        const string Table = "/bigquery/v2/projects/agency/datasets/hr/tables/staff";
        static string Row(string tfn) => $$$$"""{"f":[{"v":"{{{{tfn}}}}"},{"v":{"f":[{"v":"mina@agency.gov.au"},{"v":[{"v":"0412 345 678"},{"v":"02 6000 0000"}]}]}},{"v":null}]}""";
        var google = new FakeGoogle();
        google.Replies[Table] = """
            {"schema":{"fields":[{"name":"tfn","type":"STRING"},{"name":"contact","type":"RECORD","fields":[{"name":"email","type":"STRING"},{"name":"phones","type":"STRING","mode":"REPEATED"}]},{"name":"note","type":"STRING"}]}}
            """;
        google.Replies[$"{Table}/data?maxResults=3"] = $$"""{"totalRows":"90000","pageToken":"p2","rows":[{{Row("1")}},{{Row("2")}}]}""";
        google.Replies[$"{Table}/data?maxResults=1&pageToken=p2"] = $$"""{"totalRows":"90000","pageToken":"p3","rows":[{{Row("3")}}]}""";
        var asset = new DiscoveredAsset(
            "bq", "bigquery://agency/hr/staff", "src", ConnectorTypes.BigQueryWarehouse, "r", "hr", "hr-staff.jsonl", "/hr/staff", "application/x-ndjson", 0, "", [],
            Metadata: new Dictionary<string, string> { ["projectId"] = "agency", ["datasetId"] = "hr", ["tableId"] = "staff" });

        var text = Encoding.UTF8.GetString(await new BigQueryWarehouseConnector().ReadAssetSampleAsync(
            Context(google, new SourceSettings(Mode: "live", ProjectId: "agency", DelegatedTokenEnvVar: TokenVariable, MaxSampleRows: 3)), asset, 100_000));

        Assert.Equal("""{"tfn":"1","contact":{"email":"mina@agency.gov.au","phones":["0412 345 678","02 6000 0000"]},"note":null}""", text.Split('\n')[0]);
        Assert.Equal(3, text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Equal((3, 90_000), asset.Rows);
    }

    [Fact]
    public async Task Firestore_FindsItsOwnCollectionsAndTestsWhetherAnyoneCanReadThem()
    {
        var google = new FakeGoogle();
        const string Documents = "/v1/projects/agency/databases/%28default%29/documents";
        google.Replies["/v1/roles/owner"] = """{"includedPermissions":["datastore.entities.get"]}""";
        google.Replies["/v1/projects/agency/databases"] = """{"databases":[{"name":"projects/agency/databases/(default)","locationId":"australia-southeast1","type":"FIRESTORE_NATIVE"},{"name":"projects/agency/databases/old","type":"DATASTORE_MODE"}]}""";
        google.Replies[$"{Documents}:listCollectionIds"] = """{"collectionIds":["people","private"]}""";
        google.Replies[$"{Documents}/people?pageSize=1"] = """{"documents":[]}""";
        google.Replies[$"{Documents}/people?pageSize=200"] = """{"nextPageToken":"p2","documents":[{"fields":{"tfn":{"stringValue":"865 414 088"}}}]}""";
        google.Replies[$"{Documents}/people?pageSize=199&pageToken=p2"] = """{"documents":[{"fields":{"tfn":{"stringValue":"123 456 782"}}}]}""";
        google.Refuse[$"{Documents}/private?pageSize=1"] = HttpStatusCode.Forbidden;

        var (inventory, gaps) = await DiscoverAsync(new GcpFirestoreConnector(), google);

        Assert.Equal([("(default)-people", true), ("(default)-private", false)], inventory.Repositories.Select(static r => (r.Id[(r.Id.IndexOf("(d", StringComparison.Ordinal))..].Replace(':', '-'), r.PublicAccessEnabled)));
        Assert.Contains("Datastore mode", Assert.Single(gaps).Detail, StringComparison.Ordinal);
        Assert.Contains("123 456 782", Encoding.UTF8.GetString(await new GcpFirestoreConnector().ReadAssetSampleAsync(
            Context(google), inventory.Assets[0], 4096)), StringComparison.Ordinal);
        Assert.False(inventory.Assets[0].Metadata!.ContainsKey(DiscoveredAsset.SampledKey)); // Every page was read.
    }

    [Fact]
    public async Task SecretManager_NamesWhoCanReadEachSecret()
    {
        var google = new FakeGoogle();
        google.Replies["/v1/roles/owner"] = """{"includedPermissions":["secretmanager.versions.access"]}""";
        google.Replies["/v1/roles/secretmanager.viewer"] = """{"includedPermissions":["secretmanager.secrets.list"]}""";
        google.Replies["/v1/projects/agency/secrets"] = """{"nextPageToken":"s2","secrets":[]}""";
        google.Replies["/v1/projects/agency/secrets?pageSize=250&pageToken=s2"] = """{"secrets":[{"name":"projects/1/secrets/db_key","replication":{"automatic":{}}},{"name":"projects/1/secrets/db-key","replication":{"automatic":{}}}]}""";
        google.Replies["/v1/projects/agency/secrets/db_key:getIamPolicy"] = """{"bindings":[{"role":"roles/secretmanager.viewer","members":["user:lister@agency.gov.au"]},{"role":"projects/agency/roles/odd","members":["user:who@agency.gov.au"]}]}""";
        google.Replies["/v1/projects/agency/secrets/db-key:getIamPolicy"] = "{}";

        var (inventory, gaps) = await DiscoverAsync(new GcpSecretManagerConnector(), google);

        Assert.Equal(2, inventory.Assets.Select(static a => a.Id).Distinct().Count());
        Assert.All(inventory.Repositories, static r => Assert.Equal(["gcp:user:lead@agency.gov.au"], r.Grants.Select(static g => g.PrincipalId)));
        Assert.All(inventory.Repositories, static r => Assert.Null(r.DeclaredClassification));
        Assert.Contains("projects/agency/roles/odd", Assert.Single(gaps).Detail, StringComparison.Ordinal);
    }
}
