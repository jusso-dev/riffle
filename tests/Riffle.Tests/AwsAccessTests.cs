using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Riffle.Engine;
using Riffle.Engine.Store;
using Xunit;

namespace Riffle.Tests;

/// <summary>Who can reach an S3 object, judged the way AWS judges it.</summary>
[Collection("EnvVarSerial")]
public sealed class AwsAccessTests : IDisposable
{
    private const string Account = "111122223333";
    private const string OtherAccount = "444455556666";

    private static readonly string[] CredentialVariables =
    [
        "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_EC2_METADATA_DISABLED",
    ];

    private readonly Dictionary<string, string?> _original = CredentialVariables.ToDictionary(static v => v, Environment.GetEnvironmentVariable);

    public AwsAccessTests()
    {
        foreach (var name in CredentialVariables) Environment.SetEnvironmentVariable(name, null);
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIATESTONLY00000000");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "test-only-secret");
    }

    public void Dispose()
    {
        foreach (var (name, value) in _original) Environment.SetEnvironmentVariable(name, value);
    }

    /// <summary>An AWS account with one bucket. Unset properties behave like an unconfigured setting.</summary>
    private sealed class FakeAws : HttpMessageHandler
    {
        public string Region { get; set; } = "ap-southeast-2";
        public bool StateRegionInListing { get; set; } = true;
        public string? BucketPolicy { get; set; }
        public string? BucketBlock { get; set; }
        public string? AccountBlock { get; set; }
        public string? IamDetails { get; set; }
        public string[] Keys { get; set; } = ["public/form.txt", "private/payroll.txt"];
        public string StorageClass { get; set; } = "STANDARD";
        public HashSet<string> Denied { get; } = new(StringComparer.Ordinal);
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            lock (Requests) Requests.Add(uri);
            return Task.FromResult(Respond(request, uri));
        }

        private HttpResponseMessage Respond(HttpRequestMessage request, Uri uri)
        {
            static HttpResponseMessage Ok(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/xml") };
            HttpResponseMessage Setting(string name, string? body) =>
                Denied.Contains(name) ? new(HttpStatusCode.Forbidden) : body is null ? new(HttpStatusCode.NotFound) : Ok(body);

            if (uri.Host.StartsWith("sts.", StringComparison.Ordinal)) return Ok($"<R><GetCallerIdentityResult><Account>{Account}</Account></GetCallerIdentityResult></R>");
            if (uri.Host == "iam.amazonaws.com") return Setting("iam", uri.Query.Contains("GetAccountAuthorizationDetails", StringComparison.Ordinal) ? IamDetails : null);
            if (uri.Host == $"{Account}.s3-control.ap-southeast-2.amazonaws.com")
            {
                Assert.Contains("x-amz-account-id", request.Headers.GetValues("Authorization").Single(), StringComparison.Ordinal);
                return Setting("accountBlock", AccountBlock);
            }

            if (uri.Host == "s3.ap-southeast-2.amazonaws.com")
            {
                var region = StateRegionInListing ? $"<BucketRegion>{Region}</BucketRegion>" : string.Empty;
                return Setting("list", $"<L><Buckets><Bucket><Name>records</Name>{region}</Bucket></Buckets></L>");
            }

            if (request.Method == HttpMethod.Head)
            {
                var head = new HttpResponseMessage(HttpStatusCode.Forbidden);
                head.Headers.Add("x-amz-bucket-region", Region);
                return head;
            }

            // A bucket answers only on the endpoint of the region it lives in.
            if (uri.Host != $"records.s3.{Region}.amazonaws.com") return new HttpResponseMessage(HttpStatusCode.MovedPermanently);
            if (uri.Query.StartsWith("?publicAccessBlock", StringComparison.Ordinal)) return Setting("block", BucketBlock);
            if (uri.Query.StartsWith("?policy", StringComparison.Ordinal)) return Setting("policy", BucketPolicy);
            if (uri.Query.StartsWith("?encryption", StringComparison.Ordinal)) return Setting("encryption", "<E><SSEAlgorithm>AES256</SSEAlgorithm></E>");
            if (uri.Query.Contains("list-type=2", StringComparison.Ordinal))
            {
                var items = string.Concat(Keys.Select(k => $"<Contents><Key>{k}</Key><Size>10</Size><StorageClass>{StorageClass}</StorageClass></Contents>"));
                return Setting("objects", $"<L><IsTruncated>{(Keys.Length > 2 ? "true" : "false")}</IsTruncated><NextContinuationToken>more</NextContinuationToken>{items}</L>");
            }

            return uri.Query.Length > 0 ? new HttpResponseMessage(HttpStatusCode.NotFound) : Ok("Employee tax file number (TFN): 865 414 088");
        }
    }

    private static DataSourceConfig Source(SourceSettings? settings = null) =>
        new("src", "AWS", ConnectorTypes.AwsS3, true, settings ?? new SourceSettings(Mode: "live"), "2026-01-01", "2026-01-01");

    private static Task<ConnectorInventory> DiscoverAsync(FakeAws aws, SourceSettings? settings = null) =>
        new AwsS3Connector().DiscoverAsync(new ConnectorContext(Source(settings), HttpHandler: aws));

    private static string Policy(string principal, string resource = "arn:aws:s3:::records/*", string action = "s3:GetObject", string condition = "", string effect = "Allow") =>
        $$"""{"Statement":[{"Effect":"{{effect}}","Principal":{{principal}},"Action":"{{action}}","Resource":"{{resource}}"{{condition}}}]}""";

    private const string Everyone = "\"*\"";

    private static string Block(string setting) => $"<PublicAccessBlockConfiguration><{setting}>true</{setting}></PublicAccessBlockConfiguration>";

    private static IReadOnlyList<string> Exposures(ConnectorInventory inventory, string key)
    {
        var asset = inventory.Assets.Single(a => a.Path == key);
        var principals = inventory.Principals.ToDictionary(static p => p.Id, StringComparer.Ordinal);
        return ExposureAnalyser.Analyse(asset, inventory.Repositories.Single(), principals).Select(static e => e.Type).ToList();
    }

    [Fact]
    public async Task PublicPolicy_IsReportedAsPublic()
    {
        var inventory = await DiscoverAsync(new FakeAws { BucketPolicy = Policy(Everyone) });

        Assert.True(inventory.Repositories.Single().PublicAccessEnabled);
        Assert.Contains("public-bucket", Exposures(inventory, "private/payroll.txt"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PublicPolicyNeutralisedByBlockPublicAccess_IsNotReportedAsPublic(bool blockOnAccount)
    {
        var aws = new FakeAws { BucketPolicy = Policy(Everyone) };
        if (blockOnAccount) aws.AccountBlock = Block("RestrictPublicBuckets");
        else aws.BucketBlock = Block("RestrictPublicBuckets");

        var inventory = await DiscoverAsync(aws);

        Assert.False(inventory.Repositories.Single().PublicAccessEnabled);
        Assert.Empty(Exposures(inventory, "private/payroll.txt"));
    }

    [Fact]
    public async Task BlockPublicPolicyAlone_DoesNotHideAPolicyThatAlreadyExists()
    {
        var inventory = await DiscoverAsync(new FakeAws { BucketPolicy = Policy(Everyone), BucketBlock = Block("BlockPublicPolicy") });

        Assert.True(inventory.Repositories.Single().PublicAccessEnabled);
    }

    [Fact]
    public async Task PublicPrefix_ExposesOnlyTheObjectsUnderIt()
    {
        var inventory = await DiscoverAsync(new FakeAws { BucketPolicy = Policy(Everyone, "arn:aws:s3:::records/public/*") });

        Assert.Contains("public-bucket", Exposures(inventory, "public/form.txt"));
        Assert.Empty(Exposures(inventory, "private/payroll.txt"));
    }

    [Theory]
    [InlineData("\"arn:aws:iam::444455556666:role/Analytics\"", true)]
    [InlineData("\"444455556666\"", true)]
    [InlineData("\"arn:aws:iam::111122223333:root\"", false)]
    [InlineData("\"arn:aws:iam::111122223333:role/external-reporting\"", false)]
    public async Task CrossAccountAccess_IsJudgedByAccountNumber(string principal, bool external)
    {
        var inventory = await DiscoverAsync(new FakeAws { BucketPolicy = Policy($"{{\"AWS\":{principal}}}") });

        Assert.Equal(external, Exposures(inventory, "private/payroll.txt").Contains("cross-account-access"));
    }

    [Fact]
    public async Task OffshoreBucket_IsScannedInItsOwnRegionAndFlagged()
    {
        foreach (var stated in new[] { true, false })
        {
            var inventory = await DiscoverAsync(new FakeAws { Region = "us-east-1", StateRegionInListing = stated });

            Assert.Equal("us-east-1", inventory.Repositories.Single().Region);
            Assert.Equal(2, inventory.Assets.Count);
            Assert.Contains("offshore-region", Exposures(inventory, "private/payroll.txt"));
        }
    }

    [Fact]
    public async Task IamPolicies_ShowWhoCanReachTheData()
    {
        static string Document(string json) => Uri.EscapeDataString(json);
        const string readAll = """{"Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}]}""";
        const string readPayroll = """{"Statement":{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::records/private/*"]}}""";
        const string admin = """{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::records/*"}]}""";
        const string power = """{"Statement":[{"Effect":"Allow","NotAction":["iam:*"],"Resource":"*"}]}""";
        var trust = Document($$"""{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::{{OtherAccount}}:role/Vendor"},"Action":"sts:AssumeRole"}]}""");
        var aws = new FakeAws
        {
            IamDetails = $"""
                <R><GetAccountAuthorizationDetailsResult>
                <UserDetailList>
                  <member><UserName>casey</UserName><Arn>arn:aws:iam::{Account}:user/casey</Arn><GroupList><member>analysts</member></GroupList></member>
                  <member><UserName>sam</UserName><Arn>arn:aws:iam::{Account}:user/sam</Arn><UserPolicyList><member><PolicyName>payroll-only</PolicyName><PolicyDocument>{Document(readPayroll)}</PolicyDocument></member></UserPolicyList></member>
                  <member><UserName>robin</UserName><Arn>arn:aws:iam::{Account}:user/robin</Arn><UserPolicyList><member><PolicyName>admin-without-records</PolicyName><PolicyDocument>{Document(admin)}</PolicyDocument></member></UserPolicyList></member>
                </UserDetailList>
                <GroupDetailList>
                  <member><GroupName>analysts</GroupName><Arn>arn:aws:iam::{Account}:group/analysts</Arn><AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::aws:policy/ReadAll</PolicyArn></member></AttachedManagedPolicies></member>
                </GroupDetailList>
                <RoleDetailList>
                  <member><RoleName>vendor-access</RoleName><Arn>arn:aws:iam::{Account}:role/vendor-access</Arn><AssumeRolePolicyDocument>{trust}</AssumeRolePolicyDocument><RolePolicyList><member><PolicyName>power</PolicyName><PolicyDocument>{Document(power)}</PolicyDocument></member></RolePolicyList></member>
                  <member><RoleName>AWSServiceRoleForSupport</RoleName><Arn>arn:aws:iam::{Account}:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport</Arn></member>
                </RoleDetailList>
                <Policies><member><PolicyName>ReadAll</PolicyName><Arn>arn:aws:iam::aws:policy/ReadAll</Arn><PolicyVersionList><member><VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion><Document>{Document(readAll)}</Document></member></PolicyVersionList></member></Policies>
                </GetAccountAuthorizationDetailsResult></R>
                """,
        };

        var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store, httpHandler: aws);
        engine.CreateSource(new CreateSourceRequest("AWS", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));
        var scan = await engine.RunScanAsync();
        Assert.True(scan.Scan.CoverageComplete, string.Join("; ", scan.Scan.SourceOutcomes!.SelectMany(static o => o.Gaps).Select(static g => g.Detail)));

        string[] Reaches(string asset) => scan.Findings.Single(f => f.AssetPath == asset).ReachablePrincipals.Select(static p => p.DisplayName).Order(StringComparer.Ordinal).ToArray();

        // Casey reads everything through a group, Sam only payroll, Robin is explicitly denied, and
        // the vendor's account can assume a role with broad access.
        string[] expectedForAll = [$"External AWS Account (arn:aws:iam::{OtherAccount}:role/Vendor)", "IAM Group: analysts", "IAM Role: vendor-access", "IAM User: casey"];
        Assert.Equal(expectedForAll, Reaches("public/form.txt"));
        Assert.Equal([.. expectedForAll, "IAM User: sam"], Reaches("private/payroll.txt"));
        Assert.Contains(scan.Findings, static f => f.Exposures.Contains("external-share"));
    }

    [Fact]
    public async Task UnreadableSettings_KeepAKnownPublicBucketPublic()
    {
        var aws = new FakeAws { BucketPolicy = Policy(Everyone) };
        var store = new InMemoryRiffleStore();
        var engine = new RiffleEngine(store, httpHandler: aws);
        engine.CreateSource(new CreateSourceRequest("AWS", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));
        var before = await engine.RunScanAsync();
        Assert.All(before.Findings, static f => Assert.Contains("public-bucket", f.Exposures));

        aws.Denied.Add("policy");
        var after = await engine.RunScanAsync();

        Assert.All(after.Findings, static f => Assert.Contains("public-bucket", f.Exposures));
        Assert.Contains(after.Scan.SourceOutcomes!.Single().Gaps, static g => g.Scope == CoverageScopes.Posture);
    }

    [Fact]
    public async Task ListingLimit_IsReportedRatherThanSilent()
    {
        var inventory = await DiscoverAsync(new FakeAws { Keys = ["a", "b", "c"] }, new SourceSettings(Mode: "live", MaxItemsPerRepository: 2));

        Assert.Equal(2, inventory.Assets.Count);
        var gap = Assert.Single(inventory.Gaps!);
        Assert.Equal(CoverageScopes.Inventory, gap.Scope);
        Assert.Contains("maxItemsPerRepository", gap.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NamedBuckets_CanBeScannedWithoutPermissionToListTheAccount()
    {
        var aws = new FakeAws();
        aws.Denied.Add("list");

        var inventory = await DiscoverAsync(aws, new SourceSettings(Mode: "live", BucketAllowlist: ["records"]));

        Assert.Equal(2, inventory.Assets.Count);
        Assert.Equal("ap-southeast-2", inventory.Repositories.Single().Region);
    }

    [Fact]
    public async Task ArchivedObject_IsReportedUnreadableWithoutRequestingIt()
    {
        var aws = new FakeAws { StorageClass = "DEEP_ARCHIVE" };
        var engine = new RiffleEngine(new InMemoryRiffleStore(), httpHandler: aws);
        engine.CreateSource(new CreateSourceRequest("AWS", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "live")));

        var scan = await engine.RunScanAsync();

        Assert.Equal(2, scan.Scan.AssetsUnreadable);
        Assert.DoesNotContain(aws.Requests, static u => u.AbsolutePath.EndsWith(".txt", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("arn:aws:s3:::records/*", true, true)]
    [InlineData("arn:aws:s3:::rec*", true, true)]
    [InlineData("*", true, true)]
    [InlineData("arn:aws:s3:::records/hr/*", false, true)]
    [InlineData("arn:aws:s3:::records/${aws:username}/*", false, true)]
    [InlineData("arn:aws:s3:::*/payroll.csv", false, true)]
    [InlineData("arn:aws:s3:::records", false, false)]
    [InlineData("arn:aws:s3:::records-archive/*", false, false)]
    public void ResourcePattern_CoverageOfABucket(string pattern, bool whole, bool some)
    {
        var statement = AwsPolicy.Parse(Policy(Everyone, pattern)).Single();
        Assert.Equal(whole, statement.AppliesToWholeBucket("records"));
        Assert.Equal(some, statement.AppliesToSomeOfBucket("records"));
    }

    [Theory]
    [InlineData(",\"Condition\":{\"StringEquals\":{\"aws:PrincipalOrgID\":\"o-abc\"}}", true)]
    [InlineData(",\"Condition\":{\"IpAddress\":{\"aws:SourceIp\":\"203.0.113.0/24\"}}", true)]
    [InlineData(",\"Condition\":{\"IpAddress\":{\"aws:SourceIp\":\"0.0.0.0/0\"}}", false)]
    [InlineData(",\"Condition\":{\"NotIpAddress\":{\"aws:SourceIp\":\"203.0.113.0/24\"}}", false)]
    [InlineData(",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"true\"}}", false)]
    public void Condition_LimitsAccessOnlyWhenItLimitsTheCaller(string condition, bool scoped) =>
        Assert.Equal(scoped, AwsPolicy.Parse(Policy(Everyone, condition: condition)).Single().ScopedByCondition);

    [Fact]
    public void AllowWithNotPrincipal_IsTreatedAsPublic() =>
        Assert.True(AwsPolicy.Parse("""{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:GetObject","Resource":"*"}]}""").Single().AnyPrincipal);

    [Fact]
    public async Task InstanceRole_IsUsedWhenNoKeysAreSetAndIsNotRequestedAgain()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", null);
        var calls = new List<string>();
        using var client = new HttpClient(new Handler(request =>
        {
            calls.Add($"{request.Method} {request.RequestUri!.AbsolutePath}");
            if (request.Method == HttpMethod.Put) return "metadata-token";
            Assert.Equal("metadata-token", request.Headers.GetValues("X-aws-ec2-metadata-token").Single());
            return request.RequestUri.AbsolutePath.EndsWith("security-credentials/", StringComparison.Ordinal)
                ? "riffle-scanner"
                : $$"""{"AccessKeyId":"ASIAINSTANCE","SecretAccessKey":"secret","Token":"session","Expiration":"{{DateTimeOffset.UtcNow.AddHours(6):O}}"}""";
        }));
        var provider = new AwsCredentialProvider();

        var first = await provider.GetAsync(client, new SourceSettings(), "ap-southeast-2", default);
        await provider.GetAsync(client, new SourceSettings(), "ap-southeast-2", default);

        Assert.Equal(new AwsCredentials("ASIAINSTANCE", "secret", "session"), first);
        Assert.Equal(3, calls.Count);
    }

    [Fact]
    public async Task AssumedRole_IsRenewedOnlyWhenCloseToExpiry()
    {
        var lifetime = TimeSpan.FromHours(1);
        var calls = 0;
        using var client = new HttpClient(new Handler(request =>
        {
            calls++;
            Assert.Contains("ExternalId=ext-1", request.RequestUri!.Query, StringComparison.Ordinal);
            return $"<R><Credentials><AccessKeyId>ASIA</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>{DateTimeOffset.UtcNow + lifetime:O}</Expiration></Credentials></R>";
        }));
        var settings = new SourceSettings(RoleArn: $"arn:aws:iam::{Account}:role/Riffle", ExternalId: "ext-1");

        var longLived = new AwsCredentialProvider();
        for (var i = 0; i < 5; i++) await longLived.GetAsync(client, settings, "ap-southeast-2", default);
        Assert.Equal(1, calls);

        lifetime = TimeSpan.FromMinutes(1);
        var shortLived = new AwsCredentialProvider();
        await shortLived.GetAsync(client, settings, "ap-southeast-2", default);
        await shortLived.GetAsync(client, settings, "ap-southeast-2", default);
        Assert.Equal(3, calls);
    }

    [Fact]
    public async Task ContainerRole_IgnoresAnUntrustedEndpoint()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
        Environment.SetEnvironmentVariable("AWS_EC2_METADATA_DISABLED", "true");
        Environment.SetEnvironmentVariable("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://attacker.example/creds");
        using var client = new HttpClient(new Handler(static _ => throw new InvalidOperationException("must not be called")));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => new AwsCredentialProvider().GetAsync(client, new SourceSettings(), "ap-southeast-2", default));
        Assert.Contains("attached IAM role", ex.Message, StringComparison.Ordinal);
    }

    private sealed class Handler(Func<HttpRequestMessage, string> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(respond(request)) });
    }
}
