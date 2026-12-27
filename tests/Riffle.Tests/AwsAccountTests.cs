using System.Net;
using System.Text;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

/// <summary>AWS sources must look in every region, and say who can read each thing from the account's own policies.</summary>
public sealed class AwsAccountTests : IDisposable
{
    private const string Account = "111122223333";
    private readonly string? _key = Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID");
    private readonly string? _secret = Environment.GetEnvironmentVariable("AWS_SECRET_ACCESS_KEY");

    public AwsAccountTests()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET");
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", _key);
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", _secret);
    }

    /// <summary>Answers by host, then by the action and body, or by the query. A body that starts with ! is a refusal.</summary>
    private sealed class Aws(params (string Host, string Ask, string Answer)[] answers) : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var ask = request.Headers.TryGetValues("X-Amz-Target", out var target)
                ? $"{target.First()[(target.First().IndexOf('.') + 1)..]} {await request.Content!.ReadAsStringAsync(cancellationToken)}"
                : request.RequestUri!.Query;
            Asked.Add($"{request.RequestUri!.Host} {ask}");
            var answer = answers.FirstOrDefault(a => request.RequestUri.Host == a.Host && ask.Contains(a.Ask, StringComparison.Ordinal)).Answer ?? """!{"__type":"x#ResourceNotFoundException"}""";
            return new HttpResponseMessage(answer.StartsWith('!') ? HttpStatusCode.BadRequest : HttpStatusCode.OK) { Content = new StringContent(answer.TrimStart('!'), Encoding.UTF8, "application/json") };
        }
    }

    private static readonly (string, string, string)[] People =
    [
        ("sts.ap-southeast-2.amazonaws.com", "GetCallerIdentity", $"<R><Account>{Account}</Account></R>"),
        ("iam.amazonaws.com", "GetAccountAuthorizationDetails", $"""
            <R><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated>
              <UserDetailList>
                <member><Arn>arn:aws:iam::{Account}:user/mina</Arn><UserName>mina</UserName><GroupList><member>payroll</member></GroupList></member>
                <member><Arn>arn:aws:iam::{Account}:user/oli</Arn><UserName>oli</UserName><UserPolicyList><member><PolicyName>everything</PolicyName><PolicyDocument>{Uri.EscapeDataString("""{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}""")}</PolicyDocument></member></UserPolicyList></member>
              </UserDetailList>
              <GroupDetailList>
                <member><Arn>arn:aws:iam::{Account}:group/payroll</Arn><GroupName>payroll</GroupName><GroupPolicyList><member><PolicyName>pay</PolicyName><PolicyDocument>{Uri.EscapeDataString($$"""{"Statement":[{"Effect":"Allow","Action":["dynamodb:Query","kms:Decrypt"],"Resource":"arn:aws:*:*:{{Account}}:*/pay*"}]}""")}</PolicyDocument></member></GroupPolicyList></member>
              </GroupDetailList>
            </GetAccountAuthorizationDetailsResult></R>
            """),
    ];

    private static async Task<(ConnectorInventory Inventory, List<string> Gaps, ConnectorContext Context)> DiscoverAsync(IDataConnector connector, Aws aws, SourceSettings settings)
    {
        var context = new ConnectorContext(new DataSourceConfig("src", "Source", connector.ConnectorType, true, settings, "", ""), HttpHandler: aws, Coverage: new CoverageRecorder());
        var inventory = await connector.DiscoverAsync(context);
        return (inventory, context.Coverage!.Summarise().Select(static g => g.Detail).ToList(), context);
    }

    private static string Access(IEnumerable<AccessGrant> grants) => string.Join(", ", grants.Select(static g => g.PrincipalName));

    [Fact]
    public async Task DynamoDb_LooksInEveryRegionAndReadsPoliciesOnBothSides()
    {
        const string Sydney = "dynamodb.ap-southeast-2.amazonaws.com";
        const string Virginia = "dynamodb.us-east-1.amazonaws.com";
        var aws = new Aws([
            .. People,
            ("ec2.ap-southeast-2.amazonaws.com", "DescribeRegions", "<R><regionInfo><item><regionName>us-east-1</regionName></item><item><regionName>ap-southeast-2</regionName></item></regionInfo></R>"),
            (Sydney, """ListTables {"Limit":100}""", """{"TableNames":["pay-runs"],"LastEvaluatedTableName":"pay-runs"}"""),
            (Sydney, """ListTables {"Limit":100,"ExclusiveStartTableName":"pay-runs"}""", """{"TableNames":["news"]}"""),
            (Virginia, "ListTables", """{"TableNames":["forgotten"]}"""),
            (Sydney, """DescribeTable {"TableName":"pay-runs"}""", $$"""{"Table":{"TableArn":"arn:aws:dynamodb:ap-southeast-2:{{Account}}:table/pay-runs","TableSizeBytes":2048,"CreationDateTime":1767225600.5} }"""),
            (Sydney, $$"""GetResourcePolicy {"ResourceArn":"arn:aws:dynamodb:ap-southeast-2:{{Account}}:table/pay-runs"}""", $$"""{"Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\"arn:aws:iam::999988887777:root\",\"arn:aws:iam::{{Account}}:root\"]},\"Action\":\"dynamodb:Scan\",\"Resource\":\"*\"}]}"}"""),
            (Sydney, "GetResourcePolicy", """!{"__type":"com.amazonaws#AccessDeniedException"}"""),
            (Sydney, """Scan {"TableName":"pay-runs","Limit":3}""", """{"Items":[{"tfn":{"S":"123 456 782"},"codes":{"NS":["1","2"]}}],"LastEvaluatedKey":{"id":{"S":"a"}}}"""),
            (Sydney, """Scan {"TableName":"pay-runs","Limit":2,"ExclusiveStartKey":{"id":{"S":"a"}}}""", """{"Items":[{"n":{"N":"7"}},{"n":{"N":"8"}}]}"""),
        ]);
        var connector = new AwsDynamoDbConnector();

        var (inventory, gaps, context) = await DiscoverAsync(connector, aws, new SourceSettings(Mode: "live", MaxSampleRows: 2));

        Assert.Equal(["ap-southeast-2 pay-runs", "ap-southeast-2 news", "us-east-1 forgotten"], inventory.Repositories.Select(static r => $"{r.Region} {r.Name.Split(' ')[1]}"));
        Assert.Equal("IAM User: oli, IAM Group: payroll, Another AWS account (arn:aws:iam::999988887777:root)", Access(inventory.Repositories[0].Grants));
        Assert.Equal("IAM User: oli", Access(inventory.Repositories[1].Grants));
        Assert.All(inventory.Repositories, static r => Assert.True(r is { Encrypted: true, PublicAccessEnabled: false }));
        Assert.Contains("GetResourcePolicy in ap-southeast-2 (AccessDeniedException)", Assert.Single(gaps), StringComparison.Ordinal);
        Assert.Equal("{\"tfn\":\"123 456 782\",\"codes\":[\"1\",\"2\"]}\n{\"n\":\"7\"}\n", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, inventory.Assets[0], 4096)));
        Assert.True(inventory.Assets[0].Metadata!.ContainsKey(DiscoveredAsset.SampledKey));
    }

    [Fact]
    public async Task WhenRegionsCannotBeListed_ThatIsAGap()
    {
        var (_, gaps, _) = await DiscoverAsync(new AwsSsmParamsConnector(), new Aws([.. People, ("ec2.ap-southeast-2.amazonaws.com", "DescribeRegions", "!no")]), new SourceSettings(Mode: "live"));

        Assert.Contains(gaps, static g => g.Contains("only ap-southeast-2 was looked at", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("arn:aws:iam::111122223333:root", "IAM User: oli, IAM Group: payroll")]
    [InlineData("arn:aws:iam::111122223333:user/mina", "IAM User: mina")] // The key keeps the decision to itself, so other policies do not count.
    public async Task Kms_ObeysTheKeysOwnPolicyFirst(string principal, string expected)
    {
        const string Kms = "kms.ap-southeast-4.amazonaws.com";
        var aws = new Aws([
            .. People.Select(static p => (p.Item1.Replace("ap-southeast-2", "ap-southeast-4", StringComparison.Ordinal), p.Item2, p.Item3)),
            (Kms, "ListKeys", """{"Keys":[{"KeyId":"pay"},{"KeyId":"theirs"}]}"""),
            (Kms, """DescribeKey {"KeyId":"pay"}""", $$"""{"KeyMetadata":{"Arn":"arn:aws:kms:ap-southeast-4:{{Account}}:key/pay","KeyManager":"CUSTOMER"} }"""),
            (Kms, """DescribeKey {"KeyId":"theirs"}""", """{"KeyMetadata":{"KeyManager":"AWS"}}"""),
            (Kms, "GetKeyPolicy", $$"""{"Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"{{principal}}\"},\"Action\":\"kms:*\",\"Resource\":\"*\"}]}"}"""),
            (Kms, "GetKeyRotationStatus", """{"KeyRotationEnabled":true}"""),
        ]);

        var (inventory, gaps, _) = await DiscoverAsync(new AwsKmsPostureConnector(), aws, new SourceSettings(Mode: "live", Region: "ap-southeast-4"));

        Assert.Empty(gaps);
        Assert.Equal(expected, Access(Assert.Single(inventory.Repositories).Grants));
        Assert.Empty(inventory.Warnings);
    }

    [Theory]
    [InlineData("0.0.0.0/0", "Anyone on the internet can connect to it, and is then only asked for a password")]
    [InlineData("10.0.0.0/8", null)]
    public async Task Rds_AsksWhetherTheFirewallLetsTheInternetIn(string range, string? expected)
    {
        const string Rds = "rds.ap-southeast-2.amazonaws.com";
        var aws = new Aws([
            .. People,
            (Rds, "DescribeDBInstances", $"<R><DBInstance><DBInstanceIdentifier>pay</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds:ap-southeast-2:{Account}:db:pay</DBInstanceArn><PubliclyAccessible>true</PubliclyAccessible><StorageEncrypted>true</StorageEncrypted><Endpoint><Port>5432</Port></Endpoint><VpcSecurityGroups><VpcSecurityGroupMembership><VpcSecurityGroupId>sg-1</VpcSecurityGroupId></VpcSecurityGroupMembership></VpcSecurityGroups></DBInstance></R>"),
            ("ec2.ap-southeast-2.amazonaws.com", "GroupId.1=sg-1", $"<R><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>5000</fromPort><toPort>6000</toPort><ipRanges><item><cidrIp>{range}</cidrIp></item></ipRanges></item></ipPermissions></R>"),
            (Rds, "DescribeDBSnapshotAttributes", "<R><AttributeValues><AttributeValue>all</AttributeValue></AttributeValues></R>"),
            (Rds, "DescribeDBSnapshots", "<R><DBSnapshot><DBSnapshotIdentifier>copy</DBSnapshotIdentifier><Encrypted>false</Encrypted></DBSnapshot></R>"),
            (Rds, "DescribeDBClusterSnapshots", "<R></R>"),
        ]);

        var (inventory, gaps, _) = await DiscoverAsync(new AwsRdsPostureConnector(), aws, new SourceSettings(Mode: "live", Region: "ap-southeast-2"));

        Assert.Empty(gaps);
        Assert.Equal(expected, inventory.Repositories[0].PublicAccessReason);
        Assert.Equal("Anyone with an AWS account can copy this whole database", inventory.Repositories[1].PublicAccessReason);
        Assert.False(inventory.Repositories[1].Encrypted);
    }
}
