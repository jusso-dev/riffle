using System.Net;
using System.Text;
using Microsoft.Data.Sqlite;
using Riffle.Connectors;
using Riffle.Core.Models;
using Xunit;

namespace Riffle.Tests;

[CollectionDefinition("EnvVarSerial", DisableParallelization = true)]
public sealed class EnvVarSerialCollection;

[Collection("EnvVarSerial")]
public sealed class ConnectorTests
{
    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, int, HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        private int _callCount;
        public List<HttpRequestMessage> RecordedRequests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var index = Interlocked.Increment(ref _callCount);
            RecordedRequests.Add(request);
            return Task.FromResult(responder(request, index));
        }
    }

    private static DataSourceConfig MakeSource(string id, string type, SourceSettings settings) =>
        new(id, $"Test {type}", type, true, settings, DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));

    /// <summary>Made-up findings must never stand in for a live source that is missing a setting.</summary>
    [Fact]
    public async Task LiveSourceWithoutSettings_NeverReturnsSampleData()
    {
        var registry = new ConnectorRegistry();
        var cases = registry.SupportedTypes.Select(registry.Get).SelectMany(static c => new[] { SourceModes.Live, "Production", "" }.Select(mode => (Connector: c, Mode: mode)));
        var returned = await Task.WhenAll(cases.Select(async test =>
        {
            var source = new DataSourceConfig("src-x", "Unfinished", test.Connector.ConnectorType, true, new SourceSettings(Mode: test.Mode), "", "");
            try
            {
                var inventory = await test.Connector.DiscoverAsync(new ConnectorContext(source, HttpHandler: new NotFoundHandler()));
                return inventory.Assets.Count == 0 ? null : $"{test.Connector.ConnectorType} in mode '{test.Mode}'";
            }
            catch (Exception ex) when (ex is not NullReferenceException)
            {
                return null;
            }
        }));

        Assert.Empty(returned.OfType<string>());
        var engine = new Riffle.Engine.RiffleEngine(new Riffle.Engine.Store.InMemoryRiffleStore());
        Assert.Throws<ArgumentException>(() => engine.CreateSource(new CreateSourceRequest("Typo", ConnectorTypes.AwsS3, true, new SourceSettings(Mode: "prod"))));
        Assert.Equal(SourceModes.Live, new SourceSettings().Mode);
    }

    private sealed class NotFoundHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request });
    }

    [Fact]
    public async Task AllFixtureAndLocalConnectors_DiscoverAndReadSamples()
    {
        var registry = new ConnectorRegistry();
        var demoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "fixtures", "demo-tenancy"));

        var configs = new[]
        {
            MakeSource("src-m365", ConnectorTypes.M365SharePoint, new SourceSettings(Mode: "fixture")),
            MakeSource("src-aws", ConnectorTypes.AwsS3, new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")),
            MakeSource("src-azure", ConnectorTypes.AzureBlob, new SourceSettings(Mode: "fixture")),
            MakeSource("src-local", ConnectorTypes.LocalFs, new SourceSettings(Mode: "local", RootPath: demoRoot)),
        };

        foreach (var cfg in configs)
        {
            var connector = registry.Get(cfg.ConnectorType);
            var ctx = new ConnectorContext(cfg);

            var testRes = await connector.TestConnectionAsync(ctx);
            Assert.True(testRes.Ok, testRes.Message);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.NotEmpty(inv.Repositories);
            Assert.NotEmpty(inv.Assets);

            var sample = await connector.ReadAssetSampleAsync(ctx, inv.Assets[0], 4096);
            Assert.NotEmpty(sample);
        }
    }

    [Fact]
    public void AwsSigV4Signer_ProducesValidAuthorizationHeader()
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, "https://agency-bucket.s3.ap-southeast-2.amazonaws.com/?list-type=2&max-keys=100");
        var creds = new AwsCredentials("AKIA3X9Q7M2N4P8R6T1W", "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2", "session-tok-123");
        var fixedTime = new DateTimeOffset(2026, 12, 25, 1, 30, 0, TimeSpan.Zero);

        AwsSigV4Signer.SignRequest(req, creds, "ap-southeast-2", "s3", default, fixedTime);

        var auth = req.Headers.GetValues("Authorization").Single();
        Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIA3X9Q7M2N4P8R6T1W/20261225/ap-southeast-2/s3/aws4_request", auth, StringComparison.Ordinal);
        Assert.Contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token", auth, StringComparison.Ordinal);
        Assert.Contains("Signature=", auth, StringComparison.Ordinal);
        Assert.Equal("20261225T013000Z", req.Headers.GetValues("x-amz-date").Single());
    }

    [Fact]
    public void AwsS3PolicyEvaluator_DistinguishesOrgScopedConditionFromWeakTlsOnlyCondition()
    {
        var orgScopedPolicy = """
            {
              "Version": "2012-10-17",
              "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::org-bucket/*",
                "Condition": { "StringEquals": { "aws:PrincipalOrgID": "o-augov12345" } }
              }]
            }
            """;

        var tlsOnlyPolicy = """
            {
              "Version": "2012-10-17",
              "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::public-bucket/*",
                "Condition": { "Bool": { "aws:SecureTransport": "true" } }
              }]
            }
            """;

        var p1 = new Dictionary<string, PrincipalRecord>();
        var g1 = new List<AccessGrant>();
        var evalOrg = AwsS3Connector.EvaluatePolicyDocument(orgScopedPolicy, "aws:s3:org-bucket", p1, g1);
        Assert.False(evalOrg.GrantsPublicAccess);

        var p2 = new Dictionary<string, PrincipalRecord>();
        var g2 = new List<AccessGrant>();
        var evalTls = AwsS3Connector.EvaluatePolicyDocument(tlsOnlyPolicy, "aws:s3:public-bucket", p2, g2);
        Assert.True(evalTls.GrantsPublicAccess);
        Assert.Single(g2);
    }

    [Fact]
    public async Task M365LiveConnector_Handles429RetryAndSkipsExpiredSharingLinks()
    {
        const string tokenEnv = "RIFFLE_TEST_M365_DELEGATED_TOK";
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-bearer-token-value");
        try
        {
            var throttledOnce = false;
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                var path = req.RequestUri!.AbsoluteUri;
                if (path.Contains("/v1.0/groups"))
                {
                    return JsonOk("""{"value":[]}""");
                }

                if (path.Contains("/v1.0/sites?search="))
                {
                    if (!throttledOnce)
                    {
                        throttledOnce = true;
                        var r429 = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                        r429.Headers.TryAddWithoutValidation("Retry-After", "0");
                        return r429;
                    }

                    return JsonOk("""{"value":[{"id":"site-1","displayName":"Gov Finance","webUrl":"https://agency.sharepoint.com/sites/finance"}]}""");
                }

                if (path.Contains("/sites/site-1/drives"))
                {
                    return JsonOk("""{"value":[{"id":"drv-1","name":"Documents","driveType":"documentLibrary"}]}""");
                }

                if (path.Contains("/drives/drv-1/root/delta"))
                {
                    return JsonOk("""{"value":[{"id":"itm-1","name":"payroll.csv","size":128,"webUrl":"https://agency.sharepoint.com/payroll.csv","lastModifiedDateTime":"2026-12-20T00:00:00Z","file":{"mimeType":"text/csv"}}]}""");
                }

                if (path.Contains("/items/itm-1/permissions"))
                {
                    // One expired anonymous link (MUST be skipped) + one active anonymous link
                    return JsonOk("""
                        {
                          "value": [
                            {"id":"p-expired","roles":["read"],"expirationDateTime":"2020-01-01T00:00:00Z","link":{"scope":"anonymous"}},
                            {"id":"p-active","roles":["read"],"expirationDateTime":"2099-01-01T00:00:00Z","link":{"scope":"anonymous"}}
                          ]
                        }
                        """);
                }

                if (path.Contains("/items/itm-1/content"))
                {
                    Assert.NotNull(req.Headers.Range);
                    return new HttpResponseMessage(HttpStatusCode.PartialContent)
                    {
                        Content = new ByteArrayContent(Encoding.UTF8.GetBytes("tfn\n123 456 782\n")),
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var src = MakeSource("m365-live", ConnectorTypes.M365SharePoint, new SourceSettings(Mode: "live", DelegatedTokenEnvVar: tokenEnv));
            var connector = new M365SharePointConnector();
            var ctx = new ConnectorContext(src, HttpHandler: handler);

            var inv = await connector.DiscoverAsync(ctx);
            Assert.True(throttledOnce);
            var asset = Assert.Single(inv.Assets);
            Assert.Single(asset.Grants);
            Assert.Equal("m365-perm:p-active", asset.Grants[0].Id);

            var bytes = await connector.ReadAssetSampleAsync(ctx, asset, 64);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }
    }

    [Fact]
    public async Task AwsS3LiveConnector_PaginatesObjectsAndRetriesSlowDown()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIA3X9Q7M2N4P8R6T1W");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2");
        try
        {
            var slowDownOnce = false;
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.True(req.Headers.Contains("Authorization"));
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.StartsWith("https://s3.ap-southeast-2.amazonaws.com/?max-buckets=", StringComparison.Ordinal))
                {
                    if (!slowDownOnce)
                    {
                        slowDownOnce = true;
                        return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                        {
                            Content = new StringContent("<Error><Code>SlowDown</Code></Error>", Encoding.UTF8, "application/xml"),
                        };
                    }

                    return XmlOk("<ListAllMyBucketsResult><Buckets><Bucket><Name>au-test-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>");
                }

                if (uri.Contains("?publicAccessBlock"))
                {
                    return XmlOk("<PublicAccessBlockConfiguration><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>");
                }

                if (uri.Contains("?policy"))
                {
                    return JsonOk("""{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}""");
                }

                if (uri.Contains("?encryption"))
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }

                if (uri.Contains("list-type=2") && !uri.Contains("continuation-token"))
                {
                    return XmlOk("<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>page2</NextContinuationToken><Contents><Key>part1.csv</Key><Size>50</Size><LastModified>2026-12-20T00:00:00Z</LastModified></Contents></ListBucketResult>");
                }

                if (uri.Contains("continuation-token=page2"))
                {
                    return XmlOk("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>part2.csv</Key><Size>60</Size><LastModified>2026-12-21T00:00:00Z</LastModified></Contents></ListBucketResult>");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var src = MakeSource("aws-live", ConnectorTypes.AwsS3, new SourceSettings(Mode: "live", Region: "ap-southeast-2"));
            var connector = new AwsS3Connector();
            var inv = await connector.DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

            Assert.True(slowDownOnce);
            Assert.Single(inv.Repositories);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.False(inv.Repositories[0].Encrypted);
            Assert.Equal(2, inv.Assets.Count);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", null);
        }
    }

    [Fact]
    public async Task AzureBlobLiveConnector_UsesImdsAndMapsRbacBuiltInRoleGuids()
    {
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.StartsWith("http://169.254.169.254/metadata/identity/oauth2/token", StringComparison.Ordinal))
            {
                return JsonOk("""{"access_token":"imds-token-123"}""");
            }

            if (uri.Contains("/providers/Microsoft.Authorization/roleAssignments"))
            {
                return JsonOk("""
                    {
                      "value": [{
                        "properties": {
                          "principalId": "user-guid-1111",
                          "principalType": "User",
                          "roleDefinitionId": "/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
                        }
                      }]
                    }
                    """);
            }

            if (uri.Contains("/blobServices/default/containers"))
            {
                return JsonOk("""{"value":[{"name":"intake","properties":{"publicAccess":"Blob"}}]}""");
            }

            if (uri.Contains("/providers/Microsoft.Storage/storageAccounts"))
            {
                return JsonOk("""{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/auacct","name":"auacct","location":"australiaeast","properties":{"allowBlobPublicAccess":true}}]}""");
            }

            if (uri.Contains("restype=container&comp=list"))
            {
                return XmlOk("<EnumerationResults><Blobs><Blob><Name>claims.csv</Name><Properties><Content-Length>99</Content-Length><Last-Modified>Fri, 25 Dec 2026 01:00:00 GMT</Last-Modified></Properties></Blob></Blobs></EnumerationResults>");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var src = MakeSource("az-live", ConnectorTypes.AzureBlob, new SourceSettings(Mode: "live", AuthMode: "managed-identity", SubscriptionId: "sub-1"));
        var connector = new AzureBlobConnector();
        var inv = await connector.DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

        Assert.Single(inv.Repositories);
        Assert.True(inv.Repositories[0].PublicAccessEnabled);
        Assert.Single(inv.Assets);
        Assert.Contains(inv.Repositories[0].Grants, g => g.Summary.Contains("Storage Blob Data Reader", StringComparison.Ordinal));
        Assert.Contains(inv.Repositories[0].Grants, g => g.Anonymous);
    }

    [Fact]
    public async Task LocalFilesystemConnector_RejectsPathTraversalAndExcludesDefaultBuildDirs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-fs-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            Directory.CreateDirectory(Path.Combine(tempDir, "node_modules"));
            Directory.CreateDirectory(Path.Combine(tempDir, "valid"));
            await File.WriteAllTextAsync(Path.Combine(tempDir, "node_modules", "ignored.txt"), "tfn 123 456 782");
            await File.WriteAllTextAsync(Path.Combine(tempDir, "valid", "ok.txt"), "TFN: 123 456 782");

            var src = MakeSource("fs-test", ConnectorTypes.LocalFs, new SourceSettings(Mode: "local", RootPath: tempDir));
            var connector = new LocalFilesystemConnector();
            var ctx = new ConnectorContext(src);

            var inv = await connector.DiscoverAsync(ctx);
            var only = Assert.Single(inv.Assets);
            Assert.Equal("ok.txt", only.Name);

            var maliciousAsset = only with { Path = "../../etc/passwd" };
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                connector.ReadAssetSampleAsync(ctx, maliciousAsset, 1024));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task M365LiveConnector_RecursivelyTraversesFoldersPaginatesAndDiscoversOneDrives()
    {
        const string tokenEnv = "RIFFLE_TEST_M365_RECURSIVE_TOK";
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-graph-tok");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.Contains("/v1.0/groups")) return JsonOk("""{"value":[]}""");
                if (uri.Contains("/v1.0/sites?search="))
                {
                    return JsonOk("""{"value":[{"id":"s1","displayName":"Finance","webUrl":"https://agency.sharepoint.com/sites/fin"}]}""");
                }

                if (uri.Contains("/sites/s1/drives"))
                {
                    return JsonOk("""{"value":[{"id":"d-sp","name":"Documents"}]}""");
                }

                if (uri.Contains("/drives/d-sp/root/delta") && !uri.Contains("page=2"))
                {
                    return JsonOk("""
                        {
                          "@odata.nextLink": "https://graph.microsoft.com/v1.0/drives/d-sp/root/delta?page=2",
                          "value": [{"id":"root-1","name":"root","root":{},"folder":{}},{"id":"fld-1","name":"FY26","folder":{"childCount":1},"parentReference":{"id":"root-1"}}]
                        }
                        """);
                }

                if (uri.Contains("/drives/d-sp/root/delta?page=2"))
                {
                    return JsonOk("""{"value":[{"id":"itm-root","name":"summary.txt","size":20,"webUrl":"https://agency.sharepoint.com/summary.txt","lastModifiedDateTime":"2026-12-20T00:00:00Z","file":{"mimeType":"text/plain"},"parentReference":{"id":"root-1"}},{"id":"itm-nested","name":"payroll.csv","size":120,"webUrl":"https://agency.sharepoint.com/FY26/payroll.csv","lastModifiedDateTime":"2026-12-20T00:00:00Z","file":{"mimeType":"text/csv"},"parentReference":{"id":"fld-1"}}]}""");
                }

                if (uri.Contains("/v1.0/users?"))
                {
                    return JsonOk("""{"value":[{"id":"u-claire","displayName":"Claire Barton","userPrincipalName":"claire@agency.gov.au"}]}""");
                }

                if (uri.Contains("/v1.0/users/u-claire/drive"))
                {
                    return JsonOk("""{"id":"d-od-claire","webUrl":"https://agency-my.sharepoint.com/personal/claire"}""");
                }

                if (uri.Contains("/drives/d-od-claire/root/delta"))
                {
                    return JsonOk("""{"value":[{"id":"itm-od","name":"shadow-copy.csv","size":120,"webUrl":"https://agency-my.sharepoint.com/shadow-copy.csv","lastModifiedDateTime":"2026-12-20T00:00:00Z","file":{"mimeType":"text/csv"}}]}""");
                }

                if (uri.Contains("/permissions"))
                {
                    return JsonOk("""{"value":[{"id":"p-grp","roles":["read"],"grantedToV2":{"group":{"id":"g-all","displayName":"All Staff"}}}]}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var src = MakeSource("m365-rec", ConnectorTypes.M365SharePoint, new SourceSettings(Mode: "live", DelegatedTokenEnvVar: tokenEnv, IncludeOneDrive: true));
            var inv = await new M365SharePointConnector().DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

            Assert.Equal(2, inv.Repositories.Count);
            Assert.Contains(inv.Repositories, r => r.Kind == "onedrive" && !r.Managed);
            Assert.Equal(3, inv.Assets.Count);
            Assert.Contains(inv.Assets, a => a.Path == "/FY26/payroll.csv");
            Assert.Contains(inv.Assets, a => a.Name == "summary.txt");
            Assert.Contains(inv.Assets, a => a.Name == "shadow-copy.csv");
            Assert.Contains(inv.Assets.SelectMany(a => a.Grants), g => g.Mechanism == "sharepoint-group" && g.PrincipalName == "All Staff");
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }
    }

    [Fact]
    public async Task AwsS3LiveConnector_AssumesRoleWithExternalIdAndDetectsLegacyPublicAcl()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIA3X9Q7M2N4P8R6T1W");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2");
        try
        {
            var assumedRoleCalled = false;
            var s3SawSessionToken = false;

            var handler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.Contains("Action=AssumeRole"))
                {
                    Assert.Contains("ExternalId=ext-au-999", uri, StringComparison.Ordinal);
                    assumedRoleCalled = true;
                    return XmlOk("""
                        <AssumeRoleResponse>
                          <AssumeRoleResult>
                            <Credentials>
                              <AccessKeyId>ASIA3X9Q7M2N4P8R6T1W</AccessKeyId>
                              <SecretAccessKey>t9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK9</SecretAccessKey>
                              <SessionToken>sts-temp-session-token-xyz</SessionToken>
                            </Credentials>
                          </AssumeRoleResult>
                        </AssumeRoleResponse>
                        """);
                }

                if (req.Headers.TryGetValues("x-amz-security-token", out var tokVals) &&
                    tokVals.Contains("sts-temp-session-token-xyz", StringComparer.Ordinal))
                {
                    s3SawSessionToken = true;
                }

                if (uri.StartsWith("https://s3.ap-southeast-2.amazonaws.com/?max-buckets=", StringComparison.Ordinal))
                {
                    return XmlOk("<ListAllMyBucketsResult><Buckets><Bucket><Name>legacy-acl-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>");
                }

                if (uri.Contains("?publicAccessBlock"))
                {
                    return XmlOk("<PublicAccessBlockConfiguration><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls></PublicAccessBlockConfiguration>");
                }

                if (uri.Contains("?policy")) return new HttpResponseMessage(HttpStatusCode.NotFound);
                if (uri.Contains("?acl"))
                {
                    return XmlOk("""
                        <AccessControlPolicy>
                          <AccessControlList>
                            <Grant>
                              <Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>
                              <Permission>READ</Permission>
                            </Grant>
                          </AccessControlList>
                        </AccessControlPolicy>
                        """);
                }

                if (uri.Contains("?encryption")) return XmlOk("<ServerSideEncryptionConfiguration/>");
                if (uri.Contains("list-type=2"))
                {
                    return XmlOk("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>legacy.csv</Key><Size>12</Size><LastModified>2026-12-20T00:00:00Z</LastModified></Contents></ListBucketResult>");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var src = MakeSource("aws-assume", ConnectorTypes.AwsS3, new SourceSettings(
                Mode: "live",
                Region: "ap-southeast-2",
                RoleArn: "arn:aws:iam::111122223333:role/RiffleReadOnly",
                ExternalId: "ext-au-999"));

            var inv = await new AwsS3Connector().DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

            Assert.True(assumedRoleCalled);
            Assert.True(s3SawSessionToken);
            var repo = Assert.Single(inv.Repositories);
            Assert.True(repo.PublicAccessEnabled);
            Assert.Contains("AllUsers", repo.PublicAccessReason!, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", null);
        }
    }

    [Fact]
    public async Task AzureBlobLiveConnector_PaginatesBlobsWithNextMarkerAndFlagsNonHttpsAccounts()
    {
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.StartsWith("http://169.254.169.254/", StringComparison.Ordinal))
            {
                return JsonOk("""{"access_token":"imds-tok"}""");
            }

            if (uri.Contains("/providers/Microsoft.Authorization/roleAssignments"))
            {
                return JsonOk("""{"value":[]}""");
            }

            if (uri.Contains("/blobServices/default/containers"))
            {
                return JsonOk("""{"value":[{"name":"raw","properties":{"publicAccess":"None"}}]}""");
            }

            if (uri.Contains("/providers/Microsoft.Storage/storageAccounts"))
            {
                return JsonOk("""{"value":[{"id":"/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/legacyau","name":"legacyau","location":"australiaeast","properties":{"allowBlobPublicAccess":false,"supportsHttpsTrafficOnly":false}}]}""");
            }

            if (uri.Contains("comp=list") && !uri.Contains("marker="))
            {
                return XmlOk("<EnumerationResults><Blobs><Blob><Name>a.csv</Name><Properties><Content-Length>10</Content-Length><Last-Modified>Fri, 25 Dec 2026 01:00:00 GMT</Last-Modified></Properties></Blob></Blobs><NextMarker>m2</NextMarker></EnumerationResults>");
            }

            if (uri.Contains("marker=m2"))
            {
                return XmlOk("<EnumerationResults><Blobs><Blob><Name>b.csv</Name><Properties><Content-Length>20</Content-Length><Last-Modified>Fri, 25 Dec 2026 01:00:00 GMT</Last-Modified></Properties></Blob></Blobs><NextMarker /></EnumerationResults>");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var src = MakeSource("az-page", ConnectorTypes.AzureBlob, new SourceSettings(Mode: "live", AuthMode: "MANAGED_IDENTITY", SubscriptionId: "s1"));
        var inv = await new AzureBlobConnector().DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

        Assert.Equal(2, inv.Assets.Count);
        Assert.False(inv.Repositories[0].Encrypted);
        Assert.Contains(inv.Warnings, w => w.Contains("supportsHttpsTrafficOnly=false", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AwsS3LiveConnector_DiscoversIamGroupsKmsEncryptionVersioningAndPspfTags()
    {
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIA3X9Q7M2N4P8R6T1W");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.Contains("Action=ListGroups"))
                {
                    var auth = req.Headers.GetValues("Authorization").Single();
                    Assert.Contains("/us-east-1/iam/aws4_request", auth, StringComparison.Ordinal);
                    return XmlOk("""
                        <ListGroupsResponse>
                          <ListGroupsResult>
                            <Groups>
                              <member>
                                <GroupName>All-Engineers</GroupName>
                                <Arn>arn:aws:iam::111122223333:group/All-Engineers</Arn>
                              </member>
                            </Groups>
                          </ListGroupsResult>
                        </ListGroupsResponse>
                        """);
                }

                if (uri.Contains("Action=GetGroup&GroupName=All-Engineers"))
                {
                    return XmlOk("""
                        <GetGroupResponse>
                          <GetGroupResult>
                            <Users>
                              <member>
                                <UserName>j.smith</UserName>
                                <Arn>arn:aws:iam::111122223333:user/j.smith</Arn>
                              </member>
                            </Users>
                          </GetGroupResult>
                        </GetGroupResponse>
                        """);
                }

                if (uri.StartsWith("https://s3.ap-southeast-2.amazonaws.com/?max-buckets=", StringComparison.Ordinal))
                {
                    return XmlOk("<ListAllMyBucketsResult><Buckets><Bucket><Name>defence-kms-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>");
                }

                if (uri.Contains("?publicAccessBlock"))
                {
                    return XmlOk("<PublicAccessBlockConfiguration><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls></PublicAccessBlockConfiguration>");
                }

                if (uri.Contains("?policy")) return new HttpResponseMessage(HttpStatusCode.NotFound);
                if (uri.Contains("?acl")) return new HttpResponseMessage(HttpStatusCode.NotFound);

                if (uri.Contains("?encryption"))
                {
                    return XmlOk("""
                        <ServerSideEncryptionConfiguration>
                          <Rule>
                            <ApplyServerSideEncryptionByDefault>
                              <SSEAlgorithm>aws:kms</SSEAlgorithm>
                              <KMSMasterKeyID>arn:aws:kms:ap-southeast-2:111122223333:key/au-sovereign-key-1</KMSMasterKeyID>
                            </ApplyServerSideEncryptionByDefault>
                          </Rule>
                        </ServerSideEncryptionConfiguration>
                        """);
                }

                if (uri.Contains("?versioning"))
                {
                    return XmlOk("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>");
                }

                if (uri.Contains("?tagging"))
                {
                    return XmlOk("""
                        <Tagging>
                          <TagSet>
                            <Tag><Key>PSPF</Key><Value>OFFICIAL: Sensitive</Value></Tag>
                            <Tag><Key>Owner</Key><Value>DefencePlatform</Value></Tag>
                          </TagSet>
                        </Tagging>
                        """);
                }

                if (uri.Contains("list-type=2"))
                {
                    return XmlOk("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>brief.txt</Key><Size>44</Size><LastModified>2026-12-20T00:00:00Z</LastModified></Contents></ListBucketResult>");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var src = MakeSource("aws-iam-kms", ConnectorTypes.AwsS3, new SourceSettings(Mode: "live", Region: "ap-southeast-2"));
            var inv = await new AwsS3Connector().DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

            Assert.Contains(inv.Principals, p => p.Id == "arn:aws:iam::111122223333:group/All-Engineers" && p.BroadScope && p.MemberIds!.Contains("arn:aws:iam::111122223333:user/j.smith"));
            Assert.Contains(inv.Principals, p => p.Id == "arn:aws:iam::111122223333:user/j.smith");

            var repo = Assert.Single(inv.Repositories);
            Assert.True(repo.Encrypted);
            Assert.Contains("SSE-KMS (aws:kms", repo.EncryptionDetails!, StringComparison.Ordinal);
            Assert.Equal("Enabled", repo.Tags["versioning"]);
            Assert.Equal("aws:kms", repo.Tags["sseAlgorithm"]);
            Assert.Equal(PspfLevels.OfficialSensitive, repo.DeclaredClassification);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", null);
        }
    }

    [Fact]
    public async Task M365LiveConnector_ExtractsSensitivityLabelOwnerAndExternalGuest()
    {
        const string tokenEnv = "RIFFLE_TEST_M365_LABEL_TOK";
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-graph-tok");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.Contains("/v1.0/groups")) return JsonOk("""{"value":[]}""");
                if (uri.Contains("/v1.0/sites?search="))
                {
                    return JsonOk("""{"value":[{"id":"s-gov","displayName":"Policy Hub","webUrl":"https://agency.sharepoint.com/sites/policy"}]}""");
                }

                if (uri.Contains("/sites/s-gov/drives"))
                {
                    return JsonOk("""{"value":[{"id":"d-pol","name":"Documents"}]}""");
                }

                if (uri.Contains("/drives/d-pol/root/delta"))
                {
                    return JsonOk("""
                        {
                          "value": [{
                            "id": "itm-label",
                            "name": "cabinet-draft.docx",
                            "size": 256,
                            "webUrl": "https://agency.sharepoint.com/cabinet-draft.docx",
                            "lastModifiedDateTime": "2026-12-21T00:00:00Z",
                            "file": { "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document" },
                            "sensitivityLabel": { "id": "lbl-1", "displayName": "OFFICIAL: Sensitive" },
                            "createdBy": { "user": { "id": "u-author", "displayName": "Sarah Chen" } }
                          }]
                        }
                        """);
                }

                if (uri.Contains("/items/itm-label/permissions"))
                {
                    return JsonOk("""
                        {
                          "value": [
                            {
                              "id": "p-guest",
                              "roles": ["read"],
                              "grantedToV2": {
                                "user": {
                                  "id": "u-ext-1",
                                  "displayName": "External Auditor",
                                  "email": "auditor_vendor.com#EXT#@agency.onmicrosoft.com"
                                }
                              }
                            },
                            {
                              "id": "p-internal",
                              "roles": ["write"],
                              "grantedToV2": {
                                "user": {
                                  "id": "u-int-1",
                                  "displayName": "Commercial Employee",
                                  "email": "staff@enterprise.com.au"
                                }
                              }
                            }
                          ]
                        }
                        """);
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var src = MakeSource("m365-label", ConnectorTypes.M365SharePoint, new SourceSettings(Mode: "live", DelegatedTokenEnvVar: tokenEnv));
            var inv = await new M365SharePointConnector().DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

            var asset = Assert.Single(inv.Assets);
            Assert.Equal(PspfLevels.OfficialSensitive, asset.DeclaredLabel);
            Assert.Equal("Sarah Chen", asset.OwnerDisplayName);
            Assert.Equal("entra:user:u-author", asset.OwnerPrincipalId);
            Assert.Contains(asset.Grants, g => g.PrincipalName == "External Auditor" && g.External && g.PrincipalType == "external-guest");
            Assert.Contains(asset.Grants, g => g.PrincipalName == "Commercial Employee" && !g.External && g.PrincipalType == "user");
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }
    }

    [Fact]
    public async Task LocalFilesystemConnector_HonoursRiffleIgnorePatternsAndSkipsSidecars()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"riffle-ignore-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            Directory.CreateDirectory(Path.Combine(tempDir, "archive-skip"));
            Directory.CreateDirectory(Path.Combine(tempDir, "active"));
            await File.WriteAllTextAsync(Path.Combine(tempDir, ".riffleignore"), "# Ignore backup copies and archive folder\narchive-skip/\n*.bak\n");
            await File.WriteAllTextAsync(Path.Combine(tempDir, "archive-skip", "old.csv"), "tfn\n123 456 782\n");
            await File.WriteAllTextAsync(Path.Combine(tempDir, "active", "temp.bak"), "TFN: 123 456 782");
            await File.WriteAllTextAsync(Path.Combine(tempDir, "active", "keep.txt"), "TFN: 123 456 782");

            var src = MakeSource("fs-ign", ConnectorTypes.LocalFs, new SourceSettings(Mode: "local", RootPath: tempDir));
            var inv = await new LocalFilesystemConnector().DiscoverAsync(new ConnectorContext(src));

            var only = Assert.Single(inv.Assets);
            Assert.Equal("keep.txt", only.Name);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task AzureBlobLiveConnector_FlagsWeakTlsSharedKeyAndExtractsPspfAccountTag()
    {
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.StartsWith("http://169.254.169.254/", StringComparison.Ordinal))
            {
                return JsonOk("""{"access_token":"imds-tok"}""");
            }

            if (uri.Contains("/providers/Microsoft.Authorization/roleAssignments"))
            {
                return JsonOk("""{"value":[]}""");
            }

            if (uri.Contains("/blobServices/default/containers"))
            {
                return JsonOk("""{"value":[{"name":"defence-docs","properties":{"publicAccess":"None"}}]}""");
            }

            if (uri.Contains("/providers/Microsoft.Storage/storageAccounts"))
            {
                return JsonOk("""
                    {
                      "value": [{
                        "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/aulegacytls",
                        "name": "aulegacytls",
                        "location": "australiacentral",
                        "tags": { "PSPF": "PROTECTED" },
                        "properties": {
                          "allowBlobPublicAccess": false,
                          "supportsHttpsTrafficOnly": true,
                          "minimumTlsVersion": "TLS1_0",
                          "allowSharedKeyAccess": true
                        }
                      }]
                    }
                    """);
            }

            if (uri.Contains("comp=list"))
            {
                return XmlOk("<EnumerationResults><Blobs><Blob><Name>brief.txt</Name><Properties><Content-Length>12</Content-Length><Last-Modified>Fri, 25 Dec 2026 01:00:00 GMT</Last-Modified></Properties></Blob></Blobs></EnumerationResults>");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var src = MakeSource("az-tls", ConnectorTypes.AzureBlob, new SourceSettings(Mode: "live", AuthMode: "MANAGED_IDENTITY", SubscriptionId: "s1"));
        var inv = await new AzureBlobConnector().DiscoverAsync(new ConnectorContext(src, HttpHandler: handler));

        var repo = Assert.Single(inv.Repositories);
        Assert.Equal("TLS1_0", repo.Tags["minTlsVersion"]);
        Assert.Equal("true", repo.Tags["allowSharedKeyAccess"]);
        Assert.Equal(PspfLevels.Protected, repo.DeclaredClassification);
        Assert.Contains(inv.Warnings, w => w.Contains("ISM-1139", StringComparison.Ordinal) && w.Contains("TLS1_0", StringComparison.Ordinal));
    }

    /// <summary>The columns of a Parquet file are listed at its end, so a large one is read in parts and never whole.</summary>
    [Theory]
    [InlineData(ConnectorTypes.AwsS3)]
    [InlineData(ConnectorTypes.AzureBlob)]
    [InlineData(ConnectorTypes.GcsBucket)]
    [InlineData(ConnectorTypes.M365SharePoint)]
    [InlineData(ConnectorTypes.GoogleDrive)]
    [InlineData(ConnectorTypes.BoxEnterprise)]
    [InlineData(ConnectorTypes.DropboxBusiness)]
    [InlineData(ConnectorTypes.WebDavStore)]
    public async Task LargeParquetFile_IsReadInParts(string type)
    {
        const string TokenVariable = "RIFFLE_TEST_PARTS_TOKEN";
        var file = File.ReadAllBytes(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Documents", "people-none.parquet")));
        var sent = new List<int>();
        var ignoresParts = false;
        var storage = new StubHttpMessageHandler((request, _) =>
        {
            if (ignoresParts) return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(file) };
            var asked = request.Headers.TryGetValues("x-ms-range", out var azure) ? azure.Single() : request.Headers.Range!.ToString();
            var ends = asked["bytes=".Length..].Split('-').Select(int.Parse).ToArray();
            var part = file[ends[0]..Math.Min(file.Length, ends[1] + 1)];
            sent.Add(part.Length);
            return new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(part) };
        });
        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIA3X9Q7M2N4P8R6T1W");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2");
        Environment.SetEnvironmentVariable(TokenVariable, "made-up-token");
        try
        {
            var context = new ConnectorContext(MakeSource("parts", type, new SourceSettings(
                Mode: "live", Region: "ap-southeast-2", DelegatedTokenEnvVar: type == ConnectorTypes.AwsS3 ? null : TokenVariable, EndpointUrl: type == ConnectorTypes.WebDavStore ? "https://files.example.gov.au/dav/" : null)), HttpHandler: storage);
            var asset = new DiscoveredAsset(
                "lake", "https://files.example.gov.au/dav/people.parquet", "parts", type, "repo", "Lake", "people.parquet", "/people.parquet", "text/plain", file.Length, "", [],
                Metadata: new() { ["bucket"] = "lake", ["key"] = "people.parquet", ["objectName"] = "people.parquet", ["blobUrl"] = "https://lake.blob.core.windows.net/data/people.parquet", ["driveId"] = "d", ["itemId"] = "i", ["fileId"] = "f", ["dropboxPath"] = "/people.parquet" });
            var connector = new ConnectorRegistry().Get(type);
            var reader = Assert.IsAssignableFrom<IPartReader>(connector);

            Task<Classifiers.FileParts> ReadAsync(int limit) =>
                Classifiers.LargeParquetFile.ReadAsync((from, length) => reader.ReadAssetPartAsync(context, asset, from, length), file.Length, limit, endLength: 1_000, smallestShare: 100);
            var parts = await ReadAsync(file.Length * 2);
            var result = Classifiers.AustralianClassifierEngine.ClassifyBuffer(parts.Join(), asset.Name, null, new Classifiers.ClassifyOptions(Parts: parts));

            Assert.Equal(80, result.CountsByRule[ClassifierRuleIds.AuTfn]);
            Assert.True(sent.Count >= 3 && sent.Max() < file.Length, $"Sent {string.Join(", ", sent)} bytes.");

            // One that sends the whole file whatever it is asked for would have its start taken for its end.
            ignoresParts = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() => ReadAsync(file.Length * 2));
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", null);
            Environment.SetEnvironmentVariable(TokenVariable, null);
        }
    }

    [Fact]
    public async Task AwsS3LiveConnector_SupportsSovereignMinioPathStyleEndpointsAndIamRoleTrustChains()
    {
        // SSRF check: custom endpoint rejects IMDS and non-loopback HTTP
        Assert.Throws<ArgumentException>(() => AwsS3Connector.ValidateAndNormaliseCustomEndpoint("http://169.254.169.254/latest"));
        Assert.Throws<ArgumentException>(() => AwsS3Connector.ValidateAndNormaliseCustomEndpoint("http://minio.example.com:9000"));
        Assert.Equal("http://127.0.0.1:9000", AwsS3Connector.ValidateAndNormaliseCustomEndpoint("http://127.0.0.1:9000/"));

        Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIA3X9Q7M2N4P8R6T1W");
        Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2");
        try
        {
            // 1. Sovereign on-prem MinIO path-style endpoint
            var minioHandler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                Assert.StartsWith("http://127.0.0.1:9000/", uri, StringComparison.Ordinal);

                if (uri == "http://127.0.0.1:9000/")
                {
                    return XmlOk("<ListAllMyBucketsResult><Buckets><Bucket><Name>sovereign-vault</Name></Bucket></Buckets></ListAllMyBucketsResult>");
                }

                if (uri.StartsWith("http://127.0.0.1:9000/sovereign-vault/?list-type=2", StringComparison.Ordinal))
                {
                    return XmlOk("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>exports/tfn.csv</Key><Size>32</Size><LastModified>2026-12-25T00:00:00Z</LastModified></Contents></ListBucketResult>");
                }

                if (uri == "http://127.0.0.1:9000/sovereign-vault/exports/tfn.csv")
                {
                    return new HttpResponseMessage(HttpStatusCode.PartialContent)
                    {
                        Content = new ByteArrayContent(Encoding.UTF8.GetBytes("tfn\n123 456 782\n")),
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var minioSrc = MakeSource("minio-local", ConnectorTypes.AwsS3, new SourceSettings(
                Mode: "live",
                Region: "ap-southeast-2",
                EndpointUrl: "http://127.0.0.1:9000",
                ForcePathStyle: true));
            var connector = new AwsS3Connector();
            var minioCtx = new ConnectorContext(minioSrc, HttpHandler: minioHandler);

            var testRes = await connector.TestConnectionAsync(minioCtx);
            Assert.True(testRes.Ok, testRes.Message);
            var minioInv = await connector.DiscoverAsync(minioCtx);
            var minioAsset = Assert.Single(minioInv.Assets);
            var sample = await connector.ReadAssetSampleAsync(minioCtx, minioAsset, 64);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(sample), StringComparison.Ordinal);

            // 2. AWS IAM Role cross-account AssumeRolePolicyDocument trust discovery
            var trustPolicy = Uri.EscapeDataString("""
                {
                  "Version": "2012-10-17",
                  "Statement": [{
                    "Effect": "Allow",
                    "Principal": { "AWS": "arn:aws:iam::774102938471:root" },
                    "Action": "sts:AssumeRole"
                  }]
                }
                """);

            var iamHandler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.Contains("Action=ListRoles"))
                {
                    return XmlOk($"""
                        <ListRolesResponse>
                          <ListRolesResult>
                            <Roles>
                              <member>
                                <RoleName>CrossAccountAnalyticsRole</RoleName>
                                <Arn>arn:aws:iam::111122223333:role/CrossAccountAnalyticsRole</Arn>
                                <AssumeRolePolicyDocument>{trustPolicy}</AssumeRolePolicyDocument>
                              </member>
                            </Roles>
                          </ListRolesResult>
                        </ListRolesResponse>
                        """);
                }

                if (uri.StartsWith("https://s3.ap-southeast-2.amazonaws.com/?max-buckets=", StringComparison.Ordinal))
                {
                    return XmlOk("<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var awsSrc = MakeSource("aws-roles", ConnectorTypes.AwsS3, new SourceSettings(Mode: "live", Region: "ap-southeast-2"));
            var awsInv = await connector.DiscoverAsync(new ConnectorContext(awsSrc, HttpHandler: iamHandler));

            Assert.Contains(awsInv.Principals, p =>
                p.Id == "arn:aws:iam::111122223333:role/CrossAccountAnalyticsRole" &&
                p.External &&
                p.MemberIds!.Contains("arn:aws:iam::774102938471:root"));
            Assert.Contains(awsInv.Principals, p =>
                p.Id == "arn:aws:iam::774102938471:root" &&
                p.Type == "aws-account" &&
                p.External);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", null);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", null);
        }
    }

    [Fact]
    public async Task SqliteDatabaseConnector_DiscoversTablesSamplesReadOnlyAndSupportsFixtureMode()
    {
        var connector = new SqliteDatabaseConnector();

        // 1. Deterministic fixture mode
        var fixSrc = MakeSource("sqlite-fix", ConnectorTypes.SqliteDb, new SourceSettings(Mode: "fixture"));
        var fixCtx = new ConnectorContext(fixSrc);
        Assert.True((await connector.TestConnectionAsync(fixCtx)).Ok);
        var fixInv = await connector.DiscoverAsync(fixCtx);
        Assert.Equal(3, fixInv.Assets.Count);
        var fixSample = await connector.ReadAssetSampleAsync(fixCtx, fixInv.Assets[0], 4096);
        Assert.Contains("123 456 782", Encoding.UTF8.GetString(fixSample), StringComparison.Ordinal);

        // 2. Live strictly read-only SQLite database scan
        var dbPath = Path.Combine(Path.GetTempPath(), $"riffle-shadow-db-{Guid.NewGuid():N}.db");
        try
        {
            using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                    CREATE TABLE hr_payroll (order_id TEXT, employee_name TEXT, tfn TEXT, medicare_no TEXT);
                    INSERT INTO hr_payroll VALUES ('865414088', 'Morgan Reid', '123 456 782', '2428 77910 1');
                    CREATE TABLE public_codes (code TEXT, label TEXT);
                    INSERT INTO public_codes VALUES ('SYD', 'Sydney Office');
                    """;
                cmd.ExecuteNonQuery();
            }

            var liveSrc = MakeSource("sqlite-live", ConnectorTypes.SqliteDb, new SourceSettings(Mode: "live", RootPath: dbPath));
            var liveCtx = new ConnectorContext(liveSrc);
            var test = await connector.TestConnectionAsync(liveCtx);
            Assert.True(test.Ok, test.Message);
            Assert.Contains("2 tables", test.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Assets.Count);
            var payrollAsset = inv.Assets.Single(a => a.Name == "hr_payroll");
            var sampleBytes = await connector.ReadAssetSampleAsync(liveCtx, payrollAsset, 8192);
            var csv = Encoding.UTF8.GetString(sampleBytes);
            Assert.Contains("order_id,employee_name,tfn,medicare_no", csv, StringComparison.Ordinal);
            Assert.Contains("123 456 782", csv, StringComparison.Ordinal);

            // End-to-end scan through RiffleEngine verifies cell-scoped CSV classification (no false positive on order_id!)
            using var store = new Riffle.Engine.Store.InMemoryRiffleStore();
            var engine = new Riffle.Engine.RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("Shadow HR DB", ConnectorTypes.SqliteDb, true, new SourceSettings(Mode: "live", RootPath: dbPath)));
            var scanRes = await engine.RunScanAsync();

            var finding = Assert.Single(scanRes.Findings);
            Assert.Equal("hr_payroll", finding.AssetName);
            Assert.Contains(ClassifierRuleIds.AuTfn, finding.DataClasses);
            Assert.Contains(ClassifierRuleIds.AuMedicare, finding.DataClasses);
            var playbook = engine.GetRemediationPlaybook(finding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }
        finally
        {
            foreach (var f in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" })
            {
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public async Task GcsStorageConnector_SupportsFixtureLiveIamDiscoveryRangeReadsAndRs256JwtSigning()
    {
        var connector = new GcsStorageConnector();

        // 1. Deterministic Sydney fixture mode + end-to-end RiffleEngine scan & gcloud playbook
        var fixSrc = MakeSource("gcs-fix", ConnectorTypes.GcsBucket, new SourceSettings(Mode: "fixture", Region: "australia-southeast1"));
        var fixCtx = new ConnectorContext(fixSrc);
        var fixTest = await connector.TestConnectionAsync(fixCtx);
        Assert.True(fixTest.Ok);
        var fixInv = await connector.DiscoverAsync(fixCtx);
        Assert.Equal(2, fixInv.Repositories.Count);
        Assert.Equal(3, fixInv.Assets.Count);

        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest("GCP Sydney Fixture", ConnectorTypes.GcsBucket, true, new SourceSettings(Mode: "fixture", Region: "australia-southeast1")));
            var scan = await engine.RunScanAsync();
            Assert.Contains(scan.Findings, f => f.ConnectorType == ConnectorTypes.GcsBucket && f.Title.Contains("public Google Cloud bucket", StringComparison.Ordinal));
            var gcsFinding = scan.Findings.First(f => f.Exposures.Contains("public-bucket"));
            var pb = engine.GetRemediationPlaybook(gcsFinding.Id);
            Assert.NotNull(pb);
            Assert.NotEmpty(pb!.Commands);
        }

        // 2. Live JSON API mode with pagination, allUsers IAM public detection, labels.pspf, and HTTP Range read
        const string tokenEnv = "RIFFLE_TEST_GCS_TOKEN";
        Environment.SetEnvironmentVariable(tokenEnv, "ya29.test-readonly-token");
        try
        {
            var sawRangeHeader = false;
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.Contains("/storage/v1/b?project=au-gov-prod"))
                {
                    return JsonOk("""
                        {
                          "items": [
                            {
                              "name": "au-gov-public-exports",
                              "location": "AUSTRALIA-SOUTHEAST1",
                              "iamConfiguration": {
                                "uniformBucketLevelAccess": { "enabled": false },
                                "publicAccessPrevention": "inherited"
                              },
                              "labels": { "pspf": "OFFICIAL: Sensitive" }
                            }
                          ]
                        }
                        """);
                }

                if (uri.Contains("/b/au-gov-public-exports/iam?", StringComparison.Ordinal))
                {
                    return JsonOk("""
                        {
                          "bindings": [
                            { "role": "roles/storage.objectViewer", "members": ["allUsers", "group:data-team@agency.gov.au"] }
                          ]
                        }
                        """);
                }

                if (uri.Contains("/b/au-gov-public-exports/o?"))
                {
                    return JsonOk("""
                        {
                          "items": [
                            { "name": "payroll.csv", "size": "120", "contentType": "text/csv", "updated": "2026-12-20T00:00:00Z" }
                          ]
                        }
                        """);
                }

                if (uri.Contains("?alt=media"))
                {
                    sawRangeHeader = req.Headers.Range is not null;
                    return new HttpResponseMessage(HttpStatusCode.PartialContent)
                    {
                        Content = new StringContent("tfn\n123 456 782\n", Encoding.UTF8, "text/csv"),
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("gcs-live", ConnectorTypes.GcsBucket, new SourceSettings(
                Mode: "live",
                ProjectId: "au-gov-prod",
                DelegatedTokenEnvVar: tokenEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            var liveTest = await connector.TestConnectionAsync(liveCtx);
            Assert.True(liveTest.Ok, liveTest.Message);

            var liveInv = await connector.DiscoverAsync(liveCtx);
            var repo = Assert.Single(liveInv.Repositories);
            Assert.True(repo.PublicAccessEnabled);
            Assert.Equal(PspfLevels.OfficialSensitive, repo.DeclaredClassification);

            var asset = Assert.Single(liveInv.Assets);
            var sample = await connector.ReadAssetSampleAsync(liveCtx, asset, 4096);
            Assert.True(sawRangeHeader);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(sample), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }
    }

    [Fact]
    public async Task SqliteTable_SaysWhenItWasReadInPartOrCouldNotBeRead()
    {
        var path = Path.Combine(Path.GetTempPath(), $"riffle-part-{Guid.NewGuid():N}.db");
        try
        {
            using (var connection = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE people (id INTEGER, note);
                    INSERT INTO people VALUES (1, 'a'), (2, CAST('TFN 123 456 782' AS BLOB)), (3, 'c');
                    CREATE TABLE "odd ""name; --" (photo BLOB);
                    INSERT INTO "odd ""name; --" VALUES (x'FFD8FF00');
                    CREATE TABLE gone (id INTEGER);
                    """;
                command.ExecuteNonQuery();
            }

            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
            var connector = new SqliteDatabaseConnector();
            var context = new ConnectorContext(MakeSource("sqlite-part", ConnectorTypes.SqliteDb, new SourceSettings(RootPath: path, MaxSampleRows: 2)));
            var inventory = await connector.DiscoverAsync(context);
            Assert.All(inventory.Principals, static p => Assert.Equal(("group", false), (p.Type, p.External)));
            Assert.False(inventory.Repositories.Single().PublicAccessEnabled);
            Assert.All(inventory.Assets, static a => Assert.Equal(0, a.SizeBytes));

            var people = inventory.Assets.Single(static a => a.Name == "people");
            Assert.Equal(["id,note", "1,a", "2,TFN 123 456 782"], Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, people, 1000)).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(static l => l.Trim()));
            Assert.Contains(DiscoveredAsset.SampledKey, people.Metadata!.Keys);
            Assert.Equal((2, 3), people.Rows);

            var odd = inventory.Assets.Single(static a => a.Name.StartsWith("odd", StringComparison.Ordinal));
            Assert.Contains("[not text]", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(context, odd, 1000)), StringComparison.Ordinal);
            Assert.Contains(DiscoveredAsset.SampledKey, odd.Metadata!.Keys);
            Assert.Null(odd.Rows); // Every row was read, but not everything in it.

            using (var connection = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = "DROP TABLE gone";
                command.ExecuteNonQuery();
            }

            await Assert.ThrowsAsync<SqliteException>(() => connector.ReadAssetSampleAsync(context, inventory.Assets.Single(static a => a.Name == "gone"), 1000));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task GitRepositoryConnector_DetectsFixtureAndLiveDeletedCommitHistoryLeaks()
    {
        var connector = new GitRepositoryConnector();

        // 1. Fixture mode discovers HEAD + historical deleted blobs and flags git-history-leak + filter-repo playbook
        var fixSrc = MakeSource("git-fix", ConnectorTypes.GitRepo, new SourceSettings(Mode: "fixture", PublicAccess: true));
        var fixCtx = new ConnectorContext(fixSrc);
        var fixTest = await connector.TestConnectionAsync(fixCtx);
        Assert.True(fixTest.Ok, fixTest.Message);

        var fixInv = await connector.DiscoverAsync(fixCtx);
        Assert.Single(fixInv.Repositories);
        Assert.True(fixInv.Repositories[0].PublicAccessEnabled);
        Assert.Equal(4, fixInv.Assets.Count);
        Assert.Contains(fixInv.Assets, a => a.Path == "@commit:7a3f91c/scripts/legacy-payroll-import.csv");

        // 2. Reject dangerous ref injection cleanly
        var badRefSrc = MakeSource("git-bad", ConnectorTypes.GitRepo, new SourceSettings(Mode: "live", RootPath: Path.GetTempPath(), Branch: "--exec=evil"));
        var badTest = await connector.TestConnectionAsync(new ConnectorContext(badRefSrc));
        Assert.False(badTest.Ok);

        // 3. Live Git repo: commit a file containing TFN + AWS key, then delete it via `git rm` and commit!
        var tempRepo = Path.Combine(Path.GetTempPath(), $"riffle-git-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRepo);
        try
        {
            static void RunGit(string dir, params string[] gitArgs)
            {
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "git",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                };
                psi.ArgumentList.Add("-C");
                psi.ArgumentList.Add(dir);
                foreach (var a in gitArgs) psi.ArgumentList.Add(a);
                using var p = System.Diagnostics.Process.Start(psi)!;
                p.WaitForExit();
                if (p.ExitCode != 0)
                {
                    throw new InvalidOperationException($"git {string.Join(' ', gitArgs)} failed: {p.StandardError.ReadToEnd()}");
                }
            }

            RunGit(tempRepo, "init", "-b", "main");
            RunGit(tempRepo, "config", "user.email", "tester@agency.gov.au");
            RunGit(tempRepo, "config", "user.name", "Sovereign Tester");

            await File.WriteAllTextAsync(Path.Combine(tempRepo, "README.md"), "# Benign Repo\n");
            await File.WriteAllTextAsync(
                Path.Combine(tempRepo, "accidental-payroll.csv"),
                "Employee,TFN,AwsKey\nAlice,123 456 782,AKIA" + "Q7X9M2P4R8T6V3W5\n");
            RunGit(tempRepo, "add", ".");
            RunGit(tempRepo, "commit", "-m", "initial commit with accidental payroll file");

            // Delete the sensitive file in a follow-up commit
            RunGit(tempRepo, "rm", "accidental-payroll.csv");
            RunGit(tempRepo, "commit", "-m", "remove accidental payroll file");

            using var store = new Riffle.Engine.Store.InMemoryRiffleStore();
            var engine = new Riffle.Engine.RiffleEngine(store);
            engine.CreateSource(new CreateSourceRequest(
                "Live Git History Test",
                ConnectorTypes.GitRepo,
                true,
                new SourceSettings(Mode: "live", RootPath: tempRepo, Branch: "main", MaxCommits: 10)));

            var scan = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));

            // HEAD only has README.md, yet Riffle MUST still catch the deleted historical accidental-payroll.csv!
            var leaked = Assert.Single(scan.Assets, a => a.Name == "accidental-payroll.csv");
            Assert.StartsWith("@commit:", leaked.Path, StringComparison.Ordinal);
            Assert.Contains(ClassifierRuleIds.AuTfn, leaked.Classification.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, leaked.Classification.UniqueRuleIds);
            Assert.Contains(leaked.ShadowSignals, s => s.Type == "git-history-leak");

            var finding = Assert.Single(scan.Findings, f => f.AssetId == leaked.Id);
            var playbook = engine.GetRemediationPlaybook(finding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }
        finally
        {
            if (Directory.Exists(tempRepo)) Directory.Delete(tempRepo, recursive: true);
        }
    }

    [Fact]
    public async Task WebDavStoreConnector_SupportsFixtureLivePropfindRangeReadsAndSsrfProtection()
    {
        var connector = new WebDavStoreConnector();

        // 1. SSRF and embedded-credential guards
        Assert.Throws<ArgumentException>(() => WebDavStoreConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254/latest/meta-data"));
        Assert.Throws<ArgumentException>(() => WebDavStoreConnector.ValidateAndNormaliseEndpoint("https://admin:secret@files.agency.gov.au/dav/"));
        Assert.Throws<ArgumentException>(() => WebDavStoreConnector.ValidateAndNormaliseEndpoint("http://files.agency.gov.au/dav/"));
        Assert.Equal("https://files.agency.gov.au/dav/", WebDavStoreConnector.ValidateAndNormaliseEndpoint("https://files.agency.gov.au/dav").AbsoluteUri);

        // 2. Deterministic Australian Nextcloud fixture + full engine scan + remediation playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Nextcloud Fixture",
                ConnectorTypes.WebDavStore,
                true,
                new SourceSettings(Mode: "fixture", Region: "ap-southeast-2")));

            var test = await engine.TestSourceAsync(src.Id);
            Assert.True(test.Ok, test.Message);

            var scan = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound);
            Assert.Contains(scan.Findings, f => f.AssetName == "Community_Grants_2026_Applicants.csv" && f.Exposures.Contains("anonymous-link"));
            Assert.Contains(scan.Findings, f => f.AssetName == "prod-enclave.tfstate" && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));

            var pubFinding = scan.Findings.First(f => f.Exposures.Contains("anonymous-link"));
            var playbook = engine.GetRemediationPlaybook(pubFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 3. Live RFC 4918 PROPFIND (Depth:1 recursion) + Nextcloud oc:share-type=3 public link + bounded Range GET
        var tokenEnv = $"RIFFLE_TEST_WEBDAV_TOKEN_{Guid.NewGuid():N}";
        Environment.SetEnvironmentVariable(tokenEnv, "synthetic-sovereign-dav-token");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("synthetic-sovereign-dav-token", req.Headers.Authorization?.Parameter);

                var uri = req.RequestUri!.AbsoluteUri;
                if (req.Method.Method == "PROPFIND" && uri == "https://dav.agency.gov.au/files/")
                {
                    return new HttpResponseMessage((HttpStatusCode)207)
                    {
                        Content = new StringContent("""
                            <?xml version="1.0" encoding="utf-8"?>
                            <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
                              <d:response>
                                <d:href>/files/</d:href>
                                <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
                              </d:response>
                              <d:response>
                                <d:href>/files/hr/</d:href>
                                <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
                              </d:response>
                              <d:response>
                                <d:href>/outside-root/secret.txt</d:href>
                                <d:propstat><d:prop><d:getcontentlength>12</d:getcontentlength></d:prop></d:propstat>
                              </d:response>
                            </d:multistatus>
                            """, Encoding.UTF8, "application/xml"),
                    };
                }

                if (req.Method.Method == "PROPFIND" && uri == "https://dav.agency.gov.au/files/hr/")
                {
                    return new HttpResponseMessage((HttpStatusCode)207)
                    {
                        Content = new StringContent("""
                            <?xml version="1.0" encoding="utf-8"?>
                            <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
                              <d:response>
                                <d:href>/files/hr/</d:href>
                                <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
                              </d:response>
                              <d:response>
                                <d:href>/files/hr/staff-tfns.csv</d:href>
                                <d:propstat>
                                  <d:prop>
                                    <d:getcontentlength>64</d:getcontentlength>
                                    <d:getcontenttype>text/csv</d:getcontenttype>
                                    <d:getetag>"etag-42"</d:getetag>
                                    <oc:share-types><oc:share-type>3</oc:share-type></oc:share-types>
                                  </d:prop>
                                </d:propstat>
                              </d:response>
                            </d:multistatus>
                            """, Encoding.UTF8, "application/xml"),
                    };
                }

                if (req.Method == HttpMethod.Get && uri == "https://dav.agency.gov.au/files/hr/staff-tfns.csv")
                {
                    Assert.NotNull(req.Headers.Range);
                    return new HttpResponseMessage(HttpStatusCode.PartialContent)
                    {
                        Content = new StringContent("name,tfn\nAlex,123 456 782\n", Encoding.UTF8, "text/csv"),
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("webdav-live", ConnectorTypes.WebDavStore, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://dav.agency.gov.au/files",
                DelegatedTokenEnvVar: tokenEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            var liveTest = await connector.TestConnectionAsync(liveCtx);
            Assert.True(liveTest.Ok, liveTest.Message);

            var liveInv = await connector.DiscoverAsync(liveCtx);
            var asset = Assert.Single(liveInv.Assets); // /outside-root/secret.txt MUST be rejected!
            Assert.Equal("hr/staff-tfns.csv", asset.Path);
            Assert.Contains(asset.Grants, g => g.Anonymous && g.Mechanism == "anonymous-link");
            Assert.Contains(liveInv.Warnings, w => w.Contains("out-of-scope", StringComparison.OrdinalIgnoreCase));

            var sample = await connector.ReadAssetSampleAsync(liveCtx, asset, 128);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(sample), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenEnv, null);
        }
    }

    [Fact]
    public async Task ConfluenceDcConnector_SupportsFixtureLiveRestDiscoveryAndPageRestrictions()
    {
        var connector = new ConfluenceDcConnector();

        // 1. Deterministic sovereign Australian Confluence DC fixture + full scan + remediation playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Confluence DC Fixture",
                ConnectorTypes.ConfluenceDc,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(Incremental: false));

            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound);
            Assert.Contains(scan.Findings, f => f.AssetName == "Payroll_Migration_FAQ_Draft.html" && f.Exposures.Contains("anonymous-link"));
            Assert.Contains(scan.Findings, f => f.AssetName == "Database_Failover_Runbook.html" && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));

            var anonFinding = scan.Findings.First(f => f.Exposures.Contains("anonymous-link"));
            var playbook = engine.GetRemediationPlaybook(anonFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. Live Confluence REST API discovery with Bearer PAT + space permissions + page restrictions
        var patEnv = $"RIFFLE_TEST_CONF_PAT_{Guid.NewGuid():N}";
        Environment.SetEnvironmentVariable(patEnv, "synthetic-confluence-pat");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("synthetic-confluence-pat", req.Headers.Authorization?.Parameter);

                var uri = req.RequestUri!.AbsoluteUri;
                if (uri.EndsWith("/rest/api/space?limit=1", StringComparison.Ordinal))
                {
                    return JsonOk("""{"results":[{"key":"PUBLIC"}]}""");
                }

                if (uri.Contains("/rest/api/space?", StringComparison.Ordinal))
                {
                    return JsonOk("""
                        {
                          "results": [
                            {
                              "key": "PUBLIC",
                              "name": "Public Agency Docs",
                              "permissions": [{ "operation": { "operation": "read", "targetType": "space" }, "anonymousAccess": true }]
                            }
                          ]
                        }
                        """);
                }

                if (uri.Contains("/rest/api/content?spaceKey=PUBLIC&type=page", StringComparison.Ordinal))
                {
                    return JsonOk("""
                        {
                          "results": [
                            {
                              "id": "55101",
                              "title": "Draft HR Notes",
                              "version": { "when": "2026-12-20T01:00:00Z" },
                              "restrictions": { "read": { "restrictions": { "user": { "results": [] }, "group": { "results": [] } } } }
                            },
                            {
                              "id": "55102",
                              "title": "Restricted SecOps Brief",
                              "version": { "when": "2026-12-24T01:00:00Z" },
                              "restrictions": { "read": { "restrictions": { "user": { "results": [] }, "group": { "results": [{ "name": "secops-cleared" }] } } } }
                            }
                          ]
                        }
                        """);
                }

                if (uri.Contains("/rest/api/content/55101?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"id":"55101","body":{"storage":{"value":"<p>TFN: 123 456 782</p>"}}}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("conf-live", ConnectorTypes.ConfluenceDc, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://wiki.sovereign-agency.gov.au",
                DelegatedTokenEnvVar: patEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Assets.Count);

            var openPage = inv.Assets.Single(a => a.Name == "Draft HR Notes.html");
            Assert.Contains(openPage.Grants, g => g.Anonymous);

            var restrictedPage = inv.Assets.Single(a => a.Name == "Restricted SecOps Brief.html");
            Assert.DoesNotContain(restrictedPage.Grants, g => g.Anonymous);
            Assert.Contains(restrictedPage.Grants, g => g.PrincipalName == "secops-cleared");

            var sample = await connector.ReadAssetSampleAsync(liveCtx, openPage, 1024);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(sample), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(patEnv, null);
        }
    }

    [Fact]
    public async Task GitLabRepoConnector_SupportsFixtureLiveRestDiscoveryIssuesSnippetsAndVisibility()
    {
        var connector = new GitLabRepoConnector();

        // 1. Deterministic sovereign fixture mode
        var fixtureSrc = MakeSource("gl-fixture", ConnectorTypes.GitLabRepo, new SourceSettings(Mode: "fixture"));
        var fixtureCtx = new ConnectorContext(fixtureSrc);
        var testRes = await connector.TestConnectionAsync(fixtureCtx);
        Assert.True(testRes.Ok);
        Assert.Equal("fixture", testRes.Mode);

        var fixtureInv = await connector.DiscoverAsync(fixtureCtx);
        Assert.Equal(3, fixtureInv.Repositories.Count);
        Assert.Equal(4, fixtureInv.Assets.Count);
        Assert.Contains(fixtureInv.Repositories, r => r.PublicAccessEnabled && r.Name.Contains("citizen-portal-docs", StringComparison.Ordinal));
        Assert.Contains(fixtureInv.Assets, a => a.Path.Contains("snippets/", StringComparison.Ordinal));
        Assert.Contains(fixtureInv.Assets, a => a.Path.Contains("issues/", StringComparison.Ordinal));

        var tfvarsAsset = fixtureInv.Assets.Single(a => a.Name == "seed-staging.tfvars");
        var tfvarsSample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(fixtureCtx, tfvarsAsset, 8192));
        Assert.Contains("865 414 088", tfvarsSample, StringComparison.Ordinal);

        // Full engine scan + remediation playbook check
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var created = engine.CreateSource(new CreateSourceRequest(
                "Sovereign GitLab CE",
                ConnectorTypes.GitLabRepo,
                true,
                new SourceSettings(Mode: "fixture")));
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [created.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == "seed-staging.tfvars" && f.Exposures.Contains("anonymous-link"));
            Assert.Contains(scan.Findings, f => f.AssetName == "issue-118-incident-dump.md" && f.Exposures.Contains("overly-broad-group"));
            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "seed-staging.tfvars").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => GitLabRepoConnector.ValidateAndNormaliseEndpoint("http://169.254.169.254/api/v4/projects"));
        Assert.Throws<ArgumentException>(() => GitLabRepoConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/api/v4/projects"));
        Assert.Throws<ArgumentException>(() => GitLabRepoConnector.ValidateAndNormaliseEndpoint("https://oauth2:secret@gitlab.agency.gov.au"));

        // 3. Live read-only REST v4 stub verification (projects + tree + raw file + issue + public snippet)
        var patEnv = "RIFFLE_TEST_GITLAB_PAT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(patEnv, "glpa" + "t-stub-readonly-token");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                if (SignedOut(req)) return JsonOk("{}");
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.True(req.Headers.TryGetValues("PRIVATE-TOKEN", out var vals) && vals.Contains("glpa" + "t-stub-readonly-token"));
                var uri = req.RequestUri!.ToString();

                if (uri.Contains("/api/v4/projects?per_page=1&", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"id":77,"path_with_namespace":"corp/web"}]""");
                }

                if (uri.Contains("/api/v4/projects?per_page=100", StringComparison.Ordinal))
                {
                    return JsonOk(
                        """
                        [
                          {
                            "id": 77,
                            "path_with_namespace": "corp/public-docs",
                            "visibility": "public",
                            "default_branch": "main",
                            "web_url": "https://gitlab.sovereign.gov.au/corp/public-docs",
                            "last_activity_at": "2026-12-25T02:00:00Z"
                          },
                          {
                            "id": 88,
                            "path_with_namespace": "corp/internal-api",
                            "visibility": "internal",
                            "default_branch": "main",
                            "web_url": "https://gitlab.sovereign.gov.au/corp/internal-api",
                            "last_activity_at": "2026-12-25T02:00:00Z"
                          }
                        ]
                        """);
                }

                if (uri.Contains("/projects/77/repository/tree", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"id":"1","type":"blob","path":"config/prod.tfvars"},{"id":"2","type":"blob","path":"logo.png"}]""");
                }

                if (uri.Contains("/projects/88/repository/tree", StringComparison.Ordinal))
                {
                    return JsonOk("""[]""");
                }

                if (uri.Contains("/projects/77/issues", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"iid":9,"title":"Prod bug","description":"TFN 123 456 782 leaked","updated_at":"2026-12-25T03:00:00Z"}]""");
                }

                if (uri.Contains("/projects/88/issues", StringComparison.Ordinal))
                {
                    return JsonOk("""[]""");
                }

                if (uri.Contains("/projects/88/snippets/501/raw", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("Medicare: 2123 45670 1", Encoding.UTF8, "text/plain") };
                }

                if (uri.Contains("/projects/88/snippets", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"id":501,"file_name":"debug.txt","visibility":"public","updated_at":"2026-12-25T03:00:00Z"}]""");
                }

                if (uri.Contains("/projects/77/snippets", StringComparison.Ordinal))
                {
                    return JsonOk("""[]""");
                }

                if (uri.Contains("/projects/77/repository/files/config%2Fprod.tfvars/raw", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("tfn = \"123 456 782\"", Encoding.UTF8, "text/plain") };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("gl-live", ConnectorTypes.GitLabRepo, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://gitlab.sovereign.gov.au",
                DelegatedTokenEnvVar: patEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Repositories.Count);
            Assert.Equal(3, inv.Assets.Count); // prod.tfvars (logo.png skipped) + issue-9.md + snippet 501

            var fileAsset = inv.Assets.Single(a => a.Name == "prod.tfvars");
            Assert.Contains(fileAsset.Grants, g => g.Anonymous);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, fileAsset, 1024)), StringComparison.Ordinal);

            var issueAsset = inv.Assets.Single(a => a.Name == "issue-9.md");
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, issueAsset, 1024)), StringComparison.Ordinal);

            var snippetAsset = inv.Assets.Single(a => a.Name == "debug.txt");
            Assert.Contains(snippetAsset.Grants, g => g.Anonymous); // Public snippet inside internal project!
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, snippetAsset, 1024)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(patEnv, null);
        }
    }

    [Fact]
    public async Task BitbucketDcConnector_SupportsFixtureLiveRestDiscoveryPullRequestsAndPublicAccess()
    {
        var connector = new BitbucketDcConnector();

        // 1. Deterministic sovereign fixture + full engine scan + remediation playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Bitbucket DC Fixture",
                ConnectorTypes.BitbucketDc,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == ".env.production" && f.Exposures.Contains("anonymous-link"));
            Assert.Contains(scan.Findings, f => f.AssetName == "pr-47.md" && f.DataClasses.Contains(ClassifierRuleIds.AuMedicare));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == ".env.production").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => BitbucketDcConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/rest/api/1.0/projects"));
        Assert.Throws<ArgumentException>(() => BitbucketDcConnector.ValidateAndNormaliseEndpoint("https://admin:pw@bitbucket.agency.gov.au"));

        // 3. Live read-only REST 1.0 stub verification (projects + repos + files + raw + PR descriptions)
        var patEnv = "RIFFLE_TEST_BB_PAT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(patEnv, "bbdc-readonly-pat");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                if (SignedOut(req)) return JsonOk("{}");
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("bbdc-readonly-pat", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/rest/api/1.0/projects?limit=1", StringComparison.Ordinal))
                {
                    return JsonOk("""{"values":[{"key":"GOVPUB"}]}""");
                }

                if (uri.Contains("/rest/api/1.0/projects?limit=100", StringComparison.Ordinal))
                {
                    return JsonOk("""{"values":[{"key":"GOVPUB","public":true}]}""");
                }

                if (uri.Contains("/projects/GOVPUB/repos?limit=100", StringComparison.Ordinal))
                {
                    return JsonOk("""{"values":[{"slug":"portal","public":true}]}""");
                }

                if (uri.Contains("/repos/portal/files?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"values":["config/app.properties","assets/logo.png"]}""");
                }

                if (uri.Contains("/repos/portal/pull-requests?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"values":[{"id":12,"title":"Urgent fix","description":"TFN 123 456 782 sample","updatedDate":1766620800000}]}""");
                }

                if (uri.Contains("/repos/portal/raw/config/app.properties", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("employee_tfn=123 456 782", Encoding.UTF8, "text/plain") };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("bb-live", ConnectorTypes.BitbucketDc, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://bitbucket.sovereign.gov.au",
                DelegatedTokenEnvVar: patEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Single(inv.Repositories);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Equal(2, inv.Assets.Count); // app.properties (logo.png skipped) + pr-12.md

            var propAsset = inv.Assets.Single(a => a.Name == "app.properties");
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, propAsset, 1024)), StringComparison.Ordinal);

            var prAsset = inv.Assets.Single(a => a.Name == "pr-12.md");
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, prAsset, 1024)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(patEnv, null);
        }
    }

    [Fact]
    public async Task JiraDcConnector_SupportsFixtureLiveRestDiscoveryCommentsAndIssueSecurityLevels()
    {
        var connector = new JiraDcConnector();

        // 1. Deterministic sovereign fixture + full engine scan + Jira remediation playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Jira DC Fixture",
                ConnectorTypes.JiraDc,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == "HELPDESK-401.md" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.AuTfn));
            Assert.Contains(scan.Findings, f => f.AssetName == "FINOPS-119.md" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "HELPDESK-401.md").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => JiraDcConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/rest/api/2/project"));
        Assert.Throws<ArgumentException>(() => JiraDcConnector.ValidateAndNormaliseEndpoint("https://admin:pw@jira.agency.gov.au"));

        // 3. Live read-only REST v2 stub verification (projects + issue comments + Issue Security Level narrowing)
        var patEnv = "RIFFLE_TEST_JIRA_PAT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(patEnv, "jiradc-readonly-pat");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("jiradc-readonly-pat", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/rest/api/2/project", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"key":"SUP"}]""");
                }

                if (uri.Contains("/rest/api/2/search?", StringComparison.Ordinal))
                {
                    return JsonOk(
                        """
                        {
                          "issues": [
                            {
                              "key": "SUP-10",
                              "fields": {
                                "summary": "Helpdesk Ticket",
                                "description": "Escalated request",
                                "updated": "2026-12-25T05:00:00Z",
                                "comment": {
                                  "comments": [
                                    { "author": { "name": "jdoe" }, "body": "Customer Medicare: 2123 45670 1" }
                                  ]
                                }
                              }
                            },
                            {
                              "key": "SUP-11",
                              "fields": {
                                "summary": "Restricted Incident",
                                "description": "TFN 123 456 782",
                                "updated": "2026-12-25T05:05:00Z",
                                "security": { "name": "SecOps-Only" }
                              }
                            }
                          ]
                        }
                        """);
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("jira-live", ConnectorTypes.JiraDc, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://jira.sovereign.gov.au",
                DelegatedTokenEnvVar: patEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Assets.Count);

            var openTicket = inv.Assets.Single(a => a.Name == "SUP-10.md");
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, openTicket, 2048)), StringComparison.Ordinal);

            var restrictedTicket = inv.Assets.Single(a => a.Name == "SUP-11.md");
            Assert.Contains(restrictedTicket.Grants, g => g.Mechanism == "issue-security-level" && g.PrincipalName.Contains("SecOps-Only", StringComparison.Ordinal));
            Assert.DoesNotContain(restrictedTicket.Grants, g => g.PrincipalId == "principal:jira:jira-software-users");
        }
        finally
        {
            Environment.SetEnvironmentVariable(patEnv, null);
        }
    }

    [Fact]
    public async Task OpenSearchIndexConnector_SupportsFixtureLiveSamplingJsonlIsolationAndSystemIndexSkip()
    {
        var connector = new OpenSearchIndexConnector();

        // 1. Deterministic sovereign fixture + full engine scan + JSONL isolation + playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign OpenSearch Logs Fixture",
                ConnectorTypes.OpenSearchIndex,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // secops-metrics-2026.12 is clean!

            var portalAsset = scan.Assets.Single(a => a.Name == "citizen-portal-logs-2026.12.jsonl");
            Assert.Single(portalAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated!
            Assert.Contains(ClassifierRuleIds.AuMedicare, portalAsset.Classification.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretJwt, portalAsset.Classification.UniqueRuleIds);

            var portalFinding = scan.Findings.Single(f => f.AssetName == "citizen-portal-logs-2026.12.jsonl");
            Assert.Contains("anonymous-link", portalFinding.Exposures);
            var playbook = engine.GetRemediationPlaybook(portalFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => OpenSearchIndexConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:9200"));
        Assert.Throws<ArgumentException>(() => OpenSearchIndexConnector.ValidateAndNormaliseEndpoint("https://admin:pw@logs.agency.gov.au:9200"));

        // 3. Live read-only GET stub verification (.kibana skipped, _source hits extracted as JSONL, unauth flagged)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;

            if (uri.Contains("_cat/indices", StringComparison.Ordinal))
            {
                return JsonOk("""[{"index":".kibana_1","status":"open","docs.count":"12"},{"index":"app-logs-2026","status":"open","docs.count":"40"}]""");
            }

            if (uri.Contains("/app-logs-2026/_search?", StringComparison.Ordinal))
            {
                return JsonOk("""{"hits":{"hits":[{"_source":{"msg":"fail","employee_tfn":"123 456 782"}}]}}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveSrc = MakeSource("os-live", ConnectorTypes.OpenSearchIndex, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://logs.sovereign.gov.au:9200",
            MaxSampleRows: 20));
        var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

        Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
        var inv = await connector.DiscoverAsync(liveCtx);
        var idxAsset = Assert.Single(inv.Assets); // .kibana_1 skipped!
        Assert.Equal("app-logs-2026.jsonl", idxAsset.Name);
        Assert.Contains(idxAsset.Grants, g => g.Anonymous); // Unauthenticated cluster flagged!

        var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, idxAsset, 2048));
        Assert.Contains("123 456 782", sample, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GitHubEnterpriseConnector_SupportsFixtureLiveRestDiscoveryIssuesAndVisibility()
    {
        var connector = new GitHubEnterpriseConnector();

        // 1. Deterministic sovereign fixture + full engine scan + GHES playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign GHES Fixture",
                ConnectorTypes.GitHubEnterprise,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == ".env.staging" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.SecretGithubToken));
            Assert.Contains(scan.Findings, f => f.AssetName == "prod.bicepparam" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == ".env.staging").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => GitHubEnterpriseConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/api/v3"));
        Assert.Throws<ArgumentException>(() => GitHubEnterpriseConnector.ValidateAndNormaliseEndpoint("https://tok:secret@github.agency.gov.au/api/v3"));

        // 3. Live read-only REST v3 stub verification (repos + git tree + raw contents + issues + User-Agent header)
        var patEnv = "RIFFLE_TEST_GHES_PAT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(patEnv, "ghp_stubreadonlytoken12345");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                if (SignedOut(req)) return JsonOk("{}");
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.True(req.Headers.UserAgent.ToString().Contains("Riffle-DSPM-Scanner", StringComparison.Ordinal));
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/user/repos?per_page=1", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"full_name":"agency/demo","private":false}]""");
                }

                if (uri.Contains("/user/repos?per_page=100", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"full_name":"agency/demo","private":false,"visibility":"public","default_branch":"main","html_url":"https://github.sovereign.gov.au/agency/demo","updated_at":"2026-12-25T05:00:00Z"}]""");
                }

                if (uri.Contains("/repos/agency/demo/git/trees/main?recursive=1", StringComparison.Ordinal))
                {
                    return JsonOk("""{"tree":[{"type":"blob","path":"config/app.env","size":48},{"type":"blob","path":"logo.png","size":1200}]}""");
                }

                if (uri.Contains("/repos/agency/demo/issues?", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"number":7,"title":"Bug","body":"Medicare 2123 45670 1","updated_at":"2026-12-25T05:01:00Z"}]""");
                }

                if (uri.Contains("/repos/agency/demo/contents/config/app.env?ref=main", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("TFN=123 456 782", Encoding.UTF8, "text/plain") };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("ghes-live", ConnectorTypes.GitHubEnterprise, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://github.sovereign.gov.au/api/v3/",
                DelegatedTokenEnvVar: patEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Single(inv.Repositories);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Equal(2, inv.Assets.Count); // app.env (logo.png skipped) + issue-7.md

            var envAsset = inv.Assets.Single(a => a.Name == "app.env");
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, envAsset, 1024)), StringComparison.Ordinal);

            var issueAsset = inv.Assets.Single(a => a.Name == "issue-7.md");
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, issueAsset, 1024)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(patEnv, null);
        }
    }

    [Fact]
    public async Task MattermostChatConnector_SupportsFixtureLiveRestDiscoveryOpenChannelsAndPlaybooks()
    {
        var connector = new MattermostChatConnector();

        // 1. Deterministic sovereign fixture + engine scan + mmctl playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Mattermost Fixture",
                ConnectorTypes.MattermostChat,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == "ops-support.md" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.AuTfn) && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));
            Assert.Contains(scan.Findings, f => f.AssetName == "incident-triage.md" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.AuMedicare) && f.DataClasses.Contains(ClassifierRuleIds.SecretAwsSecretKey));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "incident-triage.md").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => MattermostChatConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/"));
        Assert.Throws<ArgumentException>(() => MattermostChatConnector.ValidateAndNormaliseEndpoint("https://user:pass@chat.agency.gov.au/"));

        // 3. Live read-only REST v4 stub verification (users/me + teams + channels + posts)
        var tokEnv = "RIFFLE_TEST_MM_TOKEN_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "mm_stubreadonlytoken12345");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/api/v4/users/me", StringComparison.Ordinal))
                {
                    return JsonOk("""{"id":"u-bot","username":"riffle-auditor"}""");
                }

                if (uri.Contains("/api/v4/teams?", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"id":"t1","name":"ops","display_name":"Operations","allow_open_invite":true}]""");
                }

                if (uri.Contains("/api/v4/teams/t1/channels?", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"id":"c1","name":"alerts","type":"O","last_post_at":1766620800000},{"id":"c2","name":"dm","type":"D","last_post_at":1766620800000}]""");
                }

                if (uri.Contains("/api/v4/channels/c1/posts?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"order":["p2","p1"],"posts":{"p1":{"id":"p1","type":"system_join_channel","message":"joined"},"p2":{"id":"p2","type":"","user_id":"u42","create_at":1766620800000,"message":"Staff TFN 123 456 782"}}}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("mm-live", ConnectorTypes.MattermostChat, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://chat.sovereign.gov.au",
                DelegatedTokenEnvVar: tokEnv));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Single(inv.Repositories);
            Assert.False(inv.Repositories[0].PublicAccessEnabled);
            var chAsset = Assert.Single(inv.Assets); // Direct message skipped!
            Assert.Equal("alerts.md", chAsset.Name);
            Assert.Equal("Everyone with a Mattermost account", Assert.Single(chAsset.Grants).PrincipalName);

            var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, chAsset, 2048));
            Assert.Contains("123 456 782", sample, StringComparison.Ordinal);
            Assert.DoesNotContain("joined", sample, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task OciRegistryConnector_SupportsFixtureLiveV2ManifestConfigInspectionAndGuards()
    {
        var connector = new OciRegistryConnector();

        // 1. Deterministic sovereign Harbor/OCI fixture + engine scan + remediation playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Harbor OCI Fixture",
                ConnectorTypes.OciRegistry,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == "citizen-portal-latest.env" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString) && f.DataClasses.Contains(ClassifierRuleIds.SecretAwsSecretKey));
            var payrollAsset = scan.Assets.Single(a => a.Name == "payroll-worker-2026.12.env");
            Assert.Single(payrollAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated!
            Assert.Contains(ClassifierRuleIds.SecretPemPrivateKey, payrollAsset.Classification.UniqueRuleIds); // Age key!

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "citizen-portal-latest.env").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF, embedded-cred, and digest path-traversal guards
        Assert.Throws<ArgumentException>(() => OciRegistryConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/"));
        Assert.Throws<ArgumentException>(() => OciRegistryConnector.ValidateAndNormaliseEndpoint("https://admin:secret@registry.agency.gov.au/"));
        Assert.False(OciRegistryConnector.IsValidSha256Digest("sha256:../etc/passwd"));
        Assert.True(OciRegistryConnector.IsValidSha256Digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));

        // 3. Live read-only Docker Registry v2 stub verification (config blob only, zero layer blob reads!)
        const string configDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const string layerDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;
            Assert.DoesNotContain(layerDigest, uri, StringComparison.Ordinal); // NEVER downloads layer blobs!

            if (uri.EndsWith("/v2/", StringComparison.Ordinal)) return JsonOk("{}");
            if (uri.Contains("/v2/_catalog", StringComparison.Ordinal)) return JsonOk("""{"repositories":["agency/api"]}""");
            if (uri.Contains("/v2/agency/api/tags/list?", StringComparison.Ordinal)) return JsonOk("""{"name":"agency/api","tags":["1.0","latest","latest.sig"]}""");
            if (uri.EndsWith("/v2/agency/api/manifests/latest", StringComparison.Ordinal) || uri.EndsWith("/v2/agency/api/manifests/1.0", StringComparison.Ordinal))
            {
                return JsonOk($$"""{"schemaVersion":2,"config":{"digest":"{{configDigest}}"},"layers":[{"digest":"{{layerDigest}}"}]}""");
            }

            if (uri.EndsWith($"/v2/agency/api/blobs/{configDigest}", StringComparison.Ordinal))
            {
                return JsonOk("""{"config":{"Env":["ORDER_ID=865 414 088","EMPLOYEE_TFN=123 456 782"],"Labels":{"owner":"platform"}},"history":[{"created_by":"RUN echo build"}]}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveSrc = MakeSource("oci-live", ConnectorTypes.OciRegistry, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://registry.sovereign.gov.au"));
        var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.Contains("without signing in", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        Assert.Single(inv.Repositories);
        Assert.True(inv.Repositories[0].PublicAccessEnabled);
        var latestAsset = Assert.Single(inv.Assets); // Both tags are one image, and latest.sig is a signature.
        var envSample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, latestAsset, 4096));
        Assert.Contains("EMPLOYEE_TFN=123 456 782", envSample, StringComparison.Ordinal);
        Assert.Contains("LABEL_owner=platform", envSample, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ArtifactRepoConnector_SupportsFixtureLiveArtifactoryAndNexusWithSsrfGuards()
    {
        var connector = new ArtifactRepoConnector();

        // 1. Deterministic sovereign fixture + engine scan + remediation playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Artifactory Fixture",
                ConnectorTypes.ArtifactRepo,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Contains(scan.Findings, f => f.AssetName == "appsettings.Production.json" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.SecretAzureCredential) && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));
            var csvAsset = scan.Assets.Single(a => a.Name == "payroll-reconciliation.csv");
            Assert.Single(csvAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated!

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "appsettings.Production.json").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF, embedded-cred, and same-origin download URL guards
        Assert.Throws<ArgumentException>(() => ArtifactRepoConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/"));
        Assert.Throws<ArgumentException>(() => ArtifactRepoConnector.ValidateAndNormaliseEndpoint("https://user:pass@artifacts.agency.gov.au/"));

        // 3. Live Artifactory stub (skips .jar binaries, reads .env via Range)
        var artHandler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.EndsWith("/api/system/ping", StringComparison.Ordinal)) return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("OK") };
            if (uri.EndsWith("/api/repositories", StringComparison.Ordinal)) return JsonOk("""[{"key":"raw-local","type":"LOCAL"},{"key":"raw-remote","type":"REMOTE"}]""");
            if (uri.Contains("/api/storage/raw-local?list&deep=1", StringComparison.Ordinal)) return JsonOk("""{"files":[{"uri":"/app.jar","size":50000,"folder":false},{"uri":"/deploy.env","size":40,"folder":false}]}""");
            if (uri.EndsWith("/raw-local/deploy.env", StringComparison.Ordinal)) return new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new StringContent("TFN=123 456 782") };
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var artCtx = new ConnectorContext(MakeSource("art-live", ConnectorTypes.ArtifactRepo, new SourceSettings(Mode: "live", EndpointUrl: "https://art.sovereign.gov.au/")), HttpHandler: artHandler);
        Assert.True((await connector.TestConnectionAsync(artCtx)).Ok);
        var artInv = await connector.DiscoverAsync(artCtx);
        var envAsset = Assert.Single(artInv.Assets); // app.jar skipped!
        Assert.Equal("deploy.env", envAsset.Name);
        Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(artCtx, envAsset, 512)), StringComparison.Ordinal);

        // 4. Live Nexus 3 stub, which names another server as the place to download from
        var nexHandler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.EndsWith("/service/rest/v1/status", StringComparison.Ordinal)) return new HttpResponseMessage(HttpStatusCode.OK);
            if (uri.EndsWith("/service/rest/v1/repositories", StringComparison.Ordinal)) return JsonOk("""[{"name":"raw-hosted","type":"hosted"}]""");
            if (uri.Contains("/service/rest/v1/assets?repository=raw-hosted", StringComparison.Ordinal))
            {
                return JsonOk("""{"items":[{"path":"good.env","downloadUrl":"https://nexus.sovereign.gov.au/repository/raw-hosted/good.env","fileSize":24},{"path":"evil.env","downloadUrl":"http://169.254.169.254/latest","fileSize":24}]}""");
            }

            if (uri.EndsWith("/repository/raw-hosted/good.env", StringComparison.Ordinal)) return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("TFN=865 414 088") };
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var nexCtx = new ConnectorContext(MakeSource("nex-live", ConnectorTypes.ArtifactRepo, new SourceSettings(Mode: "live", EndpointUrl: "https://nexus.sovereign.gov.au/", Branch: "nexus")), HttpHandler: nexHandler);
        Assert.True((await connector.TestConnectionAsync(nexCtx)).Ok);
        var nexInv = await connector.DiscoverAsync(nexCtx);
        Assert.All(nexInv.Assets, static a => Assert.StartsWith("https://nexus.sovereign.gov.au/repository/raw-hosted/", a.CanonicalUri, StringComparison.Ordinal)); // The server's own link is not used.
        var nexAsset = nexInv.Assets.Single(static a => a.Name == "good.env");
        Assert.Contains("865 414 088", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(nexCtx, nexAsset, 512)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConsulKvConnector_SupportsFixtureLiveRecursiveKvBase64DecodingAndAclChecks()
    {
        var connector = new ConsulKvConnector();

        // 1. Deterministic sovereign fixture + engine scan + Consul ACL / Vault playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Consul KV Fixture",
                ConnectorTypes.ConsulKv,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            var payrollAsset = scan.Assets.Single(a => a.Name == "services_payroll.env");
            Assert.Single(payrollAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated!
            Assert.Contains(scan.Findings, f => f.AssetName == "services_payroll.env" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));
            Assert.Contains(scan.Findings, f => f.AssetName == "services_citizen-portal.env" && f.DataClasses.Contains(ClassifierRuleIds.SecretSaasApiToken));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "services_payroll.env").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => ConsulKvConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:8500/"));
        Assert.Throws<ArgumentException>(() => ConsulKvConnector.ValidateAndNormaliseEndpoint("https://tok:secret@consul.agency.gov.au:8500/"));

        // 3. Live read-only Consul HTTP API v1 stub (unauthenticated warning + Base64 KV decoding + folder skip)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.EndsWith("/v1/status/leader", StringComparison.Ordinal)) return JsonOk("\"10.0.1.5:8300\"");
            if (uri.EndsWith("/v1/kv/?keys=true", StringComparison.Ordinal)) return JsonOk("""["services/payroll/","services/payroll/order_id","services/payroll/employee_tfn"]""");
            if (uri.EndsWith("/v1/kv/services/payroll/order_id", StringComparison.Ordinal)) return JsonOk("[{}]");
            if (uri.EndsWith("/v1/kv/services/payroll/?recurse=true", StringComparison.Ordinal))
            {
                var tfnB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("123 456 782"));
                var ordB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("865 414 088"));
                return JsonOk($$"""
                    [
                      {"Key":"services/payroll/","Value":null},
                      {"Key":"services/payroll/order_id","Value":"{{ordB64}}"},
                      {"Key":"services/payroll/employee_tfn","Value":"{{tfnB64}}"}
                    ]
                    """);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveCtx = new ConnectorContext(MakeSource("consul-live", ConnectorTypes.ConsulKv, new SourceSettings(Mode: "live", EndpointUrl: "https://consul.sovereign.gov.au:8500/")), HttpHandler: handler);
        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.Contains("without signing in", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        var nsAsset = Assert.Single(inv.Assets);
        Assert.Equal("services_payroll.env", nsAsset.Name);
        Assert.Contains(nsAsset.Grants, g => g.Anonymous);

        var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, nsAsset, 4096));
        Assert.Contains("employee_tfn=123 456 782", sample, StringComparison.Ordinal);
        Assert.Contains("order_id=865 414 088", sample, StringComparison.Ordinal);
    }

    [Fact]
    public async Task M365TeamsMailConnector_SupportsFixtureLiveGraphTeamsChannelsExchangeXProtectiveMarkingAndExternalShare()
    {
        var connector = new M365TeamsMailConnector();

        // 1. Deterministic sovereign AU fixture + engine scan + Exchange/Teams playbooks
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign M365 Teams & Exchange Fixture",
                ConnectorTypes.M365TeamsMail,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // SecOps private channel is clean!

            Assert.Contains(scan.Findings, f => f.AssetName == "General.md" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.AuTfn));
            var mailFinding = scan.Findings.Single(f => f.AssetName == "FW-FY26-Citizen-Reimbursement-Run.eml");
            Assert.Contains("external-share", mailFinding.Exposures);
            Assert.Equal(PspfLevels.Protected, mailFinding.PspfLevel);
            Assert.Contains(ClassifierRuleIds.AuMedicare, mailFinding.DataClasses);

            var playbook = engine.GetRemediationPlaybook(mailFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. Sovereign cloud & SSRF guard checks
        Assert.Equal("https://graph.microsoft.us", M365TeamsMailConnector.ResolveGraphBase(new SourceSettings(Cloud: "GCC_HIGH")));
        Assert.Throws<ArgumentException>(() => M365TeamsMailConnector.ResolveGraphBase(new SourceSettings(EndpointUrl: "https://169.254.169.254/")));

        // 3. Live read-only Graph v1.0 stub (Teams public channel + Exchange external email with X-Protective-Marking)
        var tokEnv = "RIFFLE_TEST_M365TM_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "graph-readonly-bearer");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("graph-readonly-bearer", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.Contains("/v1.0/organization", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"id":"org-1","displayName":"Commonwealth Demo Agency"}]}""");
                }

                if (uri.Contains("/v1.0/teams?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"id":"team-1","displayName":"Agency Wide","visibility":"public"}]}""");
                }

                if (uri.Contains("/v1.0/teams/team-1/channels?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"id":"ch-1","displayName":"General","membershipType":"standard"}]}""");
                }

                if (uri.Contains("/v1.0/teams/team-1/channels/ch-1/messages?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"messageType":"message","createdDateTime":"2026-12-25T02:00:00Z","from":{"user":{"displayName":"Alice"}},"body":{"content":"<p>TFN: 123 456 782</p>"}}]}""");
                }

                if (uri.Contains("/v1.0/users/payroll%40agency.gov.au/messages?", StringComparison.Ordinal))
                {
                    return JsonOk(
                        """
                        {
                          "value": [
                            {
                              "id": "msg-99",
                              "subject": "Claimant Export",
                              "receivedDateTime": "2026-12-25T03:00:00Z",
                              "toRecipients": [{ "emailAddress": { "address": "contractor@outside.com.au" } }],
                              "internetMessageHeaders": [{ "name": "X-Protective-Marking", "value": "VER=2018.4, NS=gov.au, SEC=PROTECTED" }]
                            }
                          ]
                        }
                        """);
                }

                if (uri.Contains("/v1.0/users/payroll%40agency.gov.au/messages/msg-99?", StringComparison.Ordinal))
                {
                    return JsonOk(
                        """
                        {
                          "subject": "Claimant Export",
                          "receivedDateTime": "2026-12-25T03:00:00Z",
                          "from": { "emailAddress": { "address": "payroll@agency.gov.au" } },
                          "toRecipients": [{ "emailAddress": { "address": "contractor@outside.com.au" } }],
                          "internetMessageHeaders": [{ "name": "X-Protective-Marking", "value": "VER=2018.4, NS=gov.au, SEC=PROTECTED" }],
                          "body": { "content": "<div>Medicare Number 2123 45670 1</div>" }
                        }
                        """);
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveSrc = MakeSource("m365tm-live", ConnectorTypes.M365TeamsMail, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://graph.sovereign.gov.au",
                DelegatedTokenEnvVar: tokEnv,
                IncludeSites: ["payroll@agency.gov.au", "Agency Wide"]));
            var liveCtx = new ConnectorContext(liveSrc, HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Assets.Count);

            var teamsAsset = inv.Assets.Single(a => a.Name == "General.md");
            var teamsSample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, teamsAsset, 2048));
            Assert.Contains("TFN: 123 456 782", teamsSample, StringComparison.Ordinal);

            var mailAsset = inv.Assets.Single(a => a.Name == "Claimant-Export.eml");
            Assert.Equal(PspfLevels.Protected, mailAsset.DeclaredLabel);
            Assert.Contains(mailAsset.Grants, g => g.External && g.Mechanism == "external-email-recipient");
            var mailSample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, mailAsset, 2048));
            Assert.Contains("X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED", mailSample, StringComparison.Ordinal);
            Assert.Contains("Medicare Number 2123 45670 1", mailSample, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task KubernetesClusterConnector_SupportsFixtureLiveConfigMapInspectionSystemNamespaceSkipAndAnonymousCheck()
    {
        var connector = new KubernetesClusterConnector();

        // 1. Deterministic sovereign AKS/EKS fixture + row isolation + kubectl/ESO playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Kubernetes Cluster Fixture",
                ConnectorTypes.K8sCluster,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // prometheus-scrape.env is clean!

            var payrollAsset = scan.Assets.Single(a => a.Name == "payroll-worker-config.env");
            Assert.Single(payrollAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated!
            Assert.Contains(scan.Findings, f => f.AssetName == "payroll-worker-config.env" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.SecretAwsAccessKey));
            Assert.Contains(scan.Findings, f => f.AssetName == "citizen-portal-env.env" && f.Exposures.Contains("anonymous-link") && f.DataClasses.Contains(ClassifierRuleIds.AuMedicare));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == "citizen-portal-env.env").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => KubernetesClusterConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:6443/"));
        Assert.Throws<ArgumentException>(() => KubernetesClusterConnector.ValidateAndNormaliseEndpoint("https://admin:pw@k8s.sovereign.gov.au:6443/"));

        // 3. Live read-only Kubernetes API v1 stub (skips kube-root-ca.crt, detects anonymous exposure)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;

            if (uri.EndsWith("/api/v1/namespaces?limit=1", StringComparison.Ordinal))
            {
                return JsonOk("""{"items":[{"metadata":{"name":"default"}}]}""");
            }

            if (uri.EndsWith("/api/v1/namespaces?limit=500", StringComparison.Ordinal))
            {
                return JsonOk("""{"items":[{"metadata":{"name":"kube-system"}},{"metadata":{"name":"default"}}]}""");
            }

            if (uri.Contains("/api/v1/namespaces/default/configmaps?limit=", StringComparison.Ordinal))
            {
                return JsonOk(
                    """
                    {
                      "items": [
                        { "metadata": { "name": "kube-root-ca.crt" }, "data": { "ca.crt": "cert" } },
                        {
                          "metadata": { "name": "app-settings", "creationTimestamp": "2026-12-25T05:00:00Z" },
                          "data": { "ORDER_ID": "865 414 088", "CITIZEN_TFN": "123 456 782" }
                        }
                      ]
                    }
                    """);
            }

            if (uri.EndsWith("/api/v1/namespaces/default/configmaps/app-settings", StringComparison.Ordinal))
            {
                return JsonOk(
                    """
                    {
                      "metadata": { "name": "app-settings" },
                      "data": { "ORDER_ID": "865 414 088", "CITIZEN_TFN": "123 456 782" }
                    }
                    """);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveCtx = new ConnectorContext(MakeSource("k8s-live", ConnectorTypes.K8sCluster, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://k8s.sovereign.gov.au:6443/")), HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.Contains("without signing in", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        var cmAsset = Assert.Single(inv.Assets); // kube-root-ca.crt is a public certificate.
        Assert.Equal("app-settings.env", cmAsset.Name);
        Assert.Contains(cmAsset.Grants, g => g.Anonymous);

        var sample = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, cmAsset, 2048));
        Assert.Contains("CITIZEN_TFN=123 456 782", sample, StringComparison.Ordinal);
        Assert.Contains("ORDER_ID=865 414 088", sample, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ServiceNowItsmConnector_SupportsFixtureLiveTableApiPublicKbAndSecOpsAssignmentIsolation()
    {
        var connector = new ServiceNowItsmConnector();

        // 1. Deterministic sovereign AU fixture + engine scan + ServiceNow playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign ServiceNow ITSM Fixture",
                ConnectorTypes.ServiceNowItsm,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // SecOps INC0094899 is clean!

            var kbFinding = scan.Findings.Single(f => f.AssetName == "KB0014201.md");
            Assert.Contains("anonymous-link", kbFinding.Exposures);
            Assert.Contains(ClassifierRuleIds.AuTfn, kbFinding.DataClasses);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, kbFinding.DataClasses);

            Assert.Contains(scan.Findings, f => f.AssetName == "INC0094812.md" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.AuMedicare));

            var playbook = engine.GetRemediationPlaybook(kbFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => ServiceNowItsmConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/api/now/table/incident"));
        Assert.Throws<ArgumentException>(() => ServiceNowItsmConnector.ValidateAndNormaliseEndpoint("https://admin:pw@agency.service-now.com"));

        // 3. Live read-only Table API stub (KB public article + restricted SecOps incident)
        var tokEnv = "RIFFLE_TEST_SNOW_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "snow-oauth-readonly");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("snow-oauth-readonly", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.Contains("/api/now/table/incident?sysparm_limit=1", StringComparison.Ordinal))
                {
                    return JsonOk("""{"result":[{"number":"INC0001"}]}""");
                }

                if (uri.Contains("sys_security_acl_role?", StringComparison.Ordinal)) return JsonOk(uri.Contains("sysparm_offset", StringComparison.Ordinal) ? """{"result":[]}""" : """{"result":[{"sys_user_role":{"display_value":"itil"}}]}""");
                if (uri.Contains("sysparm_offset", StringComparison.Ordinal)) return JsonOk("""{"result":[]}""");
                if (uri.Contains("/api/now/table/kb_knowledge?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"result":[{"sys_id":"kb1","number":"KB001","short_description":"FAQ","workflow_state":"published","can_read_user_criteria":""}]}""");
                }

                if (uri.Contains("/api/now/table/kb_knowledge/kb1?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"result":{"sys_id":"kb1","number":"KB001","short_description":"FAQ","text":"<p>TFN: 123 456 782</p>"}}""");
                }

                if (uri.Contains("/api/now/table/incident?sysparm_query", StringComparison.Ordinal))
                {
                    return JsonOk("""{"result":[{"sys_id":"inc1","number":"INC001","short_description":"Alert","assignment_group":{"display_value":"SecOps-Cleared"}}]}""");
                }

                if (uri.Contains("/api/now/table/incident/inc1?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"result":{"sys_id":"inc1","number":"INC001","short_description":"Alert","work_notes":"Medicare: 2123 45670 1"}}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("snow-live", ConnectorTypes.ServiceNowItsm, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://agency-au.service-now.com/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Assets.Count);

            var kbAsset = inv.Assets.Single(a => a.Name == "KB001.md");
            Assert.Equal("Everyone who can sign in to ServiceNow", Assert.Single(kbAsset.Grants).PrincipalName);
            Assert.Contains("TFN: 123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, kbAsset, 2048)), StringComparison.Ordinal);

            var incAsset = inv.Assets.Single(a => a.Name == "INC001.md");
            Assert.Equal("People with the role itil", Assert.Single(incAsset.Grants).PrincipalName);
            Assert.Contains("Medicare: 2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, incAsset, 2048)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task GiteaRepoConnector_SupportsFixtureLiveRestV1TreesIssuesAndVisibilityMapping()
    {
        var connector = new GiteaRepoConnector();

        // 1. Deterministic sovereign enclave fixture + row isolation + Gitea/Forgejo playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Gitea / Forgejo Fixture",
                ConnectorTypes.GiteaRepo,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Equal(3, scan.Scan.SensitiveAssetsFound); // secops/hardened-baselines README.md is clean!

            var envAsset = scan.Assets.Single(a => a.Name == ".env.local");
            Assert.Single(envAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated!
            Assert.Contains(scan.Findings, f => f.AssetName == ".env.local" && f.Exposures.Contains("anonymous-link"));
            Assert.Contains(scan.Findings, f => f.AssetName == "issue-14.md" && f.DataClasses.Contains(ClassifierRuleIds.AuDva));
            Assert.Contains(scan.Findings, f => f.AssetName == "deploy.tfvars" && f.Exposures.Contains("overly-broad-group"));

            var playbook = engine.GetRemediationPlaybook(scan.Findings.First(f => f.AssetName == ".env.local").Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => GiteaRepoConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/api/v1/version"));
        Assert.Throws<ArgumentException>(() => GiteaRepoConnector.ValidateAndNormaliseEndpoint("https://user:pass@git.enclave.gov.au/"));

        // 3. Live read-only REST API v1 stub (version + repos/search + git/trees + raw + issues)
        var tokEnv = "RIFFLE_TEST_GITEA_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "gitea-readonly-token");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                if (SignedOut(req)) return JsonOk("{}");
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("token", req.Headers.Authorization?.Scheme);
                Assert.Equal("gitea-readonly-token", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/api/v1/version", StringComparison.Ordinal))
                {
                    return JsonOk("""{"version":"1.22.4-forgejo"}""");
                }

                if (uri.Contains("/api/v1/repos/search", StringComparison.Ordinal))
                {
                    return JsonOk("""{"data":[{"full_name":"enclave/app","private":false,"internal":false,"default_branch":"main","html_url":"https://git.enclave.gov.au/enclave/app"}]}""");
                }

                if (uri.Contains("/api/v1/repos/enclave/app/git/trees/main", StringComparison.Ordinal))
                {
                    return JsonOk("""{"tree":[{"path":"config/prod.env","type":"blob","size":32},{"path":"img/logo.png","type":"blob","size":128}]}""");
                }

                if (uri.Contains("/api/v1/repos/enclave/app/raw/config/prod.env", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("TFN=123 456 782", Encoding.UTF8, "text/plain") };
                }

                if (uri.Contains("/api/v1/repos/enclave/app/issues?", StringComparison.Ordinal))
                {
                    return JsonOk("""[{"number":7,"title":"Bug","body":"Medicare 2123 45670 1"}]""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("gitea-live", ConnectorTypes.GiteaRepo, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://git.enclave.gov.au/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Assets.Count); // prod.env (logo.png skipped) + issue-7.md

            var prodEnv = inv.Assets.Single(a => a.Name == "prod.env");
            Assert.Contains(prodEnv.Grants, g => g.Anonymous);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, prodEnv, 1024)), StringComparison.Ordinal);

            var issueAsset = inv.Assets.Single(a => a.Name == "issue-7.md");
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, issueAsset, 1024)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task SchemaRegistryConnector_SupportsFixtureLiveSubjectsAvroProtobufAndUnauthenticatedFlagging()
    {
        var connector = new SchemaRegistryConnector();

        // 1. Deterministic sovereign Redpanda/Kafka fixture + row isolation + RBAC playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Schema Registry Fixture",
                ConnectorTypes.SchemaRegistry,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // platform-heartbeat-value is clean!

            var payrollAsset = scan.Assets.Single(a => a.Name == "citizen-payroll-value.json");
            Assert.Single(payrollAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // order_id isolated cleanly!
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, payrollAsset.Classification.UniqueRuleIds);

            var payrollFinding = scan.Findings.Single(f => f.AssetName == "citizen-payroll-value.json");
            Assert.Contains("anonymous-link", payrollFinding.Exposures);

            var playbook = engine.GetRemediationPlaybook(payrollFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => SchemaRegistryConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:8081/"));
        Assert.Throws<ArgumentException>(() => SchemaRegistryConnector.ValidateAndNormaliseEndpoint("https://user:pw@schema.agency.gov.au:8081/"));

        // 3. Live read-only Schema Registry stub (unauthenticated warning + Avro & Protobuf subjects)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.EndsWith("/config", StringComparison.Ordinal)) return JsonOk("""{"compatibilityLevel":"BACKWARD"}""");
            if (uri.EndsWith("/subjects", StringComparison.Ordinal)) return JsonOk("""["payroll-value","events-proto"]""");
            if (uri.EndsWith("/subjects/payroll-value/versions/latest", StringComparison.Ordinal))
            {
                return JsonOk("""{"subject":"payroll-value","version":1,"id":1,"schemaType":"AVRO","schema":"{\"type\":\"record\",\"doc\":\"TFN 123 456 782\"}"}""");
            }

            if (uri.EndsWith("/subjects/events-proto/versions/latest", StringComparison.Ordinal))
            {
                return JsonOk("""{"subject":"events-proto","version":1,"id":2,"schemaType":"PROTOBUF","schema":"syntax = \"proto3\"; // Medicare 2123 45670 1"}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveCtx = new ConnectorContext(MakeSource("sr-live", ConnectorTypes.SchemaRegistry, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://schema.sovereign.gov.au:8081/")), HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.Contains("without signing in", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        Assert.Equal(2, inv.Assets.Count);

        var avroAsset = inv.Assets.Single(a => a.Name == "payroll-value.json");
        Assert.Contains(inv.Repositories[0].Grants, g => g.Anonymous);
        Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, avroAsset, 2048)), StringComparison.Ordinal);

        var protoAsset = inv.Assets.Single(a => a.Name == "events-proto.txt");
        Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, protoAsset, 2048)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task SlackWorkspaceConnector_SupportsFixtureLiveWebApiSlackConnectExternalFlaggingAndJoinFiltering()
    {
        var connector = new SlackWorkspaceConnector();

        // 1. Deterministic sovereign AU fixture + Slack Connect external-share + playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Slack Enterprise Fixture",
                ConnectorTypes.SlackWorkspace,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // secops-private is clean!

            var extFinding = scan.Findings.Single(f => f.AssetName == "vendor-payroll-connect.md");
            Assert.Contains("external-share", extFinding.Exposures);
            Assert.Contains(ClassifierRuleIds.AuTfn, extFinding.DataClasses);
            Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, extFinding.DataClasses);

            Assert.Contains(scan.Findings, f => f.AssetName == "ops-support.md" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.AuMedicare));

            var playbook = engine.GetRemediationPlaybook(extFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF guard on custom endpoint override
        Assert.Throws<ArgumentException>(() => SlackWorkspaceConnector.ResolveApiBase(new SourceSettings(EndpointUrl: "https://169.254.169.254/")));

        // 3. Live read-only Slack Web API stub (auth.test + conversations.list + conversations.history + join event filter)
        var tokEnv = "RIFFLE_TEST_SLACK_BOT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "xoxb" + "-synthetic-test-token");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("xoxb" + "-synthetic-test-token", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/api/auth.test", StringComparison.Ordinal))
                {
                    return JsonOk("""{"ok":true,"team":"Agency AU","user":"riffle-bot"}""");
                }

                if (uri.Contains("/api/conversations.list?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"ok":true,"channels":[{"id":"C100","name":"ext-vendor","is_private":false,"is_ext_shared":true}]}""");
                }

                if (uri.Contains("/api/conversations.history?channel=C100", StringComparison.Ordinal))
                {
                    return JsonOk("""{"ok":true,"messages":[{"subtype":"channel_join","user":"U1","text":"joined"},{"user":"U2","ts":"1766620800.1","text":"Citizen TFN 123 456 782"}]}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("slack-live", ConnectorTypes.SlackWorkspace, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://slack-proxy.sovereign.gov.au/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            var chAsset = Assert.Single(inv.Assets);
            Assert.Equal("ext-vendor.md", chAsset.Name);
            Assert.Contains(chAsset.Grants, g => g.External && g.Mechanism == "slack-connect-external");

            var transcript = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, chAsset, 2048));
            Assert.Contains("Citizen TFN 123 456 782", transcript, StringComparison.Ordinal);
            Assert.DoesNotContain("joined", transcript, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task AzureDevOpsConnector_SupportsFixtureLiveRest71GitAndWikiDiscoveryAndPatBasicAuth()
    {
        var connector = new AzureDevOpsConnector();

        // 1. Deterministic sovereign AU Gov fixture + engine scan + JSON isolation + az devops playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Azure DevOps Fixture",
                ConnectorTypes.AzureDevOps,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Equal(3, scan.Scan.SensitiveAssetsFound); // SecOps README.md is clean!

            var appSettings = scan.Assets.Single(a => a.Name == "appsettings.Production.json");
            Assert.Single(appSettings.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // OrderId isolated!
            Assert.Contains(ClassifierRuleIds.SecretAzureCredential, appSettings.Classification.UniqueRuleIds);
            Assert.Equal(PspfLevels.Protected, appSettings.Classification.Pspf.HighestLevel);

            var wikiFinding = scan.Findings.Single(f => f.AssetName == "Onboarding-Runbook.md");
            Assert.Contains("anonymous-link", wikiFinding.Exposures);
            Assert.Contains(ClassifierRuleIds.AuMedicare, wikiFinding.DataClasses);
            Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, wikiFinding.DataClasses);

            Assert.Contains(scan.Findings, f => f.AssetName == "azure-pipelines.yml" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));

            var playbook = engine.GetRemediationPlaybook(wikiFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => AzureDevOpsConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/DefaultCollection"));
        Assert.Throws<ArgumentException>(() => AzureDevOpsConnector.ValidateAndNormaliseEndpoint("https://user:pat@devops.agency.gov.au/DefaultCollection"));

        // 3. Live read-only REST API 7.1 stub (Basic :{PAT} auth + projects + git repos + items + recursive wiki pages)
        var patEnv = "RIFFLE_TEST_ADO_PAT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(patEnv, "synthetic-ado-pat-readonly");
        try
        {
            var expectedBasic = Convert.ToBase64String(Encoding.UTF8.GetBytes(":synthetic-ado-pat-readonly"));
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                if (SignedOut(req)) return JsonOk("{}");
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Basic", req.Headers.Authorization?.Scheme);
                Assert.Equal(expectedBasic, req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.Contains("skip=1", StringComparison.Ordinal)) return JsonOk("""{"value":[]}""");
                if (uri.Contains("_apis/projects?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"count":1,"value":[{"id":"p1","name":"CitizenPortal","visibility":"public"}]}""");
                }

                if (uri.Contains("/CitizenPortal/_apis/git/repositories?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"id":"r1","name":"portal-api","defaultBranch":"refs/heads/main","webUrl":"https://devops.sovereign.gov.au/DefaultCollection/CitizenPortal/_git/portal-api"}]}""");
                }

                if (uri.Contains("/repositories/r1/items?recursionLevel=Full", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"path":"/","isFolder":true,"gitObjectType":"tree"},{"path":"/config.env","isFolder":false,"gitObjectType":"blob"},{"path":"/logo.png","isFolder":false,"gitObjectType":"blob"}]}""");
                }

                if (uri.Contains("/repositories/r1/items?path=%2Fconfig.env", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("EMPLOYEE_TFN=123 456 782", Encoding.UTF8, "text/plain") };
                }

                if (uri.Contains("/CitizenPortal/_apis/wiki/wikis?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"value":[{"id":"w1","name":"Portal.wiki"}]}""");
                }

                if (uri.Contains("/wikis/w1/pages?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"path":"/","content":"","subPages":[{"path":"/Ops-Guide","content":"Medicare 2123 45670 1"}]}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("ado-live", ConnectorTypes.AzureDevOps, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://devops.sovereign.gov.au/DefaultCollection/",
                DelegatedTokenEnvVar: patEnv)), HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);
            Assert.Contains("(PAT)", testRes.Identity, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(2, inv.Repositories.Count); // git repo + wiki
            Assert.All(inv.Repositories, r => Assert.True(r.PublicAccessEnabled));
            Assert.Equal(2, inv.Assets.Count); // config.env (logo.png skipped) + Ops-Guide.md

            var envAsset = inv.Assets.Single(a => a.Name == "config.env");
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, envAsset, 2048)), StringComparison.Ordinal);

            var wikiAsset = inv.Assets.Single(a => a.Name == "Ops-Guide.md");
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, wikiAsset, 2048)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(patEnv, null);
        }
    }

    [Fact]
    public async Task AirflowVarsConnector_SupportsFixtureLiveRestV1EnvRowIsolationAndUnauthFlagging()
    {
        var connector = new AirflowVarsConnector();

        // 1. Deterministic sovereign AU fixture + .env row isolation + Secrets Backend playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Apache Airflow Fixture",
                ConnectorTypes.AirflowVars,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // secops-dag-catalogue.md is clean!

            var varsAsset = scan.Assets.Single(a => a.Name == "airflow-variables.env");
            Assert.Single(varsAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated!
            Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, varsAsset.Classification.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, varsAsset.Classification.UniqueRuleIds);

            var varsFinding = scan.Findings.Single(f => f.AssetName == "airflow-variables.env");
            Assert.Contains("anonymous-link", varsFinding.Exposures);

            Assert.Contains(scan.Findings, f => f.AssetName == "connections-extra.json" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.SecretDbConnectionString));

            var playbook = engine.GetRemediationPlaybook(varsFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => AirflowVarsConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:8080"));
        Assert.Throws<ArgumentException>(() => AirflowVarsConnector.ValidateAndNormaliseEndpoint("https://admin:pw@airflow.agency.gov.au"));

        // 3. Live read-only REST v1 stub (unauthenticated flagging + Basic auth verification)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;

            if (uri.EndsWith("/api/v1/health", StringComparison.Ordinal))
            {
                return JsonOk("""{"metadatabase":{"status":"healthy"},"scheduler":{"status":"healthy"}}""");
            }

            if (uri.Contains("/api/v1/variables?", StringComparison.Ordinal))
            {
                return JsonOk("""{"variables":[{"key":"ORDER_ID","value":"865 414 088"},{"key":"EMPLOYEE_TFN","value":"123 456 782"}]}""");
            }

            if (uri.Contains("/api/v1/connections?", StringComparison.Ordinal))
            {
                return JsonOk("""{"connections":[{"connection_id":"pg_main","conn_type":"postgres","host":"db.internal","port":null}]}""");
            }

            if (uri.EndsWith("/api/v1/connections/pg_main", StringComparison.Ordinal))
            {
                return JsonOk("""{"connection_id":"pg_main","conn_type":"postgres","extra":"{\"note\":\"Medicare 2123 45670 1\"}"}""");
            }

            if (uri.EndsWith("/api/v1/dagSources/tok", StringComparison.Ordinal))
            {
                return JsonOk("""{"content":"BSB = '062-000'"}""");
            }

            if (uri.Contains("/api/v1/dags?", StringComparison.Ordinal))
            {
                return JsonOk("""{"dags":[{"dag_id":"daily_etl","file_token":"tok"}]}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveCtx = new ConnectorContext(MakeSource("airflow-live", ConnectorTypes.AirflowVars, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://airflow.sovereign.gov.au:8080/")), HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        Assert.Single(inv.Repositories);
        Assert.True(inv.Repositories[0].PublicAccessEnabled); // Unauthenticated Airflow flagged!
        Assert.Equal(["ORDER_ID.env", "EMPLOYEE_TFN.env", "pg_main.connection.txt", "daily_etl.py"], inv.Assets.Select(static a => a.Name));

        var envAsset = inv.Assets.Single(a => a.Name == "EMPLOYEE_TFN.env");
        var envBody = Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, envAsset, 2048));
        Assert.Contains("EMPLOYEE_TFN=123 456 782", envBody, StringComparison.Ordinal);

        var connAsset = inv.Assets.Single(a => a.Name == "pg_main.connection.txt");
        Assert.Equal("BSB = '062-000'", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, inv.Assets[3], 2048)));
        Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, connAsset, 2048)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task GoogleDriveConnector_SupportsFixtureLiveDriveV3AnyoneDomainExternalAndNativeExports()
    {
        var connector = new GoogleDriveConnector();

        // 1. Deterministic sovereign AU fixture + CSV isolation + GAM playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Google Workspace Shared Drives Fixture",
                ConnectorTypes.GoogleDrive,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Equal(3, scan.Scan.SensitiveAssetsFound); // secops-governance.txt is clean!

            var grantsAsset = scan.Assets.Single(a => a.Name == "grants-applicants-2026.csv");
            Assert.Single(grantsAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated!
            Assert.Contains(ClassifierRuleIds.AuMedicare, grantsAsset.Classification.UniqueRuleIds);

            var grantsFinding = scan.Findings.Single(f => f.AssetName == "grants-applicants-2026.csv");
            Assert.Contains("anonymous-link", grantsFinding.Exposures);

            Assert.Contains(scan.Findings, f => f.AssetName == "Vendor-Audit-Brief.txt" && f.Exposures.Contains("external-share") && f.DataClasses.Contains(ClassifierRuleIds.SecretSaasApiToken));
            Assert.Contains(scan.Findings, f => f.AssetName == "finance-super-batch.csv" && f.Exposures.Contains("tenant-wide-link") && f.DataClasses.Contains(ClassifierRuleIds.AuSuperUsi));

            var playbook = engine.GetRemediationPlaybook(grantsFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF guard on custom endpoint override
        Assert.Throws<ArgumentException>(() => GoogleDriveConnector.ResolveApiBase(new SourceSettings(EndpointUrl: "https://169.254.169.254/")));

        // 3. Live read-only Drive v3 stub (about + drives + files + permissions + native Google Doc export + Range download)
        var tokEnv = "RIFFLE_TEST_GDRIVE_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "ya29" + ".synthetic-drive-readonly");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("ya29" + ".synthetic-drive-readonly", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.Contains("/drive/v3/about?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"user":{"displayName":"Auditor","emailAddress":"auditor@agency.gov.au"}}""");
                }

                if (uri.Contains("/drive/v3/drives?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"drives":[]}""");
                }

                if (uri.Contains("/drive/v3/files?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"files":[{"id":"f1","name":"Brief","mimeType":"application/vnd.google-apps.document","driveId":"drv1","owners":[{"emailAddress":"staff@agency.gov.au"}],"permissions":[{"id":"p1","type":"anyone","role":"reader"}]},{"id":"f2","name":"export.csv","mimeType":"text/csv","size":"64","driveId":"drv1","owners":[{"emailAddress":"staff@agency.gov.au"}],"permissions":[{"id":"p2","type":"user","role":"reader","emailAddress":"vendor@external.example"}]}]}""");
                }

                if (uri.Contains("/drive/v3/files/f1/export?", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("Medicare 2123 45670 1", Encoding.UTF8, "text/plain") };
                }

                if (uri.Contains("/drive/v3/files/f2?alt=media", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("TFN\n123 456 782", Encoding.UTF8, "text/csv") };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("gdrive-live", ConnectorTypes.GoogleDrive, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://drive-proxy.sovereign.gov.au/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Single(inv.Repositories);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Equal(2, inv.Assets.Count);

            var docAsset = inv.Assets.Single(a => a.Name == "Brief.txt");
            Assert.Contains(docAsset.Grants, g => g.Anonymous);
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, docAsset, 2048)), StringComparison.Ordinal);

            var csvAsset = inv.Assets.Single(a => a.Name == "export.csv");
            Assert.Contains(csvAsset.Grants, g => g.External && !g.Anonymous);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, csvAsset, 2048)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task DatabricksWorkspaceConnector_SupportsFixtureLiveRest20NotebooksDbfsBase64AndUnityCatalogPlaybook()
    {
        var connector = new DatabricksWorkspaceConnector();

        // 1. Deterministic sovereign AU fixture + CSV/SQL isolation + Unity Catalog playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Databricks Workspace Fixture",
                ConnectorTypes.DatabricksWs,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Equal(3, scan.Scan.SensitiveAssetsFound); // Platform_Health_Metrics.py is clean!

            var dbfsAsset = scan.Assets.Single(a => a.Name == "citizen_payroll_extract.csv");
            Assert.Single(dbfsAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated!
            Assert.Contains(ClassifierRuleIds.AuMedicare, dbfsAsset.Classification.UniqueRuleIds);

            var dbfsFinding = scan.Findings.Single(f => f.AssetName == "citizen_payroll_extract.csv");
            Assert.Contains("overly-broad-group", dbfsFinding.Exposures);

            Assert.Contains(scan.Findings, f => f.AssetName == "Load_Grants_Warehouse.py" && f.DataClasses.Contains(ClassifierRuleIds.SecretAzureCredential) && f.DataClasses.Contains(ClassifierRuleIds.SecretSaasApiToken));

            var playbook = engine.GetRemediationPlaybook(dbfsFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => DatabricksWorkspaceConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/"));
        Assert.Throws<ArgumentException>(() => DatabricksWorkspaceConnector.ValidateAndNormaliseEndpoint("https://tok:pw@adb.azuredatabricks.net/"));

        // 3. Live read-only REST API 2.0 stub (workspace/list + workspace/export Base64 + dbfs/list + dbfs/read Base64)
        var tokEnv = "RIFFLE_TEST_DBX_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "dapi-synthetic-readonly-token");
        try
        {
            var nbB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("# Databricks notebook\nTFN = '123 456 782'"));
            var dbfsB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("Medicare\n2123 45670 1"));

            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("dapi-synthetic-readonly-token", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.Contains("/api/2.0/workspace/list?path=%2F", StringComparison.Ordinal) && !uri.Contains("Shared", StringComparison.Ordinal))
                {
                    return JsonOk("""{"objects":[{"object_type":"DIRECTORY","path":"/Shared"}]}""");
                }

                if (uri.Contains("/api/2.0/workspace/list?path=%2FShared", StringComparison.Ordinal))
                {
                    return JsonOk("""{"objects":[{"object_type":"NOTEBOOK","path":"/Shared/Ingest","language":"PYTHON"}]}""");
                }

                if (uri.Contains("/api/2.0/workspace/export?path=%2FShared%2FIngest", StringComparison.Ordinal))
                {
                    return JsonOk($"{{\"content\":\"{nbB64}\"}}");
                }

                if (uri.Contains("/api/2.0/dbfs/list?path=%2FFileStore", StringComparison.Ordinal))
                {
                    return JsonOk("""{"files":[{"path":"/FileStore/dump.csv","is_dir":false,"file_size":42},{"path":"/FileStore/data.parquet","is_dir":false,"file_size":9000}]}""");
                }

                if (uri.EndsWith("/api/2.0/dbfs/list?path=%2F", StringComparison.Ordinal))
                {
                    return JsonOk("""{"files":[{"path":"/FileStore","is_dir":true},{"path":"/databricks-datasets","is_dir":true}]}""");
                }

                if (uri.Contains("/api/2.0/dbfs/read?path=%2FFileStore%2Fdump.csv", StringComparison.Ordinal))
                {
                    return JsonOk(uri.Contains("offset=0&", StringComparison.Ordinal) ? $"{{\"bytes_read\":21,\"data\":\"{dbfsB64}\"}}" : """{"bytes_read":0}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("dbx-live", ConnectorTypes.DatabricksWs, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://adb-sovereign.azuredatabricks.net/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            Assert.True((await connector.TestConnectionAsync(liveCtx)).Ok);
            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(["Ingest.py", "data.parquet", "dump.csv"], inv.Assets.Select(static a => a.Name).Order(StringComparer.Ordinal));

            var nbAsset = inv.Assets.Single(a => a.Name == "Ingest.py");
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, nbAsset, 2048)), StringComparison.Ordinal);

            var csvAsset = inv.Assets.Single(a => a.Name == "dump.csv");
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, csvAsset, 2048)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task JenkinsCiConnector_SupportsFixtureLiveRestConfigXmlConsoleTextAndUnauthFlagging()
    {
        var connector = new JenkinsCiConnector();

        // 1. Deterministic sovereign AU fixture + XML CDATA isolation + console query decoding + playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Jenkins Controller Fixture",
                ConnectorTypes.JenkinsCi,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Equal(3, scan.Scan.SensitiveAssetsFound); // secops-sbom-check is clean!

            var cfgAsset = scan.Assets.Single(a => a.Name == "grants-nightly-deploy-config.xml");
            Assert.Single(cfgAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // ORDER_ID isolated!
            Assert.Contains(ClassifierRuleIds.SecretAwsAccessKey, cfgAsset.Classification.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, cfgAsset.Classification.UniqueRuleIds);

            var logAsset = scan.Assets.Single(a => a.Name == "grants-nightly-deploy-build-412.log");
            Assert.Contains(ClassifierRuleIds.AuMedicare, logAsset.Classification.UniqueRuleIds);
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, logAsset.Classification.UniqueRuleIds);
            Assert.DoesNotContain(ClassifierRuleIds.AuTfn, logAsset.Classification.UniqueRuleIds); // order_id isolated!

            var cfgFinding = scan.Findings.Single(f => f.AssetName == "grants-nightly-deploy-config.xml");
            Assert.Contains("anonymous-link", cfgFinding.Exposures);
            Assert.Contains(scan.Findings, f => f.AssetName == "payroll-reconciliation-config.xml" && f.Exposures.Contains("overly-broad-group"));

            var playbook = engine.GetRemediationPlaybook(cfgFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => JenkinsCiConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:8080/"));
        Assert.Throws<ArgumentException>(() => JenkinsCiConnector.ValidateAndNormaliseEndpoint("https://admin:tok@ci.agency.gov.au/"));

        // 3. Live read-only REST stub (unauthenticated controller flagging + config.xml + consoleText)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;

            if (uri.Contains("/api/json?tree=mode", StringComparison.Ordinal))
            {
                var r = JsonOk("""{"mode":"NORMAL","nodeDescription":"Sovereign Jenkins"}""");
                r.Headers.TryAddWithoutValidation("X-Jenkins", "2.492.1");
                return r;
            }

            if (uri.Contains("/api/json?tree=jobs", StringComparison.Ordinal))
            {
                return JsonOk("""{"jobs":[{"name":"deploy-api"}]}""");
            }

            if (uri.Contains("/job/deploy-api/api/json?tree=allBuilds", StringComparison.Ordinal))
            {
                return JsonOk("""{"allBuilds":[{"number":99,"timestamp":1766700000000,"duration":60000}]}""");
            }

            if (uri.EndsWith("/job/deploy-api/config.xml", StringComparison.Ordinal))
            {
                return XmlOk("<project><command>TFN=123 456 782</command></project>");
            }

            if (uri.EndsWith("/job/deploy-api/99/consoleText", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("Medicare 2123 45670 1", Encoding.UTF8, "text/plain") };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveCtx = new ConnectorContext(MakeSource("jenkins-live", ConnectorTypes.JenkinsCi, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://ci.sovereign.gov.au/")), HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        Assert.Single(inv.Repositories);
        Assert.True(inv.Repositories[0].PublicAccessEnabled); // Unauthenticated controller flagged!
        Assert.Equal(2, inv.Assets.Count);

        var liveCfg = inv.Assets.Single(a => a.Name == "deploy-api-config.xml");
        Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, liveCfg, 2048)), StringComparison.Ordinal);

        var liveLog = inv.Assets.Single(a => a.Name == "deploy-api-build-99.log");
        Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, liveLog, 2048)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ZendeskSupportConnector_SupportsFixtureLiveRestV2HelpCenterPublicArticlesTicketsAndRedactionPlaybook()
    {
        var connector = new ZendeskSupportConnector();

        // 1. Deterministic sovereign AU fixture + Help Center anonymous-link + Agent ticket PII + playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Zendesk Support Fixture",
                ConnectorTypes.ZendeskSupport,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // ZD-90425 is clean!

            var kbFinding = scan.Findings.Single(f => f.AssetName == "KB-44102-Disbursement-Guide.md");
            Assert.Contains("anonymous-link", kbFinding.Exposures);
            Assert.Contains(ClassifierRuleIds.AuTfn, kbFinding.DataClasses);
            Assert.Contains(ClassifierRuleIds.SecretSaasApiToken, kbFinding.DataClasses);

            var tktFinding = scan.Findings.Single(f => f.AssetName == "ZD-90418-Medicare-Claim-Escalation.md");
            Assert.Contains("overly-broad-group", tktFinding.Exposures);
            Assert.Contains(ClassifierRuleIds.AuMedicare, tktFinding.DataClasses);
            Assert.Contains(ClassifierRuleIds.AuDriverLicence, tktFinding.DataClasses);
            Assert.Contains(ClassifierRuleIds.AuCrn, tktFinding.DataClasses);

            var playbook = engine.GetRemediationPlaybook(kbFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => ZendeskSupportConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254/"));
        Assert.Throws<ArgumentException>(() => ZendeskSupportConnector.ValidateAndNormaliseEndpoint("https://agent:tok@agency.zendesk.com/"));

        // 3. Live read-only REST v2 stub (Basic email/token:api_token + articles + tickets + comments + privacy tag scoping)
        var tokEnv = "RIFFLE_TEST_ZD_AUTH_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "auditor@agency.gov.au/token:synthetic-zd-token");
        try
        {
            var expectedBasic = Convert.ToBase64String(Encoding.UTF8.GetBytes("auditor@agency.gov.au/token:synthetic-zd-token"));
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                if (SignedOut(req)) return JsonOk("{}");
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Basic", req.Headers.Authorization?.Scheme);
                Assert.Equal(expectedBasic, req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/api/v2/users/me.json", StringComparison.Ordinal))
                {
                    return JsonOk("""{"user":{"email":"auditor@agency.gov.au"}}""");
                }

                if (uri.Contains("/api/v2/help_center/articles.json", StringComparison.Ordinal))
                {
                    return JsonOk("""{"articles":[{"id":101,"title":"FAQ","body":"<p>TFN 123 456 782</p>","draft":false,"user_segment_id":null,"html_url":"https://support.sovereign.gov.au/hc/101"}]}""");
                }

                if (uri.Contains("/api/v2/incremental/tickets/cursor.json", StringComparison.Ordinal))
                {
                    return JsonOk("""{"end_of_stream":true,"tickets":[{"id":501,"subject":"Claim","description":"Initial request","tags":["billing"]},{"id":502,"subject":"Privacy","description":"Internal","tags":["privacy"]}]}""");
                }

                if (uri.Contains("/api/v2/tickets/501/comments.json", StringComparison.Ordinal))
                {
                    return JsonOk("""{"comments":[{"plain_body":"Medicare 2123 45670 1"}]}""");
                }

                if (uri.Contains("/api/v2/tickets/502/comments.json", StringComparison.Ordinal))
                {
                    return JsonOk("""{"comments":[]}""");
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("zd-live", ConnectorTypes.ZendeskSupport, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://support.sovereign.gov.au/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Equal(3, inv.Assets.Count);

            var kbAsset = inv.Assets.Single(a => a.Name == "KB-101.md");
            Assert.Contains(kbAsset.Grants, g => g.Anonymous);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, kbAsset, 2048)), StringComparison.Ordinal);

            var tkt501 = inv.Assets.Single(a => a.Name == "ZD-501.md");
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, tkt501, 2048)), StringComparison.Ordinal);

            Assert.Contains(inv.Assets, static a => a.Name == "ZD-502.md");
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    [Fact]
    public async Task GrafanaDashboardsConnector_SupportsFixtureLiveRestDashboardsAlertRulesAndAnonymousFlagging()
    {
        var connector = new GrafanaDashboardsConnector();

        // 1. Deterministic sovereign AU fixture + JSON orderId isolation + Grafana playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Grafana Fixture",
                ConnectorTypes.GrafanaDashboards,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(3, scan.Assets.Count);
            Assert.Equal(2, scan.Scan.SensitiveAssetsFound); // secops-uptime.json is clean!

            var dashAsset = scan.Assets.Single(a => a.Name == "grants-live-ops.json");
            Assert.Single(dashAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // orderId isolated!
            Assert.Contains(ClassifierRuleIds.SecretDbConnectionString, dashAsset.Classification.UniqueRuleIds);

            var dashFinding = scan.Findings.Single(f => f.AssetName == "grants-live-ops.json");
            Assert.Contains("anonymous-link", dashFinding.Exposures);

            Assert.Contains(scan.Findings, f => f.AssetName == "alert-rules.json" && f.Exposures.Contains("overly-broad-group") && f.DataClasses.Contains(ClassifierRuleIds.SecretSaasApiToken));

            var playbook = engine.GetRemediationPlaybook(dashFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF & embedded credentials guard
        Assert.Throws<ArgumentException>(() => GrafanaDashboardsConnector.ValidateAndNormaliseEndpoint("https://169.254.169.254:3000/"));
        Assert.Throws<ArgumentException>(() => GrafanaDashboardsConnector.ValidateAndNormaliseEndpoint("https://admin:pw@grafana.agency.gov.au/"));

        // 3. Live read-only GET stub (unauthenticated flagging + search + dashboard uid + alert rules)
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            var uri = req.RequestUri!.AbsoluteUri;

            if (uri.EndsWith("/api/health", StringComparison.Ordinal))
            {
                return JsonOk("""{"database":"ok","version":"11.4.0"}""");
            }

            if (uri.Contains("/api/search?type=dash-db", StringComparison.Ordinal))
            {
                return JsonOk("""[{"uid":"d1","title":"Grants","folderTitle":"General","url":"/d/d1/grants"}]""");
            }

            if (uri.EndsWith("/api/dashboards/uid/d1", StringComparison.Ordinal))
            {
                return JsonOk("""{"dashboard":{"uid":"d1","note":"TFN 123 456 782"}}""");
            }

            if (uri.EndsWith("/api/v1/provisioning/alert-rules", StringComparison.Ordinal))
            {
                return JsonOk("""[{"uid":"a1","title":"Alert","note":"Medicare 2123 45670 1"}]""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var liveCtx = new ConnectorContext(MakeSource("graf-live", ConnectorTypes.GrafanaDashboards, new SourceSettings(
            Mode: "live",
            EndpointUrl: "https://grafana.sovereign.gov.au/")), HttpHandler: handler);

        var testRes = await connector.TestConnectionAsync(liveCtx);
        Assert.True(testRes.Ok);
        Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

        var inv = await connector.DiscoverAsync(liveCtx);
        Assert.Single(inv.Repositories);
        Assert.True(inv.Repositories[0].PublicAccessEnabled); // Unauthenticated Grafana flagged!
        Assert.Equal(2, inv.Assets.Count);

        var dashLive = inv.Assets.Single(a => a.Name == "d1.json");
        Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, dashLive, 2048)), StringComparison.Ordinal);

        var alertsLive = inv.Assets.Single(a => a.Name == "Alert.alert.json");
        Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, alertsLive, 2048)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task BoxEnterpriseConnector_SupportsFixtureLiveRestV2OpenCompanyExternalLinksAndBoxCliPlaybook()
    {
        var connector = new BoxEnterpriseConnector();

        // 1. Deterministic sovereign AU fixture + CSV isolation + Box CLI playbook
        using (var store = new Riffle.Engine.Store.InMemoryRiffleStore())
        {
            var engine = new Riffle.Engine.RiffleEngine(store);
            var src = engine.CreateSource(new CreateSourceRequest(
                "Sovereign Box Enterprise Fixture",
                ConnectorTypes.BoxEnterprise,
                true,
                new SourceSettings(Mode: "fixture")));

            Assert.True((await engine.TestSourceAsync(src.Id)).Ok);
            var scan = await engine.RunScanAsync(new TriggerScanRequest(SourceIds: [src.Id], Incremental: false));
            Assert.Equal(4, scan.Assets.Count);
            Assert.Equal(3, scan.Scan.SensitiveAssetsFound); // SecOps-Box-Shield-Policy.md is clean!

            var settleAsset = scan.Assets.Single(a => a.Name == "Legal-Settlement-Register.csv");
            Assert.Single(settleAsset.Classification.Hits, h => h.RuleId == ClassifierRuleIds.AuTfn); // Order ID isolated!
            Assert.Contains(ClassifierRuleIds.AuMedicare, settleAsset.Classification.UniqueRuleIds);

            var openFinding = scan.Findings.Single(f => f.AssetName == "Legal-Settlement-Register.csv");
            Assert.Contains("anonymous-link", openFinding.Exposures);

            Assert.Contains(scan.Findings, f => f.AssetName == "Cabinet-Legal-Advice.txt" && f.Exposures.Contains("external-share") && f.PspfLevel == PspfLevels.Protected);
            Assert.Contains(scan.Findings, f => f.AssetName == "All-Staff-Contractor-Payments.csv" && f.Exposures.Contains("tenant-wide-link") && f.DataClasses.Contains(ClassifierRuleIds.AuDin));

            var playbook = engine.GetRemediationPlaybook(openFinding.Id);
            Assert.NotNull(playbook);
            Assert.NotEmpty(playbook!.Commands);
        }

        // 2. SSRF guard on custom endpoint override
        Assert.Throws<ArgumentException>(() => BoxEnterpriseConnector.ResolveApiBase(new SourceSettings(EndpointUrl: "https://169.254.169.254/")));

        // 3. Live read-only Box Content API v2.0 stub (users/me + folders/0/items + collaborations + content Range download)
        var tokEnv = "RIFFLE_TEST_BOX_TOK_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(tokEnv, "box-synthetic-readonly-token");
        try
        {
            var handler = new StubHttpMessageHandler((req, _) =>
            {
                Assert.Equal(HttpMethod.Get, req.Method);
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("box-synthetic-readonly-token", req.Headers.Authorization?.Parameter);
                var uri = req.RequestUri!.AbsoluteUri;

                if (uri.EndsWith("/2.0/users/me", StringComparison.Ordinal))
                {
                    return JsonOk("""{"login":"auditor@agency.gov.au"}""");
                }

                if (uri.Contains("/2.0/folders/0/items?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"entries":[{"type":"file","id":"901","name":"brief.csv","size":48,"shared_link":{"effective_access":"open"},"owned_by":{"login":"staff@agency.gov.au"}},{"type":"file","id":"902","name":"memo.txt","size":42,"owned_by":{"login":"staff@agency.gov.au"}}]}""");
                }

                if (uri.Contains("/2.0/files/901/collaborations?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"entries":[]}""");
                }

                if (uri.Contains("/2.0/files/902/collaborations?", StringComparison.Ordinal))
                {
                    return JsonOk("""{"entries":[{"id":"c1","role":"viewer","accessible_by":{"login":"guest@external.example"}}]}""");
                }

                if (uri.EndsWith("/2.0/files/901/content", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("TFN\n123 456 782", Encoding.UTF8, "text/csv") };
                }

                if (uri.EndsWith("/2.0/files/902/content", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("Medicare 2123 45670 1", Encoding.UTF8, "text/plain") };
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var liveCtx = new ConnectorContext(MakeSource("box-live", ConnectorTypes.BoxEnterprise, new SourceSettings(
                Mode: "live",
                EndpointUrl: "https://box-proxy.sovereign.gov.au/",
                DelegatedTokenEnvVar: tokEnv)), HttpHandler: handler);

            var testRes = await connector.TestConnectionAsync(liveCtx);
            Assert.True(testRes.Ok);
            Assert.StartsWith("Connected to ", testRes.Message, StringComparison.Ordinal);

            var inv = await connector.DiscoverAsync(liveCtx);
            Assert.Single(inv.Repositories);
            Assert.True(inv.Repositories[0].PublicAccessEnabled);
            Assert.Equal(2, inv.Assets.Count);

            var csvAsset = inv.Assets.Single(a => a.Name == "brief.csv");
            Assert.Contains(csvAsset.Grants, g => g.Anonymous);
            Assert.Contains("123 456 782", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, csvAsset, 2048)), StringComparison.Ordinal);

            var memoAsset = inv.Assets.Single(a => a.Name == "memo.txt");
            Assert.Contains(memoAsset.Grants, g => g.External && !g.Anonymous);
            Assert.Contains("2123 45670 1", Encoding.UTF8.GetString(await connector.ReadAssetSampleAsync(liveCtx, memoAsset, 2048)), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokEnv, null);
        }
    }

    /// <summary>True for the question Riffle asks without credentials, to see whether anyone can read something.</summary>
    private static bool SignedOut(HttpRequestMessage request) =>
        request.Headers.Authorization is null && !request.Headers.Contains("PRIVATE-TOKEN");

    private static HttpResponseMessage JsonOk(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage XmlOk(string xml) =>
        new(HttpStatusCode.OK) { Content = new StringContent(xml, Encoding.UTF8, "application/xml") };
}
