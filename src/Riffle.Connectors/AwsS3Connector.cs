using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Xml.Linq;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only AWS S3 connector (ap-southeast-2 default) using native AOT-clean
/// AWS Signature Version 4 REST calls (zero reflection SDKs) + deterministic fixture mode.
/// </summary>
public sealed class AwsS3Connector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.AwsS3;

    public bool ObservesLocation => true;

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["aws:staging:payroll"] = FixturePayloads.PayrollTfnExportCsv,
        ["aws:staging:devops-env"] = FixturePayloads.DevOpsStagingSecrets,
        ["aws:legacy:intake"] = FixturePayloads.CitizenIntakeHealthCsv,
        ["aws:archive:faq"] = FixturePayloads.PublicAgencyFaq,
    };

    internal const string PublicPrincipalId = "aws:principal:public-star";
    private const string DefaultRegion = "ap-southeast-2";
    private const int BucketConcurrency = 6;

    private readonly AwsCredentialProvider _credentials = new();

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.CheckAsync(context, "Amazon S3", async client =>
        {
            var settings = context.Source.Settings;
            var region = settings.Region ?? "ap-southeast-2";
            var signIn = await _credentials.GetAsync(client, settings, region, cancellationToken);
            var store = string.IsNullOrWhiteSpace(settings.EndpointUrl) ? null : ValidateAndNormaliseCustomEndpoint(settings.EndpointUrl);

            // Riffle may be allowed to open the buckets that are named, and not to list the rest.
            var named = store is null && settings.BucketAllowlist is { Count: > 0 };
            var url = store is not null ? $"{store}/" : named ? $"https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15" : $"https://s3.{region}.amazonaws.com/";
            using var response = await RetryHelper.SendWithRetryAsync(client, () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Get, url);
                AwsSigV4Signer.SignRequest(request, signIn, region, named ? "sts" : "s3");
                return request;
            }, cancellationToken: cancellationToken);
            response.EnsureSuccessStatusCode();
            return store is null ? $"Amazon S3 in {region}" : new Uri(store).Authority;
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "ap-southeast-2");
        }

        return await DiscoverLiveAsync(context, cancellationToken);
    }

    public Task<byte[]> ReadAssetSampleAsync(ConnectorContext context, DiscoveredAsset asset, int maxBytes, CancellationToken cancellationToken = default) =>
        ReadAssetPartAsync(context, asset, 0, maxBytes, cancellationToken);

    public async Task<byte[]> ReadAssetPartAsync(ConnectorContext context, DiscoveredAsset asset, long from, int length, CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            if (asset.Metadata is not null &&
                asset.Metadata.TryGetValue("fixtureKey", out var key) &&
                FixtureContentMap.TryGetValue(key, out var text))
            {
                var bytes = FixturePayloads.Utf8(text);
                return bytes.Skip((int)from).Take(length).ToArray();
            }

            return [];
        }

        if (asset.Metadata is null ||
            !asset.Metadata.TryGetValue("bucket", out var bucket) ||
            !asset.Metadata.TryGetValue("key", out var objectKey))
        {
            return [];
        }

        // Reading an archived object needs a paid restore, which a read-only scanner must not start.
        if (asset.Metadata.TryGetValue("storageClass", out var storageClass) && storageClass is "GLACIER" or "DEEP_ARCHIVE")
        {
            throw new InvalidOperationException($"The object is archived in {storageClass} and would have to be restored first.");
        }

        var settings = context.Source.Settings;
        var region = asset.Metadata.GetValueOrDefault("bucketRegion") ?? settings.Region ?? DefaultRegion;
        using var client = context.CreateHttpClient();
        var creds = await _credentials.GetAsync(client, settings, region, cancellationToken);

        var encodedKey = string.Join('/', objectKey.Split('/').Select(Uri.EscapeDataString));
        var url = BuildS3BucketUrl(settings, region, bucket, encodedKey);

        using var resp = await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Range = new RangeHeaderValue(from, from + Math.Max(0, length - 1));
                AwsSigV4Signer.SignRequest(req, creds, region, "s3");
                return req;
            },
            cancellationToken: cancellationToken);

        resp.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadPartAsync(resp, from, length, cancellationToken);
    }

    private sealed record PublicAccessBlock(bool BlocksPolicies, bool BlocksAcls)
    {
        public static readonly PublicAccessBlock None = new(false, false);
    }

    private sealed record BucketResult(
        RepositoryRecord Repository,
        List<DiscoveredAsset> Assets,
        List<PrincipalRecord> Principals,
        List<CoverageGap> Gaps,
        List<string> Warnings);

    /// <summary>Signs and sends one read-only request, renewing credentials as they expire.</summary>
    private async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        SourceSettings settings,
        string url,
        string region,
        string scope,
        CancellationToken ct,
        string service = "s3",
        HttpMethod? method = null,
        string? accountId = null)
    {
        var credentials = await _credentials.GetAsync(client, settings, settings.Region ?? DefaultRegion, ct);
        return await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = new HttpRequestMessage(method ?? HttpMethod.Get, url).ForCoverage(scope);
                if (accountId is not null) request.Headers.TryAddWithoutValidation("x-amz-account-id", accountId);
                AwsSigV4Signer.SignRequest(request, credentials, region, service);
                return request;
            },
            cancellationToken: ct);
    }

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var homeRegion = settings.Region ?? DefaultRegion;
        var isCustomEndpoint = !string.IsNullOrWhiteSpace(settings.EndpointUrl);
        using var client = context.CreateHttpClient();
        var warnings = new List<string>();
        var gaps = new List<CoverageGap>();

        // 1. Who is asking, who exists, and whether the whole account blocks public access.
        string? accountId = null;
        var accountBlock = PublicAccessBlock.None;
        var accountBlockVerified = true;
        var iam = new AwsIamDirectory();
        if (!isCustomEndpoint)
        {
            accountId = await ReadAccountIdAsync(client, settings, homeRegion, ct);
            if (accountId is not null)
            {
                using var response = await SendAsync(
                    client, settings, $"https://{accountId}.s3-control.{homeRegion}.amazonaws.com/v20180820/configuration/publicAccessBlock",
                    homeRegion, CoverageScopes.Posture, ct, accountId: accountId);
                accountBlock = await ParsePublicAccessBlockAsync(response, ct);
                accountBlockVerified = response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound;
            }

            iam = await AwsIamDirectory.LoadAsync(
                url => SendAsync(client, settings, url, "us-east-1", CoverageScopes.Identity, ct, service: "iam"),
                warnings,
                ct);
        }

        // 2. Buckets, then each bucket's settings and objects.
        var buckets = await ListBucketsAsync(client, settings, homeRegion, isCustomEndpoint, ct);
        var results = await BoundedConcurrency.MapAsync(
            buckets,
            BucketConcurrency,
            (bucket, _, token) => ScanBucketAsync(context, client, bucket.Name, bucket.Region, accountId, accountBlock, accountBlockVerified, iam, token),
            ct);

        var principals = new Dictionary<string, PrincipalRecord>(iam.Principals, StringComparer.Ordinal);
        foreach (var result in results)
        {
            foreach (var principal in result.Principals) principals.TryAdd(principal.Id, principal);
            gaps.AddRange(result.Gaps);
            warnings.AddRange(result.Warnings);
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AwsS3,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals.Values.ToList(),
            Repositories: results.Select(static r => r.Repository).ToList(),
            Assets: results.SelectMany(static r => r.Assets).ToList(),
            Warnings: warnings,
            Gaps: gaps);
    }

    private async Task<string?> ReadAccountIdAsync(HttpClient client, SourceSettings settings, string region, CancellationToken ct)
    {
        using var response = await SendAsync(
            client, settings, $"https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15", region, CoverageScopes.Identity, ct, service: "sts");
        return response.IsSuccessStatusCode && await ParseXmlAsync(response, ct) is { } doc ? Value(doc, "Account") : null;
    }

    private async Task<List<(string Name, string? Region)>> ListBucketsAsync(
        HttpClient client, SourceSettings settings, string region, bool isCustomEndpoint, CancellationToken ct)
    {
        var allow = settings.BucketAllowlist is { Count: > 0 } listed
            ? new HashSet<string>(listed, StringComparer.OrdinalIgnoreCase)
            : null;
        var buckets = new List<(string Name, string? Region)>();
        string? continuation = null;
        do
        {
            // Asking for pages is also what makes AWS state each bucket's region.
            var query = isCustomEndpoint
                ? string.Empty
                : "?max-buckets=1000" + (continuation is null ? string.Empty : $"&continuation-token={Uri.EscapeDataString(continuation)}");
            using var response = await SendAsync(client, settings, BuildS3ServiceUrl(settings, region) + query, region, CoverageScopes.Inventory, ct);

            // An account that denies listing can still be scanned when the buckets are named.
            if (response.StatusCode == HttpStatusCode.Forbidden && allow is not null)
            {
                return allow.Select(static name => (name, (string?)null)).ToList();
            }

            response.EnsureSuccessStatusCode();
            var doc = XDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            foreach (var bucket in doc.Descendants().Where(static e => e.Name.LocalName == "Bucket"))
            {
                if (Value(bucket, "Name") is { Length: > 0 } name && (allow is null || allow.Contains(name)))
                {
                    buckets.Add((name, Value(bucket, "BucketRegion")));
                }
            }

            continuation = isCustomEndpoint ? null : Value(doc, "ContinuationToken");
        }
        while (!string.IsNullOrEmpty(continuation));

        return buckets;
    }

    private async Task<BucketResult> ScanBucketAsync(
        ConnectorContext context,
        HttpClient client,
        string bucket,
        string? listedRegion,
        string? accountId,
        PublicAccessBlock accountBlock,
        bool accountBlockVerified,
        AwsIamDirectory iam,
        CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var isCustomEndpoint = !string.IsNullOrWhiteSpace(settings.EndpointUrl);
        var homeRegion = settings.Region ?? DefaultRegion;
        var repoId = $"aws:s3:{bucket}";
        var grants = new List<AccessGrant>();
        var principals = new Dictionary<string, PrincipalRecord>(StringComparer.Ordinal);
        var gaps = new List<CoverageGap>();
        var warnings = new List<string>();
        var unverified = new List<string>();

        // A custom endpoint has no region service, so the operator's setting is the only statement of
        // where it is. For AWS the bucket must say so itself; assuming would hide offshore data.
        var region = isCustomEndpoint ? settings.Region : listedRegion ?? await ReadBucketRegionAsync(client, settings, bucket, homeRegion, ct);
        if (region is null && !isCustomEndpoint)
        {
            gaps.Add(new CoverageGap(CoverageScopes.Posture, $"The region of s3://{bucket} could not be determined"));
        }

        var requestRegion = region ?? homeRegion;
        async Task<(XDocument? Document, HttpStatusCode Status, string Body)> ReadSettingAsync(string subresource)
        {
            using var response = await SendAsync(client, settings, BuildS3BucketUrl(settings, requestRegion, bucket, $"?{subresource}"), requestRegion, CoverageScopes.Posture, ct);
            if (!response.IsSuccessStatusCode)
            {
                if (response.StatusCode != HttpStatusCode.NotFound) unverified.Add(subresource);
                return (null, response.StatusCode, string.Empty);
            }

            var body = await response.Content.ReadAsStringAsync(ct);
            return (subresource == "policy" ? null : TryParseXml(body), response.StatusCode, body);
        }

        // Public access: a policy or ACL only matters if neither the bucket nor the account blocks it.
        var bucketBlock = ToPublicAccessBlock((await ReadSettingAsync("publicAccessBlock")).Document);
        if (!accountBlockVerified) unverified.Add("account publicAccessBlock");
        var blocksPolicies = bucketBlock.BlocksPolicies || accountBlock.BlocksPolicies;
        var blocksAcls = bucketBlock.BlocksAcls || accountBlock.BlocksAcls;

        var policy = AwsPolicy.Parse((await ReadSettingAsync("policy")).Body);
        var access = EvaluateBucketPolicy(policy, bucket, repoId, accountId, blocksPolicies, principals);
        grants.AddRange(access.BucketGrants);
        warnings.AddRange(access.Warnings);

        var aclReason = blocksAcls ? null : ReadPublicAcl((await ReadSettingAsync("acl")).Document, repoId, principals, grants);
        var publicReason = access.PublicReason ?? aclReason;

        var encryption = ReadEncryption(await ReadSettingAsync("encryption"));
        var versioning = await ReadSettingAsync("versioning");
        var tags = ReadTags((await ReadSettingAsync("tagging")).Document);
        tags["versioning"] = versioning.Document is null ? "Unknown" : Value(versioning.Document, "Status") is { Length: > 0 } state ? state : "Disabled";
        if (region is not null) tags["region"] = region;
        if (isCustomEndpoint) tags["endpoint"] = new Uri(ValidateAndNormaliseCustomEndpoint(settings.EndpointUrl!)).Host;
        if (encryption.Algorithm is not null) tags["sseAlgorithm"] = encryption.Algorithm;

        grants.AddRange(iam.GrantsOnBucket(bucket, repoId));
        var partialPrincipals = iam.PrincipalsWithPartialAccess(bucket);

        var repository = new RepositoryRecord(
            Id: repoId,
            SourceId: context.Source.Id,
            ConnectorType: ConnectorTypes.AwsS3,
            Name: $"s3://{bucket}",
            Location: $"arn:aws:s3:::{bucket}",
            Kind: "s3-bucket",
            Encrypted: encryption.Encrypted,
            PublicAccessEnabled: publicReason is not null,
            Managed: true,
            Tags: tags,
            Grants: grants,
            Region: region,
            EncryptionDetails: encryption.Details,
            PublicAccessReason: publicReason,
            DeclaredClassification: ReadDeclaredClassification(tags),
            UnverifiedPosture: unverified.Count > 0 ? unverified : null);

        var assets = new List<DiscoveredAsset>();
        string? continuation = null;
        do
        {
            var query = continuation is null
                ? "list-type=2&max-keys=1000"
                : $"continuation-token={Uri.EscapeDataString(continuation)}&list-type=2&max-keys=1000";
            using var response = await SendAsync(client, settings, BuildS3BucketUrl(settings, requestRegion, bucket, $"?{query}"), requestRegion, CoverageScopes.Inventory, ct);
            if (!response.IsSuccessStatusCode)
            {
                warnings.Add($"Could not list objects in s3://{bucket} (HTTP {(int)response.StatusCode})");
                break;
            }

            var doc = XDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            foreach (var item in doc.Descendants().Where(static e => e.Name.LocalName == "Contents"))
            {
                if (Value(item, "Key") is not { Length: > 0 } key || key.EndsWith('/')) continue;
                if (assets.Count >= context.MaxItemsPerRepository) break;

                var assetId = $"{repoId}/{key}";
                var name = Path.GetFileName(key);
                var metadata = new Dictionary<string, string>(StringComparer.Ordinal) { ["bucket"] = bucket, ["key"] = key };
                if (region is not null) metadata["bucketRegion"] = region;
                if (Value(item, "StorageClass") is { } storageClass) metadata["storageClass"] = storageClass;

                assets.Add(new DiscoveredAsset(
                    Id: assetId,
                    CanonicalUri: $"s3://{bucket}/{key}",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.AwsS3,
                    RepositoryId: repoId,
                    RepositoryName: repository.Name,
                    Name: name,
                    Path: key,
                    MimeType: LocalFilesystemConnector.InferMimeType(Path.GetExtension(name)),
                    SizeBytes: long.TryParse(Value(item, "Size"), out var size) ? size : 0L,
                    LastModifiedAt: Value(item, "LastModified") ?? DateTimeOffset.UtcNow.ToString("O"),
                    // Access to the whole bucket is recorded once on the repository.
                    Grants: [.. access.GrantsOnObject(key, assetId), .. iam.GrantsOnObject(partialPrincipals, bucket, key, assetId)],
                    Encrypted: encryption.Encrypted,
                    Metadata: metadata));
            }

            continuation = Value(doc, "IsTruncated") == "true" ? Value(doc, "NextContinuationToken") : null;
            if (continuation is not null && assets.Count >= context.MaxItemsPerRepository)
            {
                gaps.Add(context.ListingStoppedAtLimit(repository.Name));
                break;
            }
        }
        while (!string.IsNullOrEmpty(continuation));

        return new BucketResult(repository, assets, principals.Values.ToList(), gaps, warnings);
    }

    private async Task<string?> ReadBucketRegionAsync(HttpClient client, SourceSettings settings, string bucket, string homeRegion, CancellationToken ct)
    {
        // AWS states the region in this header whether or not access is allowed.
        using var response = await SendAsync(
            client, settings, BuildS3BucketUrl(settings, homeRegion, bucket, string.Empty), homeRegion, CoverageRecorder.NotCounted, ct, method: HttpMethod.Head);
        return response.Headers.TryGetValues("x-amz-bucket-region", out var values) ? values.FirstOrDefault() : null;
    }

    private static async Task<PublicAccessBlock> ParsePublicAccessBlockAsync(HttpResponseMessage response, CancellationToken ct) =>
        response.IsSuccessStatusCode ? ToPublicAccessBlock(await ParseXmlAsync(response, ct)) : PublicAccessBlock.None;

    // Only these two settings change access that already exists. BlockPublicPolicy and
    // BlockPublicAcls merely stop new public settings from being saved.
    private static PublicAccessBlock ToPublicAccessBlock(XDocument? doc) => doc is null
        ? PublicAccessBlock.None
        : new PublicAccessBlock(IsTrue(doc, "RestrictPublicBuckets"), IsTrue(doc, "IgnorePublicAcls"));

    private static bool IsTrue(XContainer doc, string name) =>
        string.Equals(Value(doc, name)?.Trim(), "true", StringComparison.OrdinalIgnoreCase);

    private static string? Value(XContainer container, string name) =>
        container.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value;

    private static async Task<XDocument?> ParseXmlAsync(HttpResponseMessage response, CancellationToken ct) =>
        TryParseXml(await response.Content.ReadAsStringAsync(ct));

    private static XDocument? TryParseXml(string xml)
    {
        try
        {
            return XDocument.Parse(xml);
        }
        catch (System.Xml.XmlException)
        {
            return null;
        }
    }

    private static string? ReadPublicAcl(XDocument? acl, string repoId, Dictionary<string, PrincipalRecord> principals, List<AccessGrant> grants)
    {
        foreach (var grant in acl?.Descendants().Where(static e => e.Name.LocalName == "Grant") ?? [])
        {
            var grantee = Value(grant, "URI");
            var everyone = grantee?.EndsWith("/AllUsers", StringComparison.OrdinalIgnoreCase) == true;
            if (!everyone && grantee?.EndsWith("/AuthenticatedUsers", StringComparison.OrdinalIgnoreCase) != true) continue;

            var permission = Value(grant, "Permission") ?? "READ";
            var reason = everyone
                ? $"Legacy S3 bucket ACL grants '{permission}' to global AllUsers group"
                : $"Legacy S3 bucket ACL grants '{permission}' to any AWS AuthenticatedUsers account";
            grants.Add(PublicGrant($"s3-acl-public:{repoId}", permission is "WRITE" or "FULL_CONTROL" ? "write" : "read", repoId, reason, principals));
            return reason;
        }

        return null;
    }

    private static AccessGrant PublicGrant(string id, string permission, string targetId, string summary, Dictionary<string, PrincipalRecord> principals)
    {
        principals.TryAdd(PublicPrincipalId, new PrincipalRecord(PublicPrincipalId, "Public Internet (S3)", "anonymous", External: true, BroadScope: true));
        return new AccessGrant(
            Id: id,
            PrincipalId: PublicPrincipalId,
            PrincipalName: "Public Internet (S3)",
            PrincipalType: "anonymous",
            Permission: permission,
            Mechanism: "bucket-policy-public",
            TargetResourceId: targetId,
            Summary: summary,
            External: true,
            Anonymous: true);
    }

    private static (bool Encrypted, string? Algorithm, string Details) ReadEncryption((XDocument? Document, HttpStatusCode Status, string Body) setting)
    {
        if (setting.Status == HttpStatusCode.NotFound) return (false, null, "No default bucket encryption detected");
        if (setting.Status != HttpStatusCode.OK) return (true, null, "Encryption settings could not be read. S3 encrypts new objects by default.");

        var algorithm = setting.Document is null ? null : Value(setting.Document, "SSEAlgorithm");
        if (string.IsNullOrWhiteSpace(algorithm)) return (true, null, "S3 Server-Side Encryption enabled");
        var key = Value(setting.Document!, "KMSMasterKeyID");
        return (true, algorithm, algorithm.StartsWith("aws:kms", StringComparison.OrdinalIgnoreCase)
            ? string.IsNullOrWhiteSpace(key) ? $"SSE-KMS ({algorithm})" : $"SSE-KMS ({algorithm}, key: {key})"
            : $"SSE-S3 ({algorithm})");
    }

    private static Dictionary<string, string> ReadTags(XDocument? doc)
    {
        var tags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var tag in doc?.Descendants().Where(static e => e.Name.LocalName == "Tag") ?? [])
        {
            if (Value(tag, "Key") is { Length: > 0 } key && Value(tag, "Value") is { } value) tags[key] = value;
        }

        return tags;
    }

    private static string? ReadDeclaredClassification(Dictionary<string, string> tags) =>
        new[] { "PSPF", "Classification", "DataClassification" }
            .Select(name => tags.TryGetValue(name, out var value) ? PspfLevels.TryParseLabel(value) : null)
            .FirstOrDefault(static level => level is not null);

    public static string ValidateAndNormaliseCustomEndpoint(string rawEndpoint)
    {
        if (!Uri.TryCreate(rawEndpoint.Trim(), UriKind.Absolute, out var uri))
        {
            throw new ArgumentException($"Invalid S3 endpoint URL '{rawEndpoint}'.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException("S3 endpoint URL must not embed credentials in userinfo.");
        }

        var host = uri.DnsSafeHost;
        var isLoopback = host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                         host.Equals("127.0.0.1", StringComparison.Ordinal) ||
                         host.Equals("::1", StringComparison.Ordinal);

        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
            !(uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && isLoopback))
        {
            throw new ArgumentException("Custom S3 endpoint must use HTTPS (HTTP is permitted only for localhost/127.0.0.1).");
        }

        if (host.Equals("metadata.google.internal", StringComparison.OrdinalIgnoreCase) ||
            (IPAddress.TryParse(host, out var ip) &&
             ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
             ip.GetAddressBytes() is [169, 254, ..]))
        {
            throw new ArgumentException($"Custom S3 endpoint host '{host}' is blocked by SSRF metadata protection.");
        }

        return uri.GetLeftPart(UriPartial.Authority).TrimEnd('/') + uri.AbsolutePath.TrimEnd('/');
    }

    private static string BuildS3ServiceUrl(SourceSettings settings, string region)
    {
        if (!string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return $"{ValidateAndNormaliseCustomEndpoint(settings.EndpointUrl)}/";
        }

        return $"https://s3.{region}.amazonaws.com/";
    }

    private static string BuildS3BucketUrl(SourceSettings settings, string region, string bucket, string suffix)
    {
        if (!string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            var baseUrl = ValidateAndNormaliseCustomEndpoint(settings.EndpointUrl);
            var usePathStyle = settings.ForcePathStyle ?? true;
            if (usePathStyle)
            {
                var cleanSuffix = suffix.StartsWith('?') ? $"/{suffix}" : $"/{suffix.TrimStart('/')}";
                return $"{baseUrl}/{Uri.EscapeDataString(bucket)}{cleanSuffix}";
            }

            var uri = new Uri(baseUrl);
            var virtualHost = $"{uri.Scheme}://{bucket}.{uri.Authority}";
            return suffix.StartsWith('?') ? $"{virtualHost}/{suffix}" : $"{virtualHost}/{suffix.TrimStart('/')}";
        }

        return suffix.StartsWith('?')
            ? $"https://{bucket}.s3.{region}.amazonaws.com/{suffix}"
            : $"https://{bucket}.s3.{region}.amazonaws.com/{suffix.TrimStart('/')}";
    }

    /// <summary>What a bucket policy grants, split into whole-bucket access and access to some objects.</summary>
    private sealed record BucketPolicyAccess(
        List<AccessGrant> BucketGrants,
        List<(AwsPolicyStatement Statement, AccessGrant Grant)> PartialGrants,
        string? PublicReason,
        List<string> Warnings,
        string Bucket)
    {
        public IEnumerable<AccessGrant> GrantsOnObject(string key, string assetId)
        {
            var arn = $"arn:aws:s3:::{Bucket}/{key}";
            return PartialGrants
                .Where(p => p.Statement.AppliesToResource(arn))
                .Select(p => p.Grant with { Id = $"{p.Grant.Id}:{key}", TargetResourceId = assetId });
        }
    }

    /// <summary>
    /// Evaluates a bucket policy for public and cross-account access. Recognises conditions that
    /// limit who the caller is (such as aws:PrincipalOrgID), and does not accept conditions that
    /// anyone can meet (such as aws:SecureTransport).
    /// </summary>
    public static (bool GrantsPublicAccess, string? PublicReason) EvaluatePolicyDocument(
        string policyJson,
        string repoId,
        Dictionary<string, PrincipalRecord> principals,
        List<AccessGrant> grants)
    {
        var bucket = repoId[(repoId.LastIndexOf(':') + 1)..];
        var access = EvaluateBucketPolicy(AwsPolicy.Parse(policyJson), bucket, repoId, null, false, principals);
        grants.AddRange(access.BucketGrants);
        return (access.PublicReason is not null, access.PublicReason);
    }

    private static BucketPolicyAccess EvaluateBucketPolicy(
        IReadOnlyList<AwsPolicyStatement> policy,
        string bucket,
        string repoId,
        string? accountId,
        bool publicPoliciesBlocked,
        Dictionary<string, PrincipalRecord> principals)
    {
        var bucketGrants = new List<AccessGrant>();
        var partialGrants = new List<(AwsPolicyStatement, AccessGrant)>();
        var warnings = new List<string>();
        string? publicReason = null;

        static bool IsPublic(AwsPolicyStatement s) => s.Allow && s.AnyPrincipal && !s.ScopedByCondition;

        // Blocking public policies also blocks the cross-account access such a policy contains.
        if (publicPoliciesBlocked && policy.Any(IsPublic))
        {
            return new BucketPolicyAccess(bucketGrants, partialGrants, null, warnings, bucket);
        }

        void Add(AwsPolicyStatement statement, AccessGrant grant)
        {
            if (statement.AppliesToWholeBucket(bucket)) bucketGrants.Add(grant);
            else if (statement.AppliesToSomeOfBucket(bucket)) partialGrants.Add((statement, grant));
        }

        foreach (var statement in policy.Where(static s => s.Allow))
        {
            var writes = statement.AppliesToAction(AwsPolicy.WriteObject) || statement.AppliesToAction("s3:DeleteObject");
            var reads = statement.AppliesToAction(AwsPolicy.ReadObject);
            var permission = writes ? "write" : "read";

            if (IsPublic(statement))
            {
                if (!reads && !writes)
                {
                    if (statement.AppliesToAction("s3:ListBucket")) warnings.Add($"s3://{bucket} lets anyone list object names, although not read them.");
                    continue;
                }

                var reason = $"S3 bucket policy allows anyone to {(reads && writes ? "read and change" : writes ? "change" : "read")} objects, with no condition limiting who can connect";
                Add(statement, PublicGrant($"s3-policy-public:{repoId}", permission, repoId, reason, principals));
                if (statement.AppliesToWholeBucket(bucket)) publicReason = reason;
                continue;
            }

            if (!reads && !writes) continue;
            foreach (var arn in statement.AwsPrincipals)
            {
                var account = AwsPolicy.AccountOf(arn);
                var external = accountId is null ? AwsPolicy.IsAccountRoot(arn) : account is not null && account != accountId;

                // Naming this account's root only delegates the decision to IAM policies.
                if (!external && AwsPolicy.IsAccountRoot(arn)) continue;
                var type = external ? "aws-account" : "role";
                principals.TryAdd(arn, new PrincipalRecord(arn, arn, type, External: external));
                Add(statement, new AccessGrant(
                    Id: $"s3-policy:{repoId}:{arn}",
                    PrincipalId: arn,
                    PrincipalName: arn,
                    PrincipalType: type,
                    Permission: permission,
                    Mechanism: external ? "cross-account-policy" : "iam-policy",
                    TargetResourceId: repoId,
                    Summary: external ? $"Cross-account S3 bucket policy grant to {arn}" : $"Bucket policy grant to {arn}",
                    External: external));
            }
        }

        return new BucketPolicyAccess(bucketGrants, partialGrants, publicReason, warnings, bucket);
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var staleDate = now.AddDays(-215).ToString("O");
        var recentDate = now.AddDays(-3).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("aws:principal:public-star", "Public Internet (S3 Principal: *)", "anonymous", External: true, BroadScope: true),
            new("aws:iam:role:data-platform-ci", "IAM Role: DataPlatformCI-Deployer", "role", MemberIds: ["aws:iam:user:svc-gitlab-runner"]),
            new("aws:iam:user:svc-gitlab-runner", "IAM Service Account: svc-gitlab-runner", "service-principal"),
            new("aws:account:external-bi-vendor", "External AWS Account 774102938471 (BI Vendor)", "aws-account", External: true),
            new("aws:iam:group:cloud-engineers", "IAM Group: AU-Cloud-Engineers", "group", MemberIds: ["aws:iam:role:data-platform-ci"], MemberCount: 24),
        };

        const string stagingRepoId = "aws:s3:agency-syd-public-staging";
        const string legacyRepoId = "aws:s3:agency-legacy-analytics-raw";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: stagingRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AwsS3,
                Name: "s3://agency-syd-public-staging",
                Location: "arn:aws:s3:::agency-syd-public-staging",
                Kind: "s3-bucket",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["env"] = "staging", ["region"] = region },
                Grants:
                [
                    new("aws-g1", "aws:principal:public-star", "Public Internet (S3 Principal: *)", "anonymous", "read", "bucket-policy-public", stagingRepoId, "Bucket policy allows s3:GetObject to Principal '*'", External: true, Anonymous: true),
                    new("aws-g2", "aws:iam:group:cloud-engineers", "IAM Group: AU-Cloud-Engineers", "group", "write", "iam-policy", stagingRepoId, "IAM group assumes DataPlatformCI-Deployer role"),
                ],
                Region: region,
                EncryptionDetails: "SSE-S3 (AES256)",
                PublicAccessReason: "PublicAccessBlock disabled and bucket policy grants s3:GetObject to '*'",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: legacyRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AwsS3,
                Name: "s3://agency-legacy-analytics-raw",
                Location: "arn:aws:s3:::agency-legacy-analytics-raw",
                Kind: "s3-bucket",
                Encrypted: false,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["env"] = "legacy-analytics", ["region"] = region },
                Grants:
                [
                    new("aws-g3", "aws:account:external-bi-vendor", "External AWS Account 774102938471 (BI Vendor)", "aws-account", "read", "cross-account-policy", legacyRepoId, "Cross-account read policy to external BI vendor account", External: true),
                ],
                Region: region,
                EncryptionDetails: "No default server-side encryption configured",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "aws:asset:staging-payroll",
                CanonicalUri: "s3://agency-syd-public-staging/exports/FY26-Payroll-TFN-Export.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AwsS3,
                RepositoryId: stagingRepoId,
                RepositoryName: "s3://agency-syd-public-staging",
                Name: "FY26-Payroll-TFN-Export.csv",
                Path: "exports/FY26-Payroll-TFN-Export.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.PayrollTfnExportCsv).Length,
                LastModifiedAt: recentDate,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "aws:asset:staging-payroll" }).ToList(),
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "aws:staging:payroll" }),
            new(
                Id: "aws:asset:staging-devops-env",
                CanonicalUri: "s3://agency-syd-public-staging/ci-backup/deploy-staging.env",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AwsS3,
                RepositoryId: stagingRepoId,
                RepositoryName: "s3://agency-syd-public-staging",
                Name: "deploy-staging.env",
                Path: "ci-backup/deploy-staging.env",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.DevOpsStagingSecrets).Length,
                LastModifiedAt: staleDate,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "aws:asset:staging-devops-env" }).ToList(),
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "aws:staging:devops-env" }),
            new(
                Id: "aws:asset:legacy-citizen-intake",
                CanonicalUri: "s3://agency-legacy-analytics-raw/2025/citizen-health-intake.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.AwsS3,
                RepositoryId: legacyRepoId,
                RepositoryName: "s3://agency-legacy-analytics-raw",
                Name: "citizen-health-intake.csv",
                Path: "2025/citizen-health-intake.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.CitizenIntakeHealthCsv).Length,
                LastModifiedAt: staleDate,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "aws:asset:legacy-citizen-intake" }).ToList(),
                Encrypted: false,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "aws:legacy:intake" }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.AwsS3,
            SourceId: sourceId,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
