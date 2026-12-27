using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Concurrency;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Reads Google Cloud Storage buckets, their files, and who can open them, through the JSON API.
/// Access can come from the bucket, a folder, a single file, or a role held on the whole project.
/// </summary>
public sealed class GcsStorageConnector : IDataConnector, IPartReader
{
    public string ConnectorType => ConnectorTypes.GcsBucket;

    public bool ObservesLocation => true;

    private const string StorageBaseUrl = "https://storage.googleapis.com/storage/v1";
    private const string ObjectPublic = "object-permission-public";
    private const int BucketConcurrency = 6;
    private readonly GoogleTokenProvider _tokens = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["gcs:analytics:payroll"] = FixturePayloads.PayrollTfnExportCsv,
        ["gcs:analytics:health"] = FixturePayloads.CitizenIntakeHealthCsv,
        ["gcs:vault:faq"] = FixturePayloads.PublicAgencyFaq,
    };

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Google Cloud Storage", async client =>
        {
            var settings = context.Source.Settings;
            var named = NamedBuckets(settings);
            var url = named.Count > 0
                ? $"{StorageBaseUrl}/b/{Uri.EscapeDataString(named[0])}"
                : $"{StorageBaseUrl}/b?project={Uri.EscapeDataString(GoogleIam.RequireProject(settings))}&maxResults=1";
            var (token, identity) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.CloudScope, "RIFFLE_GCS_TOKEN", cancellationToken);
            return new Question(new Uri(url), () => new HttpRequestMessage(HttpMethod.Get, url) { Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) } }, identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source.Id, context.Source.Settings.Region ?? "australia-southeast1");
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
            !asset.Metadata.TryGetValue("objectName", out var objectName))
        {
            return [];
        }

        using var client = context.CreateHttpClient();
        var url = $"{StorageBaseUrl}/b/{Uri.EscapeDataString(bucket)}/o/{Uri.EscapeDataString(objectName)}?alt=media";
        using var resp = await SendAsync(client, context.Source.Settings, HttpMethod.Get, url, CoverageScopes.Content, null, cancellationToken, new RangeHeaderValue(from, from + Math.Max(0, length - 1)));
        resp.EnsureSuccessStatusCode();
        return await HttpContentReader.ReadPartAsync(resp, from, length, cancellationToken);
    }

    /// <summary>Sends one request with a current token, renewing it as it expires.</summary>
    private async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        SourceSettings settings,
        HttpMethod method,
        string url,
        string scope,
        string? json,
        CancellationToken ct,
        RangeHeaderValue? range = null)
    {
        var (token, _) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.CloudScope, "RIFFLE_GCS_TOKEN", ct);
        return await RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = new HttpRequestMessage(method, url).ForCoverage(scope);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.Range = range;
                if (json is not null) request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                return request;
            },
            cancellationToken: ct);
    }

    private static List<string> NamedBuckets(SourceSettings settings) =>
        (settings.BucketAllowlist ?? []).Where(static b => !string.IsNullOrWhiteSpace(b)).Select(static b => b.Trim()).Distinct(StringComparer.Ordinal).ToList();

    private async Task<ConnectorInventory> DiscoverLiveAsync(ConnectorContext context, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var projectId = GoogleIam.RequireProject(settings);
        using var client = context.CreateHttpClient();
        var gaps = new List<CoverageGap>();

        var iam = new GoogleIam(projectId, (method, url, scope, json, token) => SendAsync(client, settings, method, url, scope, json, token));
        await iam.LoadProjectAsync(ct);
        var roles = new StorageRoles(iam);
        var projectAccess = await roles.ReadersAsync(iam.ProjectBindings, assumeCustomRolesRead: false, ct);

        var named = NamedBuckets(settings);
        var buckets = named.Count > 0 ? await OpenBucketsAsync(client, settings, named, gaps, ct) : await ListBucketsAsync(client, settings, projectId, ct);
        var results = await BoundedConcurrency.MapAsync(
            buckets,
            BucketConcurrency,
            (bucket, _, token) => ScanBucketAsync(context, client, projectId, bucket, projectAccess, iam, roles, token),
            ct);

        gaps.AddRange(results.SelectMany(static r => r.Gaps));
        if (roles.Unknown.Count > 0)
        {
            gaps.Add(new CoverageGap(
                CoverageScopes.Identity,
                $"What these roles allow could not be read, so some people with access may be missing: {string.Join(", ", roles.Unknown.Order(StringComparer.Ordinal).Take(10))}. Riffle's Google identity needs the iam.roles.get permission",
                Count: roles.Unknown.Count));
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GcsBucket,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: iam.Principals.ToList(),
            Repositories: results.Select(static r => r.Repository).ToList(),
            Assets: results.SelectMany(static r => r.Assets).ToList(),
            Warnings: results.SelectMany(static r => r.Warnings).ToList(),
            Gaps: gaps);
    }

    private sealed record BucketResult(RepositoryRecord Repository, List<DiscoveredAsset> Assets, List<CoverageGap> Gaps, List<string> Warnings);

    /// <summary>Who may read, and what else they may do.</summary>
    private sealed record Reader(string Member, string Role, string Permission, bool Conditional);

    /// <summary>Decides which roles let their holders read files.</summary>
    private sealed class StorageRoles(GoogleIam iam)
    {
        // Used only when Google will not say what a role allows.
        private static readonly HashSet<string> CannotReadFiles = new(StringComparer.Ordinal)
        {
            "roles/storage.legacyBucketReader", "roles/storage.legacyBucketWriter", "roles/storage.legacyBucketOwner",
            "roles/storage.objectCreator", "roles/storage.bucketViewer", "roles/storage.hmacKeyAdmin",
        };

        private readonly ConcurrentDictionary<string, bool> _unknown = new(StringComparer.Ordinal);

        /// <summary>Roles that could not be judged.</summary>
        public ICollection<string> Unknown => _unknown.Keys;

        public async Task<List<Reader>> ReadersAsync(IReadOnlyList<GoogleBinding> bindings, bool assumeCustomRolesRead, CancellationToken ct)
        {
            var readers = new List<Reader>();
            foreach (var binding in bindings)
            {
                if (await PermissionAsync(binding.Role, assumeCustomRolesRead, ct) is not { } permission) continue;
                readers.AddRange(binding.Members.Select(member => new Reader(member, binding.Role, permission, binding.Conditional)));
            }

            return readers;
        }

        private async Task<string?> PermissionAsync(string role, bool assumeCustomRolesRead, CancellationToken ct)
        {
            if (await iam.PermissionsOfAsync(role, ct) is { } allowed)
            {
                if (!allowed.Contains("storage.objects.get")) return null;
                return allowed.Contains("storage.buckets.setIamPolicy") || allowed.Contains("storage.objects.setIamPolicy") ? "admin"
                    : allowed.Contains("storage.objects.create") || allowed.Contains("storage.objects.update") || allowed.Contains("storage.objects.delete") ? "write"
                    : "read";
            }

            if (role.StartsWith("roles/storage.", StringComparison.Ordinal))
            {
                return CannotReadFiles.Contains(role) ? null
                    : role.EndsWith("dmin", StringComparison.Ordinal) || role.EndsWith("Owner", StringComparison.Ordinal) ? "admin"
                    : role == "roles/storage.objectUser" ? "write"
                    : "read";
            }

            // The project's basic roles reach files only through each bucket's own policy.
            if (role is "roles/owner" or "roles/editor" or "roles/viewer" or "roles/browser") return null;
            if (assumeCustomRolesRead) return "read";
            _unknown[role] = true;
            return null;
        }
    }

    private async Task<List<JsonElement>> ListBucketsAsync(HttpClient client, SourceSettings settings, string projectId, CancellationToken ct)
    {
        var buckets = new List<JsonElement>();
        string? page = null;
        do
        {
            var url = $"{StorageBaseUrl}/b?project={Uri.EscapeDataString(projectId)}&maxResults=1000{PageParameter(page)}";
            using var response = await SendAsync(client, settings, HttpMethod.Get, url, CoverageScopes.Inventory, null, ct);
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            buckets.AddRange(Items(doc.RootElement).Select(static b => b.Clone()));
            page = Text(doc.RootElement, "nextPageToken");
        }
        while (page is not null);

        return buckets;
    }

    /// <summary>Opens the buckets that were named, which needs no permission to list the others.</summary>
    private async Task<List<JsonElement>> OpenBucketsAsync(HttpClient client, SourceSettings settings, List<string> names, List<CoverageGap> gaps, CancellationToken ct)
    {
        var buckets = new List<JsonElement>();
        foreach (var name in names)
        {
            using var response = await SendAsync(client, settings, HttpMethod.Get, $"{StorageBaseUrl}/b/{Uri.EscapeDataString(name)}", CoverageRecorder.NotCounted, null, ct);
            if (!response.IsSuccessStatusCode)
            {
                gaps.Add(new CoverageGap(CoverageScopes.Inventory, $"The bucket {name} could not be opened (HTTP {(int)response.StatusCode})", (int)response.StatusCode));
                continue;
            }

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            buckets.Add(doc.RootElement.Clone());
        }

        return buckets;
    }

    private async Task<BucketResult> ScanBucketAsync(
        ConnectorContext context, HttpClient client, string projectId, JsonElement bucket, List<Reader> projectAccess, GoogleIam iam, StorageRoles roles, CancellationToken ct)
    {
        var settings = context.Source.Settings;
        var name = Text(bucket, "name") ?? throw new InvalidOperationException("Google returned a bucket without a name.");
        var bucketUrl = $"{StorageBaseUrl}/b/{Uri.EscapeDataString(name)}";
        var warnings = new List<string>();
        var gaps = new List<CoverageGap>();

        var region = Text(bucket, "location");
        var configuration = Child(bucket, "iamConfiguration");
        var uniform = IsTrue(Child(configuration, "uniformBucketLevelAccess"), "enabled");
        var prevention = Text(configuration, "publicAccessPrevention") ?? "inherited";
        var blocksPublic = prevention.Equals("enforced", StringComparison.OrdinalIgnoreCase);
        var kmsKey = Text(Child(bucket, "encryption"), "defaultKmsKeyName");

        var tags = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["project"] = projectId,
            ["location"] = region ?? "unknown",
            ["uniformBucketLevelAccess"] = uniform ? "true" : "false",
            ["publicAccessPrevention"] = prevention,
            ["versioning"] = IsTrue(Child(bucket, "versioning"), "enabled") ? "enabled" : "disabled",
        };
        string? marking = null;
        if (Child(bucket, "labels") is { ValueKind: JsonValueKind.Object } labels)
        {
            foreach (var label in labels.EnumerateObject())
            {
                var value = label.Value.GetString() ?? string.Empty;
                tags[$"label:{label.Name}"] = value;
                if (label.Name.Contains("pspf", StringComparison.OrdinalIgnoreCase) || label.Name.Contains("classification", StringComparison.OrdinalIgnoreCase))
                {
                    marking ??= PspfLevels.TryParseLabel(value);
                }
            }
        }

        // Who can read the bucket: from its own policy, and from roles held on the project.
        var repoId = $"gcs:bucket:{name}";
        var grants = new List<AccessGrant>();
        string? publicReason = null;
        foreach (var (source, readers) in new[]
                 {
                     ("gcs-iam-binding", await ReadPolicyAsync($"{bucketUrl}/iam?optionsRequestedPolicyVersion=3")),
                     ("gcp-project-role", projectAccess),
                 })
        {
            foreach (var reader in readers)
            {
                if (ToGrant(reader, source, "bucket-policy-public", $"gs://{name}") is not { } grant) continue;
                grants.Add(grant);
                if (grant.Anonymous) publicReason ??= $"{grant.PrincipalName} holds {reader.Role}";
            }
        }

        var repository = new RepositoryRecord(
            Id: repoId,
            SourceId: context.Source.Id,
            ConnectorType: ConnectorTypes.GcsBucket,
            Name: $"gs://{name}",
            Location: $"gs://{name}",
            Kind: "gcs-bucket",
            Encrypted: true,
            PublicAccessEnabled: publicReason is not null,
            Managed: true,
            Tags: tags,
            Grants: grants,
            Region: region,
            EncryptionDetails: kmsKey is not null ? $"Cloud KMS CMEK ({kmsKey})" : "Google-managed AES-256 encryption at rest",
            PublicAccessReason: publicReason,
            DeclaredClassification: marking);

        var folders = uniform ? await ReadManagedFoldersAsync() : [];
        return new BucketResult(repository, await ListObjectsAsync(), gaps, warnings);

        async Task<List<Reader>> ReadPolicyAsync(string url)
        {
            using var response = await SendAsync(client, settings, HttpMethod.Get, url, CoverageScopes.Posture, null, ct);
            if (!response.IsSuccessStatusCode) return [];
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            return await roles.ReadersAsync(GoogleIam.ReadBindings(doc.RootElement), assumeCustomRolesRead: true, ct);
        }

        AccessGrant? ToGrant(Reader reader, string mechanism, string publicMechanism, string target)
        {
            if (iam.PrincipalFor(reader.Member) is not { } principal) return null;
            var anonymous = principal.Type == "anonymous";
            if (anonymous && blocksPublic)
            {
                warnings.Add($"{target} grants {reader.Role} to {principal.DisplayName}, which has no effect while public access prevention is on.");
                return null;
            }

            return new AccessGrant(
                Id: $"{mechanism}:{target}:{reader.Member}:{reader.Role}",
                PrincipalId: principal.Id,
                PrincipalName: principal.DisplayName,
                PrincipalType: principal.Type,
                Permission: reader.Permission,
                Mechanism: anonymous ? publicMechanism : mechanism,
                TargetResourceId: repoId,
                Summary: $"{principal.DisplayName} holds {reader.Role} on {target}{(reader.Conditional ? ", with a condition" : string.Empty)}",
                External: principal.External,
                Anonymous: anonymous);
        }

        // A folder can have a policy of its own, which adds to the bucket's.
        async Task<List<(string Prefix, List<AccessGrant> Grants)>> ReadManagedFoldersAsync()
        {
            var found = new List<(string, List<AccessGrant>)>();
            string? page = null;
            do
            {
                using var response = await SendAsync(client, settings, HttpMethod.Get, $"{bucketUrl}/managedFolders?pageSize=1000{PageParameter(page)}", CoverageScopes.Posture, null, ct);
                if (!response.IsSuccessStatusCode) break;
                using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
                foreach (var folder in Items(doc.RootElement).Select(static f => Text(f, "name")).OfType<string>().ToList())
                {
                    var readers = await ReadPolicyAsync($"{bucketUrl}/managedFolders/{Uri.EscapeDataString(folder)}/iam?optionsRequestedPolicyVersion=3");
                    found.Add((folder, readers.Select(r => ToGrant(r, "gcs-folder-policy", ObjectPublic, $"gs://{name}/{folder}")).OfType<AccessGrant>().ToList()));
                }

                page = Text(doc.RootElement, "nextPageToken");
            }
            while (page is not null);

            return found;
        }

        async Task<List<DiscoveredAsset>> ListObjectsAsync()
        {
            var assets = new List<DiscoveredAsset>();
            var withPermissions = !uniform; // Otherwise files cannot have permissions of their own.
            string? page = null;
            while (true)
            {
                var url = $"{bucketUrl}/o?maxResults=1000&projection={(withPermissions ? "full" : "noAcl")}" +
                          $"&fields=nextPageToken,items(name,size,updated,contentType{(withPermissions ? ",acl(entity,role)" : string.Empty)}){PageParameter(page)}";
                using var response = await SendAsync(client, settings, HttpMethod.Get, url, withPermissions ? CoverageRecorder.NotCounted : CoverageScopes.Inventory, null, ct);
                if (withPermissions && !response.IsSuccessStatusCode)
                {
                    withPermissions = false;
                    gaps.Add(new CoverageGap(
                        CoverageScopes.Posture,
                        $"Files in gs://{name} can have permissions of their own, and those could not be read. Riffle's Google identity needs the storage.objects.getIamPolicy permission",
                        (int)response.StatusCode));
                    continue;
                }

                if (!response.IsSuccessStatusCode) return assets;
                using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
                foreach (var item in Items(doc.RootElement))
                {
                    if (Text(item, "name") is not { Length: > 0 } path || path.EndsWith('/')) continue;
                    if (assets.Count == context.MaxItemsPerRepository)
                    {
                        gaps.Add(context.ListingStoppedAtLimit(repository.Name));
                        return assets;
                    }

                    assets.Add(new DiscoveredAsset(
                        Id: $"gcs:{name}:{path}",
                        SourceId: context.Source.Id,
                        ConnectorType: ConnectorTypes.GcsBucket,
                        RepositoryId: repoId,
                        RepositoryName: repository.Name,
                        CanonicalUri: $"gs://{name}/{path}",
                        Name: Path.GetFileName(path),
                        Path: path,
                        MimeType: Text(item, "contentType") ?? "application/octet-stream",
                        SizeBytes: long.TryParse(Text(item, "size"), out var size) ? size : 0,
                        LastModifiedAt: Text(item, "updated") ?? DateTimeOffset.UtcNow.ToString("O"),
                        OwnerPrincipalId: null,
                        OwnerDisplayName: null,
                        DeclaredLabel: marking,
                        Grants: [.. ReadAcl(item, path), .. folders.Where(f => path.StartsWith(f.Prefix, StringComparison.Ordinal)).SelectMany(static f => f.Grants)],
                        Encrypted: true,
                        Metadata: new Dictionary<string, string>(StringComparer.Ordinal) { ["bucket"] = name, ["objectName"] = path }));
                }

                page = Text(doc.RootElement, "nextPageToken");
                if (page is null) return assets;
            }
        }

        IEnumerable<AccessGrant> ReadAcl(JsonElement item, string path)
        {
            if (Child(item, "acl") is not { ValueKind: JsonValueKind.Array } acl) yield break;
            foreach (var entry in acl.EnumerateArray())
            {
                if (Text(entry, "entity") is not { } entity || MemberFor(entity, projectId, Text(bucket, "projectNumber")) is not { } member) continue;
                var owner = Text(entry, "role") == "OWNER";
                if (ToGrant(new Reader(member, owner ? "owner" : "reader", owner ? "admin" : "read", false), "gcs-file-permission", ObjectPublic, $"gs://{name}/{path}") is { } grant)
                {
                    yield return grant;
                }
            }
        }
    }

    /// <summary>Turns a name from a file's own permissions, such as "user-a@example.com", into the form policies use.</summary>
    internal static string? MemberFor(string entity, string projectId, string? projectNumber)
    {
        if (entity is "allUsers" or "allAuthenticatedUsers") return entity;
        foreach (var (prefix, kind) in new[] { ("project-owners-", "projectOwner"), ("project-editors-", "projectEditor"), ("project-viewers-", "projectViewer") })
        {
            if (entity.StartsWith(prefix, StringComparison.Ordinal)) return $"{kind}:{(entity[prefix.Length..] == projectNumber ? projectId : entity[prefix.Length..])}";
        }

        var dash = entity.IndexOf('-');
        if (dash <= 0) return null;
        var (type, name) = (entity[..dash], entity[(dash + 1)..]);
        return type switch
        {
            "user" => name.EndsWith(".gserviceaccount.com", StringComparison.OrdinalIgnoreCase) ? $"serviceAccount:{name}" : $"user:{name}",
            "group" or "domain" => $"{type}:{name}",
            _ => null,
        };
    }

    private static string PageParameter(string? token) => token is null ? string.Empty : $"&pageToken={Uri.EscapeDataString(token)}";

    private static IEnumerable<JsonElement> Items(JsonElement root) =>
        Child(root, "items") is { ValueKind: JsonValueKind.Array } items ? items.EnumerateArray() : [];

    private static JsonElement Child(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var child) ? child : default;

    private static string? Text(JsonElement parent, string name) =>
        Child(parent, name) is { ValueKind: JsonValueKind.String } value && value.GetString() is { Length: > 0 } text ? text : null;

    private static bool IsTrue(JsonElement parent, string name) => Child(parent, name).ValueKind == JsonValueKind.True;

    private static ConnectorInventory BuildFixtureInventory(string sourceId, string region)
    {
        var now = DateTimeOffset.UtcNow;
        var staleIso = now.AddDays(-215).ToString("O");
        var recentIso = now.AddDays(-5).ToString("O");

        var principals = new List<PrincipalRecord>
        {
            new("gcp:principal:allUsers", "Anonymous Internet (allUsers)", "anonymous", External: true, BroadScope: true),
            new("gcp:serviceAccount:analytics-etl@au-agency.iam.gserviceaccount.com", "analytics-etl@au-agency.iam.gserviceaccount.com", "service-principal", External: false, BroadScope: false),
            new("gcp:group:data-engineering@agency.gov.au", "data-engineering@agency.gov.au", "group", External: false, BroadScope: false, MemberIds: ["gcp:user:liam.patel@agency.gov.au"]),
            new("gcp:user:liam.patel@agency.gov.au", "Liam Patel", "user", External: false, BroadScope: false),
        };

        var stagingRepoId = "gcs:bucket:au-agency-analytics-staging";
        var vaultRepoId = "gcs:bucket:au-agency-cmek-vault";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: stagingRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GcsBucket,
                Name: "gs://au-agency-analytics-staging",
                Location: "gs://au-agency-analytics-staging",
                Kind: "gcs-bucket",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["location"] = region, ["publicAccessPrevention"] = "inherited" },
                Grants:
                [
                    new AccessGrant(
                        Id: "gcs-fix-pub",
                        PrincipalId: "gcp:principal:allUsers",
                        PrincipalName: "Anonymous Internet (allUsers)",
                        PrincipalType: "anonymous",
                        Permission: "read",
                        Mechanism: "bucket-policy-public",
                        TargetResourceId: stagingRepoId,
                        Summary: "GCS IAM grants allUsers (roles/storage.objectViewer) on gs://au-agency-analytics-staging",
                        External: true,
                        Anonymous: true),
                    new AccessGrant(
                        Id: "gcs-fix-grp",
                        PrincipalId: "gcp:group:data-engineering@agency.gov.au",
                        PrincipalName: "data-engineering@agency.gov.au",
                        PrincipalType: "group",
                        Permission: "write",
                        Mechanism: "gcs-iam-binding",
                        TargetResourceId: stagingRepoId,
                        Summary: "GCS IAM role roles/storage.objectAdmin granted to data-engineering@agency.gov.au",
                        External: false,
                        Anonymous: false),
                ],
                Region: region,
                EncryptionDetails: "Google-managed AES-256 encryption at rest",
                PublicAccessReason: "GCS IAM binding grants 'allUsers' role 'roles/storage.objectViewer'",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: vaultRepoId,
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GcsBucket,
                Name: "gs://au-agency-cmek-vault",
                Location: "gs://au-agency-cmek-vault",
                Kind: "gcs-bucket",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["location"] = region, ["publicAccessPrevention"] = "enforced" },
                Grants:
                [
                    new AccessGrant(
                        Id: "gcs-fix-sa",
                        PrincipalId: "gcp:serviceAccount:analytics-etl@au-agency.iam.gserviceaccount.com",
                        PrincipalName: "analytics-etl@au-agency.iam.gserviceaccount.com",
                        PrincipalType: "service-principal",
                        Permission: "read",
                        Mechanism: "gcs-iam-binding",
                        TargetResourceId: vaultRepoId,
                        Summary: "GCS IAM role roles/storage.objectViewer granted to analytics-etl@au-agency.iam.gserviceaccount.com",
                        External: false,
                        Anonymous: false),
                ],
                Region: region,
                EncryptionDetails: "Cloud KMS CMEK (projects/au-agency/locations/australia-southeast1/keyRings/sovereign/cryptoKeys/vault)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "gcs:au-agency-analytics-staging:exports/FY26-Payroll-TFN-Export.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GcsBucket,
                RepositoryId: stagingRepoId,
                RepositoryName: "gs://au-agency-analytics-staging",
                CanonicalUri: "gs://au-agency-analytics-staging/exports/FY26-Payroll-TFN-Export.csv",
                Name: "FY26-Payroll-TFN-Export.csv",
                Path: "exports/FY26-Payroll-TFN-Export.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.PayrollTfnExportCsv).Length,
                LastModifiedAt: staleIso,
                OwnerPrincipalId: "gcp:user:liam.patel@agency.gov.au",
                OwnerDisplayName: "Liam Patel",
                DeclaredLabel: null,
                Grants: [],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcs:analytics:payroll" }),
            new(
                Id: "gcs:au-agency-analytics-staging:health/citizen-intake-health.csv",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GcsBucket,
                RepositoryId: stagingRepoId,
                RepositoryName: "gs://au-agency-analytics-staging",
                CanonicalUri: "gs://au-agency-analytics-staging/health/citizen-intake-health.csv",
                Name: "citizen-intake-health.csv",
                Path: "health/citizen-intake-health.csv",
                MimeType: "text/csv",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.CitizenIntakeHealthCsv).Length,
                LastModifiedAt: recentIso,
                OwnerPrincipalId: "gcp:user:liam.patel@agency.gov.au",
                OwnerDisplayName: "Liam Patel",
                DeclaredLabel: null,
                Grants: [],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcs:analytics:health" }),
            new(
                Id: "gcs:au-agency-cmek-vault:public/agency-faq.txt",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.GcsBucket,
                RepositoryId: vaultRepoId,
                RepositoryName: "gs://au-agency-cmek-vault",
                CanonicalUri: "gs://au-agency-cmek-vault/public/agency-faq.txt",
                Name: "agency-faq.txt",
                Path: "public/agency-faq.txt",
                MimeType: "text/plain",
                SizeBytes: FixturePayloads.Utf8(FixturePayloads.PublicAgencyFaq).Length,
                LastModifiedAt: recentIso,
                OwnerPrincipalId: null,
                OwnerDisplayName: null,
                DeclaredLabel: PspfLevels.Official,
                Grants: [],
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcs:vault:faq" }),
        };

        return new ConnectorInventory(
            SourceId: sourceId,
            ConnectorType: ConnectorTypes.GcsBucket,
            Mode: "fixture",
            CollectedAt: DateTimeOffset.UtcNow.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);
}
