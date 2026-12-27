using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly read-only Google Cloud Firestore Posture &amp; Bounded Document Sampler.
/// Calls ONLY <c>GET /v1/projects/{project}/databases</c> (checking <c>locationId</c> residency under APP 8.1 and CMEK)
/// and bounded <c>GET /v1/projects/{project}/databases/{db}/documents/{collection}?pageSize=N</c> flattening
/// Firestore typed <c>fields</c> (<c>stringValue</c>, <c>integerValue</c>, <c>mapValue</c>, <c>arrayValue</c>) into <c>.jsonl</c>.
/// Never writes, patches, or deletes Firestore documents.
/// </summary>
public sealed class GcpFirestoreConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GcpFirestore;

    public bool ObservesLocation => true;

    private const string TokenVariable = "RIFFLE_GCP_FIRESTORE_TOKEN";

    /// <summary>Roles that let someone read documents, for when Google will not say what a role allows.</summary>
    private static readonly HashSet<string> RolesThatRead = new(StringComparer.Ordinal)
    {
        "roles/datastore.owner", "roles/datastore.user", "roles/datastore.viewer", "roles/firebase.admin", "roles/owner", "roles/editor", "roles/viewer",
    };

    private readonly GoogleTokenProvider _tokens = new();

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["fs:offshore:grants"] =
                "{\"collection\":\"grants_applicants\",\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"fallback_dsn\":\"postgresql://fs_grants:S3cur3Fs99!@pg-syd.internal:5432/grants\"}\n" +
                "{\"collection\":\"grants_applicants\",\"order_id\":\"865 414 088\",\"state\":\"VIC\",\"status\":\"submitted\"}\n",
            ["fs:broad:payroll"] =
                "{\"collection\":\"payroll_profiles\",\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"bsb\":\"062-000\",\"bank_account\":\"10482931\",\"aws_access_key_id\":\"AKIA3X9Q7M2N4P8R6T1W\"}\n",
            ["fs:ext:suppliers"] =
                "{\"collection\":\"supplier_contacts\",\"classification\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"webhook_secret\":\"whsec_aB2cD4eF6gH8jK0lM2nP4qR6sT8uV0wX\"}\n",
            ["fs:clean:secops"] =
                "{\"collection\":\"audit_config\",\"region\":\"australia-southeast1\",\"cmek_enabled\":true,\"rules_strict\":true}\n",
        };

    public static Uri ResolveBaseUri(SourceSettings settings)
    {
        var raw = string.IsNullOrWhiteSpace(settings.EndpointUrl)
            ? "https://firestore.googleapis.com"
            : settings.EndpointUrl.Trim().TrimEnd('/');

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(raw);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Firestore", async client =>
        {
            var project = GoogleIam.RequireProject(context.Source.Settings);
            var server = ResolveBaseUri(context.Source.Settings);
            var (token, identity) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.FirestoreScope, TokenVariable, cancellationToken);
            return new Question(server, () => CreateGetRequest(new Uri(server, $"/v1/projects/{Uri.EscapeDataString(project)}/databases"), token), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(ConnectorContext context, CancellationToken cancellationToken = default)
    {
        var settings = context.Source.Settings;
        var mode = SourceModes.IsSample(settings.Mode) ? SourceModes.Sample : SourceModes.Live;
        if (mode == "fixture")
        {
            return BuildFixtureInventory(context.Source);
        }

        var baseUri = ResolveBaseUri(settings);
        using var client = CreateHttpClient(context);
        var projectId = GoogleIam.RequireProject(settings);
        var now = DateTimeOffset.UtcNow.ToString("O");
        var (token, _) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.FirestoreScope, TokenVariable, cancellationToken);
        var (cloudToken, _) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.CloudReadScope, TokenVariable, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var iam = new GoogleIam(projectId, (method, url, scope, json, ct) => RetryHelper.SendWithRetryAsync(
            client, () => WithBody(CreateGetRequest(new Uri(url), cloudToken), method, json).ForCoverage(scope), cancellationToken: ct));
        await iam.LoadProjectAsync(cancellationToken);
        var holders = await iam.HoldersAsync(iam.ProjectBindings, "datastore.entities.get", RolesThatRead, api, cancellationToken);

        var named = (settings.TableAllowlist ?? settings.IncludeSites ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        await foreach (var database in api.ListAsync(new Uri(baseUri, $"/v1/projects/{Uri.EscapeDataString(projectId)}/databases"), PagedApi.In("databases"), NextPage.None, cancellationToken, required: true))
        {
            if (database.Text("name") is not { } fullName) continue;
            var databaseId = fullName.Split('/')[^1];
            if (database.Text("type") == "DATASTORE_MODE")
            {
                api.Missed(CoverageScopes.Inventory, $"The database {databaseId} is in Datastore mode, which Riffle does not read");
                continue;
            }

            var location = database.Text("locationId")?.ToLowerInvariant();
            var kmsKey = database.Object("cmekConfig")?.Text("kmsKeyName");
            var documents = $"/v1/projects/{Uri.EscapeDataString(projectId)}/databases/{Uri.EscapeDataString(databaseId)}/documents";

            var collections = named;
            if (named.Count == 0)
            {
                collections = [];
                static string Ask(string? page) => page is null ? """{"pageSize":300}""" : $"{{\"pageSize\":300,\"pageToken\":\"{JsonEncodedText.Encode(page)}\"}}";
                var list = new Uri(baseUri, $"{documents}:listCollectionIds");
                await foreach (var collection in api.QueryAsync(
                    list, Ask(null), (uri, body) => WithBody(CreateGetRequest(uri, token), HttpMethod.Post, body), PagedApi.In("collectionIds"),
                    page => page.Text("nextPageToken") is { Length: > 0 } next ? (list, Ask(next)) : null, cancellationToken))
                {
                    if (collection.GetString() is { } id) collections.Add(id);
                }
            }

            foreach (var collection in collections)
            {
                if (api.IsFull(assets.Count, "collections")) break;
                var path = $"{documents}/{Uri.EscapeDataString(collection)}";
                var isOpen = await IsOpenToAnyoneAsync(client, new Uri(baseUri, $"{path}?pageSize=1"), cancellationToken);
                var repoId = $"gcp-fs:{location}:{databaseId}:{collection}";
                var repoName = $"firestore://{projectId}/{databaseId}/{collection}";
                var grants = holders
                    .DistinctBy(static h => h.Who.Id)
                    .Select(h => Grant(h.Who, "gcp-project-role", $"{h.Who.DisplayName} holds {h.Role}"))
                    .ToList();
                if (isOpen && iam.PrincipalFor("allUsers") is { } anyone) grants.Add(Grant(anyone, "firestore-open-rules", "The security rules let anyone read this collection without signing in"));

                repositories.Add(new RepositoryRecord(
                    Id: repoId,
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.GcpFirestore,
                    Name: repoName,
                    Location: $"{fullName}/documents/{collection}",
                    Kind: "gcp-firestore",
                    Encrypted: true,
                    PublicAccessEnabled: isOpen,
                    Managed: true,
                    Tags: new Dictionary<string, string> { ["region"] = location ?? "unknown", ["cmekEnabled"] = kmsKey is null ? "false" : "true" },
                    Grants: grants,
                    Region: location,
                    EncryptionDetails: kmsKey is null ? "Google-managed encryption (no CMEK)" : $"Cloud KMS CMEK ({kmsKey})",
                    PublicAccessReason: isOpen ? "Security rules allow reads without signing in" : null));

                var name = $"{Slugify($"{databaseId}-{collection}")}.jsonl";
                assets.Add(new DiscoveredAsset(
                    Id: $"gcp-fs:asset:{databaseId}:{collection}",
                    CanonicalUri: $"{repoName}/{name}",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.GcpFirestore,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: name,
                    Path: $"{projectId}/{databaseId}/{collection}/{name}",
                    MimeType: "application/x-ndjson",
                    SizeBytes: 0,
                    LastModifiedAt: string.Empty,
                    Grants: [],
                    OwnerDisplayName: projectId,
                    Encrypted: true,
                    Metadata: new Dictionary<string, string> { ["documentsPath"] = path, ["collection"] = collection }));

                AccessGrant Grant(PrincipalRecord who, string mechanism, string summary) => new(
                    $"{mechanism}:{databaseId}:{collection}:{who.Id}", who.Id, who.DisplayName, who.Type, "read", mechanism, repoId, summary,
                    External: who.External, Anonymous: who.Type == "anonymous", LinkScope: who.Type == "anonymous" ? "anonymous" : null);
            }
        }

        return new ConnectorInventory(ConnectorTypes.GcpFirestore, context.Source.Id, "live", now, iam.Principals.ToList(), repositories, assets, []);
    }

    /// <summary>Asks for one document without signing in, which only works if the security rules allow it.</summary>
    private static async Task<bool> IsOpenToAnyoneAsync(HttpClient client, Uri uri, CancellationToken cancellationToken)
    {
        using var response = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(uri, null).ForCoverage(CoverageRecorder.NotCounted), cancellationToken: cancellationToken);
        return response.IsSuccessStatusCode;
    }

    private static HttpRequestMessage WithBody(HttpRequestMessage request, HttpMethod method, string? json)
    {
        request.Method = method;
        if (json is not null) request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        return request;
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is { } item && item.TryGetValue("documentsPath", out var path) && !SourceModes.IsSample(context.Source.Settings.Mode))
        {
            using var client = CreateHttpClient(context);
            var (token, _) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.FirestoreScope, TokenVariable, cancellationToken);
            var text = new StringBuilder();
            var (documents, next) = (0, (string?)null);
            do
            {
                var uri = new Uri(ResolveBaseUri(context.Source.Settings), $"{path}?pageSize={Math.Min(LargestPage, context.SampleRows - documents)}{(next is null ? string.Empty : $"&pageToken={Uri.EscapeDataString(next)}")}");
                using var response = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(uri, token), cancellationToken: cancellationToken);
                response.EnsureSuccessStatusCode();
                var page = await response.Content.ReadAsStringAsync(cancellationToken);
                text.Append(FlattenFirestoreDocsToJsonl(item["collection"], page));
                using var answer = JsonDocument.Parse(page);
                documents += answer.RootElement.Array("documents").Count();
                next = answer.RootElement.Text("nextPageToken");
            }
            while (!string.IsNullOrEmpty(next) && documents < context.SampleRows && text.Length < maxBytes);

            if (!string.IsNullOrEmpty(next)) asset.MarkSampled();
            var sample = Encoding.UTF8.GetBytes(text.ToString());
            return sample.Length > maxBytes ? sample[..maxBytes] : sample;
        }

        if (asset.Metadata is not null &&
            asset.Metadata.TryGetValue("fixtureKey", out var key) &&
            FixtureContentMap.TryGetValue(key, out var fixture))
        {
            var bytes = Encoding.UTF8.GetBytes(fixture);
            return bytes.Length > maxBytes ? bytes[..maxBytes] : bytes;
        }

        return [];
    }

    /// <summary>The most documents that Firestore puts in one answer.</summary>
    private const int LargestPage = 300;

    internal static string FlattenFirestoreDocsToJsonl(string collection, string responseJson)
    {
        var sb = new StringBuilder(1024);
        using var doc = JsonDocument.Parse(responseJson);
        if (!doc.RootElement.TryGetProperty("documents", out var docs) || docs.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        foreach (var item in docs.EnumerateArray())
        {
            if (!item.TryGetProperty("fields", out var fields) || fields.ValueKind != JsonValueKind.Object) continue;
            using var ms = new MemoryStream(256);
            using (var w = new Utf8JsonWriter(ms))
            {
                w.WriteStartObject();
                w.WriteString("_collection", collection);
                foreach (var prop in fields.EnumerateObject())
                {
                    w.WritePropertyName(prop.Name);
                    WriteUnwrappedFirestoreValue(w, prop.Value, depth: 0);
                }
                w.WriteEndObject();
            }
            sb.AppendLine(Encoding.UTF8.GetString(ms.ToArray()));
        }

        return sb.ToString();
    }

    private static void WriteUnwrappedFirestoreValue(Utf8JsonWriter w, JsonElement val, int depth)
    {
        if (depth > 6 || val.ValueKind != JsonValueKind.Object)
        {
            w.WriteNullValue();
            return;
        }

        if (val.TryGetProperty("stringValue", out var sEl) && sEl.ValueKind == JsonValueKind.String)
        {
            w.WriteStringValue(sEl.GetString());
        }
        else if (val.TryGetProperty("integerValue", out var iEl))
        {
            w.WriteStringValue(iEl.ToString());
        }
        else if (val.TryGetProperty("doubleValue", out var dEl) && dEl.ValueKind == JsonValueKind.Number)
        {
            w.WriteNumberValue(dEl.GetDouble());
        }
        else if (val.TryGetProperty("booleanValue", out var bEl) && bEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            w.WriteBooleanValue(bEl.GetBoolean());
        }
        else if (val.TryGetProperty("mapValue", out var mEl) && mEl.TryGetProperty("fields", out var mf) && mf.ValueKind == JsonValueKind.Object)
        {
            w.WriteStartObject();
            foreach (var p in mf.EnumerateObject())
            {
                w.WritePropertyName(p.Name);
                WriteUnwrappedFirestoreValue(w, p.Value, depth + 1);
            }
            w.WriteEndObject();
        }
        else if (val.TryGetProperty("arrayValue", out var aEl) && aEl.TryGetProperty("values", out var av) && av.ValueKind == JsonValueKind.Array)
        {
            w.WriteStartArray();
            foreach (var e in av.EnumerateArray())
            {
                WriteUnwrappedFirestoreValue(w, e, depth + 1);
            }
            w.WriteEndArray();
        }
        else
        {
            w.WriteNullValue();
        }
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string? bearerToken)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(bearerToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        }
        return req;
    }

    private static string Slugify(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (char.IsLetterOrDigit(ch)) sb.Append(char.ToLowerInvariant(ch));
            else if (sb.Length > 0 && sb[^1] != '-') sb.Append('-');
        }
        var res = sb.ToString().Trim('-');
        return string.IsNullOrEmpty(res) ? "collection" : res;
    }

    private static HttpClient CreateHttpClient(ConnectorContext context)
    {
        var client = context.CreateHttpClient(allowAutoRedirect: false);
        client.Timeout = TimeSpan.FromSeconds(20);
        return client;
    }

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow;
        var recent = now.AddDays(-2).ToString("O");
        var stale = now.AddDays(-185).ToString("O");
        var configuredRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "australia-southeast1" : source.Settings.Region.Trim().ToLowerInvariant();
        var projectId = string.IsNullOrWhiteSpace(source.Settings.ProjectId) ? "au-agency-firestore-prod" : source.Settings.ProjectId.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("gcp-fs:principal:open-rules", "Unauthenticated Firestore Security Rules (allow read: if true)", "anonymous", External: true, BroadScope: true),
            new("gcp-fs:group:all-auth-firebase", "Firebase Authenticated Users (request.auth != null)", "group", External: false, BroadScope: true, MemberCount: 48),
            new("gcp-fs:principal:ext-partner", "External Supplier Portal Service Account", "group", External: true, BroadScope: false, MemberCount: 6),
            new("gcp-fs:sa:secops-cmek", "Service Account: secops-firestore-ro@au-agency.iam.gserviceaccount.com", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "gcp-fs:nam5:grants-applicants";
        const string payrollRepoId = "gcp-fs:australia-southeast1:payroll-profiles";
        const string supplierRepoId = "gcp-fs:australia-southeast2:supplier-contacts";
        const string secopsRepoId = "gcp-fs:australia-southeast1:audit-config";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                Name: $"firestore://{projectId}/(default)/grants_applicants",
                Location: $"projects/{projectId}/databases/(default)/documents/grants_applicants",
                Kind: "gcp-firestore",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["region"] = "nam5", ["cmekEnabled"] = "false" },
                Grants:
                [
                    new("fs-f1", "gcp-fs:principal:open-rules", "Unauthenticated Firestore Security Rules (allow read: if true)", "anonymous", "read", "firestore-open-rules", grantsRepoId, "Offshore nam5 US Firestore database allows unauthenticated read rules with no CMEK", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "nam5",
                EncryptionDetails: "Encrypted with a key that Google manages",
                PublicAccessReason: "Firestore Security Rules permit allow read: if true",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                Name: $"firestore://{projectId}/syd-prod/payroll_profiles",
                Location: $"projects/{projectId}/databases/syd-prod/documents/payroll_profiles",
                Kind: "gcp-firestore",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["cmekEnabled"] = "false" },
                Grants:
                [
                    new("fs-f2", "gcp-fs:group:all-auth-firebase", "Firebase Authenticated Users (request.auth != null)", "group", "read", "firestore-broad-auth", payrollRepoId, "Broad Firebase authenticated rule allows any logged-in user to read payroll profiles"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that Google manages",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: supplierRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                Name: $"firestore://{projectId}/mel-prod/supplier_contacts",
                Location: $"projects/{projectId}/databases/mel-prod/documents/supplier_contacts",
                Kind: "gcp-firestore",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = "australia-southeast2", ["cmekEnabled"] = "true" },
                Grants:
                [
                    new("fs-f3", "gcp-fs:principal:ext-partner", "External Supplier Portal Service Account", "group", "read", "firestore-external-sa", supplierRepoId, "External supplier service account granted collection read", External: true),
                ],
                Region: "australia-southeast2",
                EncryptionDetails: "Cloud KMS CMEK (australia-southeast2)",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                Name: $"firestore://{projectId}/syd-secops/audit_config",
                Location: $"projects/{projectId}/databases/syd-secops/documents/audit_config",
                Kind: "gcp-firestore",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["region"] = configuredRegion, ["cmekEnabled"] = "true" },
                Grants:
                [
                    new("fs-f4", "gcp-fs:sa:secops-cmek", "Service Account: secops-firestore-ro@au-agency.iam.gserviceaccount.com", "service-principal", "read", "firestore-readonly-get", secopsRepoId, "Hardened Sydney CMEK Firestore database with strict deny-default rules"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Cloud KMS CMEK (australia-southeast1)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "gcp-fs:asset:grants-applicants",
                CanonicalUri: $"firestore://{projectId}/(default)/grants_applicants/grants-applicants.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                RepositoryId: grantsRepoId,
                RepositoryName: $"firestore://{projectId}/(default)/grants_applicants",
                Name: "grants-applicants.jsonl",
                Path: $"{projectId}/(default)/grants_applicants/grants-applicants.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["fs:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "gcp-fs:asset:grants-applicants" }).ToList(),
                OwnerDisplayName: "Grants Mobile Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "fs:offshore:grants", ["region"] = "nam5" }),
            new(
                Id: "gcp-fs:asset:payroll-profiles",
                CanonicalUri: $"firestore://{projectId}/syd-prod/payroll_profiles/payroll-profiles.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                RepositoryId: payrollRepoId,
                RepositoryName: $"firestore://{projectId}/syd-prod/payroll_profiles",
                Name: "payroll-profiles.jsonl",
                Path: $"{projectId}/syd-prod/payroll_profiles/payroll-profiles.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["fs:broad:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "gcp-fs:asset:payroll-profiles" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "fs:broad:payroll", ["region"] = configuredRegion }),
            new(
                Id: "gcp-fs:asset:supplier-contacts",
                CanonicalUri: $"firestore://{projectId}/mel-prod/supplier_contacts/supplier-contacts.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                RepositoryId: supplierRepoId,
                RepositoryName: $"firestore://{projectId}/mel-prod/supplier_contacts",
                Name: "supplier-contacts.jsonl",
                Path: $"{projectId}/mel-prod/supplier_contacts/supplier-contacts.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["fs:ext:suppliers"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "gcp-fs:asset:supplier-contacts" }).ToList(),
                OwnerDisplayName: "Finance Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "fs:ext:suppliers", ["region"] = "australia-southeast2" }),
            new(
                Id: "gcp-fs:asset:audit-config",
                CanonicalUri: $"firestore://{projectId}/syd-secops/audit_config/audit-config.jsonl",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpFirestore,
                RepositoryId: secopsRepoId,
                RepositoryName: $"firestore://{projectId}/syd-secops/audit_config",
                Name: "audit-config.jsonl",
                Path: $"{projectId}/syd-secops/audit_config/audit-config.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["fs:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "gcp-fs:asset:audit-config" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "fs:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(ConnectorTypes.GcpFirestore, source.Id, "fixture", now.ToString("O"), principals, repositories, assets, []);
    }
}
