using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Read-only Google BigQuery Warehouse Sampler.
/// Uses ONLY HTTP GET BigQuery REST API v2 endpoints (datasets, dataset ACL/location metadata,
/// tables, and bounded tabledata.list ?maxResults=N) with ZERO SQL query jobs or query scan billing.
/// Detects allUsers/allAuthenticatedUsers/domain dataset ACLs and offshore US/EU dataset locations
/// under Privacy Act APP 8.1, converting sampled rows into row-isolated .jsonl.
/// </summary>
public sealed class BigQueryWarehouseConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.BigQueryWarehouse;

    public bool ObservesLocation => true;

    private const string TokenVariable = "RIFFLE_BIGQUERY_TOKEN";

    /// <summary>Roles that let someone read rows, for when Google will not say what a role allows.</summary>
    private static readonly HashSet<string> RolesThatRead = new(StringComparer.Ordinal)
    {
        "roles/bigquery.admin", "roles/bigquery.dataOwner", "roles/bigquery.dataEditor", "roles/bigquery.dataViewer", "roles/owner", "roles/editor", "roles/viewer",
    };

    private readonly GoogleTokenProvider _tokens = new();

    private static readonly Dictionary<string, string> FixtureContentMap = new(StringComparer.Ordinal)
    {
        ["bq:offshore:grants"] =
            "{\"order_id\":\"865 414 088\",\"applicant_tfn\":\"123 456 782\",\"medicare_number\":\"2428 77910 1\",\"dataset_loc\":\"US\"}\n",
        ["bq:domain:payroll"] =
            "{\"classification\":\"PROTECTED // PERSONAL PRIVACY\",\"payroll_bsb\":\"062-000\",\"payroll_account\":\"10482931\",\"sync_dsn\":\"postgresql://bq_etl:S3cur3Bq99!@pg-syd.internal:5432/payroll\"}\n",
        ["bq:group:suppliers"] =
            "{\"classification\":\"OFFICIAL: Sensitive\",\"supplier_abn\":\"51 824 753 556\",\"export_aws_key\":\"AKIA5RFL9K2M4P7W8X3Q\"}\n",
        ["bq:clean:secops"] =
            "{\"metric_date\":\"2026-12-25\",\"location\":\"australia-southeast1\",\"policy_tag\":\"au_pii_restricted\",\"rows_scanned\":12400}\n",
    };

    public static Uri ResolveApiBase(SourceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.EndpointUrl))
        {
            return new Uri("https://bigquery.googleapis.com/");
        }

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(settings.EndpointUrl);
    }

    public static string NormaliseBigQueryLocation(string? rawLocation)
    {
        if (string.IsNullOrWhiteSpace(rawLocation)) return "unknown";
        var trimmed = rawLocation.Trim();
        return trimmed.ToUpperInvariant() switch
        {
            "US" => "us-multi-region",
            "EU" => "eu-multi-region",
            _ => trimmed.ToLowerInvariant(),
        };
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "BigQuery", async client =>
        {
            var project = GoogleIam.RequireProject(context.Source.Settings);
            var server = ResolveApiBase(context.Source.Settings);
            var (token, identity) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.CloudReadScope, TokenVariable, cancellationToken);
            return new Question(server, () => CreateGetRequest(new Uri(server, $"bigquery/v2/projects/{Uri.EscapeDataString(project)}/datasets?maxResults=1"), token), identity);
        }, cancellationToken);

    public async Task<ConnectorInventory> DiscoverAsync(
        ConnectorContext context,
        CancellationToken cancellationToken = default)
    {
        if (IsFixtureMode(context.Source.Settings))
        {
            return BuildFixtureInventory(context.Source);
        }

        var now = DateTimeOffset.UtcNow.ToString("O");
        var projectId = GoogleIam.RequireProject(context.Source.Settings);
        var apiBase = ResolveApiBase(context.Source.Settings);
        var settings = context.Source.Settings;
        var allowlist = settings.IncludeSites is { Count: > 0 } sites
            ? new HashSet<string>(sites.Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()), StringComparer.OrdinalIgnoreCase)
            : null;

        using var client = context.CreateHttpClient();
        var (token, _) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.CloudReadScope, TokenVariable, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var iam = new GoogleIam(projectId, (method, url, scope, json, ct) => RetryHelper.SendWithRetryAsync(
            client,
            () => Authorised(new HttpRequestMessage(method, url) { Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/json") }, token).ForCoverage(scope),
            cancellationToken: ct));
        await iam.LoadProjectAsync(cancellationToken);
        var throughProject = await iam.HoldersAsync(iam.ProjectBindings, "bigquery.tables.getData", RolesThatRead, api, cancellationToken);

        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();
        var root = $"bigquery/v2/projects/{Uri.EscapeDataString(projectId)}/datasets";
        var pageToken = NextPage.Token("pageToken", static page => page.Text("nextPageToken"));

        await foreach (var listed in api.ListAsync(new Uri(apiBase, $"{root}?maxResults=1000"), PagedApi.In("datasets"), pageToken, cancellationToken, required: true))
        {
            if (listed.Object("datasetReference")?.Text("datasetId") is not { } datasetId || allowlist?.Contains(datasetId) == false) continue;
            var datasetPath = $"{root}/{Uri.EscapeDataString(datasetId)}";
            if (await api.GetAsync(new Uri(apiBase, datasetPath), cancellationToken) is not { } dataset) continue;

            var location = dataset.Text("location") is { } stated ? NormaliseBigQueryLocation(stated) : "unknown";
            var repoId = $"bq:{context.Source.Id}:{projectId}:{datasetId}";
            var repoName = $"BigQuery Dataset: {projectId}.{datasetId} ({location})";
            var grants = dataset.Array("access").Select(ToGrant).OfType<AccessGrant>()
                .Concat(throughProject.Select(holder => Grant(holder.Who, holder.Role, "gcp-project-role", "read")))
                .DistinctBy(static g => (g.PrincipalId, g.Mechanism))
                .ToList();
            var isPublic = grants.Any(static g => g.Anonymous);

            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.BigQueryWarehouse,
                Name: repoName,
                Location: $"bigquery://{projectId}/{datasetId}",
                Kind: "bigquery-dataset",
                Encrypted: true,
                PublicAccessEnabled: isPublic,
                Managed: true,
                Tags: new Dictionary<string, string> { ["project"] = projectId, ["dataset"] = datasetId, ["region"] = location },
                Grants: grants,
                Region: location,
                EncryptionDetails: "Google-managed AES-256 / Cloud KMS encryption",
                PublicAccessReason: isPublic ? $"BigQuery dataset '{datasetId}' is open to anyone" : null));

            await foreach (var table in api.ListAsync(new Uri(apiBase, $"{datasetPath}/tables?maxResults=1000"), PagedApi.In("tables"), pageToken, cancellationToken))
            {
                if (api.IsFull(assets.Count, "tables")) break;
                // A view shows data held in tables, and reading one would run a query that costs money.
                if ((table.Text("type") ?? "TABLE") != "TABLE" || table.Object("tableReference")?.Text("tableId") is not { } tableId) continue;
                assets.Add(new DiscoveredAsset(
                    Id: $"bq:{context.Source.Id}:{projectId}:{datasetId}:{tableId}",
                    CanonicalUri: $"bigquery://{projectId}/{datasetId}/{tableId}",
                    SourceId: context.Source.Id,
                    ConnectorType: ConnectorTypes.BigQueryWarehouse,
                    RepositoryId: repoId,
                    RepositoryName: repoName,
                    Name: $"{datasetId}-{tableId}.jsonl".ToLowerInvariant(),
                    Path: $"/{projectId}/{datasetId}/{tableId}.jsonl",
                    MimeType: "application/x-ndjson",
                    SizeBytes: 0,
                    LastModifiedAt: string.Empty,
                    Grants: [],
                    OwnerDisplayName: $"BigQuery Dataset: {projectId}.{datasetId}",
                    Encrypted: true,
                    Metadata: new Dictionary<string, string>
                    {
                        ["projectId"] = projectId,
                        ["datasetId"] = datasetId,
                        ["tableId"] = tableId,
                        ["region"] = location,
                    }));
            }

            if (api.IsFull(assets.Count, "tables")) break;

            AccessGrant? ToGrant(JsonElement entry)
            {
                // Other entries let a view, routine or dataset read this one. They name no one.
                var member = entry.Text("specialGroup") switch
                {
                    "projectOwners" => $"projectOwner:{projectId}",
                    "projectWriters" => $"projectEditor:{projectId}",
                    "projectReaders" => $"projectViewer:{projectId}",
                    { } group => group,
                    null when entry.Text("userByEmail") is { } person => person.EndsWith(".gserviceaccount.com", StringComparison.OrdinalIgnoreCase) ? $"serviceAccount:{person}" : $"user:{person}",
                    null when entry.Text("groupByEmail") is { } group => $"group:{group}",
                    null when entry.Text("domain") is { } domain => $"domain:{domain}",
                    null => entry.Text("iamMember"),
                };
                if (member is null || entry.Text("role") is not { } role || role == "roles/bigquery.metadataViewer" || iam.PrincipalFor(member) is not { } who) return null;
                return Grant(who, role, "bq-dataset-access", role is "OWNER" or "roles/bigquery.dataOwner" ? "admin" : role is "WRITER" or "roles/bigquery.dataEditor" ? "write" : "read");
            }

            AccessGrant Grant(PrincipalRecord who, string role, string mechanism, string permission) => new(
                $"{mechanism}:{datasetId}:{who.Id}", who.Id, who.DisplayName, who.Type, permission, mechanism, repoId, $"{who.DisplayName} holds {role}",
                External: who.External, Anonymous: who.Type == "anonymous", LinkScope: who.Type == "anonymous" ? "anonymous" : null);
        }

        return new ConnectorInventory(
            ConnectorTypes.BigQueryWarehouse, context.Source.Id, "live", now, iam.Principals.ToList(), repositories, assets, []);
    }

    public async Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(maxBytes, 1024, 16 * 1024 * 1024);

        if (asset.Metadata is { } row && row.TryGetValue("datasetId", out var datasetId) && row.TryGetValue("tableId", out var tableId) && !IsFixtureMode(context.Source.Settings))
        {
            using var client = context.CreateHttpClient();
            var (token, _) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.CloudReadScope, TokenVariable, cancellationToken);
            var table = $"bigquery/v2/projects/{Uri.EscapeDataString(row["projectId"])}/datasets/{Uri.EscapeDataString(datasetId)}/tables/{Uri.EscapeDataString(tableId)}";
            var sample = Encoding.UTF8.GetBytes(await ReadRowsAsync(client, new Uri(ResolveApiBase(context.Source.Settings), table), token, asset, context.SampleRows, bounded, cancellationToken));
            return sample.Length <= bounded ? sample : sample[..bounded];
        }

        if (asset.Metadata is not null &&
            asset.Metadata.TryGetValue("fixtureKey", out var fKey) &&
            FixtureContentMap.TryGetValue(fKey, out var fixtureBody))
        {
            var raw = FixturePayloads.Utf8(fixtureBody);
            return raw.Length <= bounded ? raw : raw[..bounded];
        }

        return [];
    }

    /// <summary>Lists the first rows of a table. This runs no query, so it is free.</summary>
    private static async Task<string> ReadRowsAsync(HttpClient client, Uri table, string token, DiscoveredAsset asset, int wanted, int maxCharacters, CancellationToken ct)
    {
        using var about = await GetAsync(table);
        var columns = about.RootElement.Object("schema")?.Array("fields").ToList() ?? [];
        var text = new StringBuilder();
        var rows = 0;
        long? held = null;
        string? next = null;
        do
        {
            using var page = await GetAsync(new Uri($"{table}/data?maxResults={wanted - rows}{(next is null ? string.Empty : $"&pageToken={Uri.EscapeDataString(next)}")}"));
            held ??= long.TryParse(page.RootElement.Text("totalRows"), out var total) ? total : null; // A number, sent as text.
            foreach (var row in page.RootElement.Array("rows"))
            {
                if (rows == wanted || text.Length >= maxCharacters) break;
                using var line = new MemoryStream();
                using (var writer = new Utf8JsonWriter(line)) WriteRecord(writer, columns, row);
                text.Append(Encoding.UTF8.GetString(line.ToArray())).Append('\n');
                rows++;
            }

            next = page.RootElement.Text("pageToken");
        }
        while (!string.IsNullOrEmpty(next) && rows < wanted && text.Length < maxCharacters);

        if (!string.IsNullOrEmpty(next)) asset.MarkSampled();
        asset.CountRows(rows, held);
        return text.ToString();

        async Task<JsonDocument> GetAsync(Uri uri)
        {
            using var response = await RetryHelper.SendWithRetryAsync(client, () => CreateGetRequest(uri, token).ForCoverage(CoverageScopes.Content), cancellationToken: ct);
            response.EnsureSuccessStatusCode();
            return JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        }
    }

    /// <summary>
    /// Writes a row with the name of each column. BigQuery sends only the values, as {"f":[{"v":...}]}, with a
    /// record inside a record in the same way.
    /// </summary>
    private static void WriteRecord(Utf8JsonWriter writer, List<JsonElement> columns, JsonElement record)
    {
        writer.WriteStartObject();
        var place = 0;
        foreach (var cell in record.Array("f"))
        {
            var column = place < columns.Count ? columns[place] : default;
            writer.WritePropertyName((column.ValueKind == JsonValueKind.Object ? column.Text("name") : null) ?? $"col_{place}");
            place++;
            WriteValue(writer, column, cell.ValueKind == JsonValueKind.Object && cell.TryGetProperty("v", out var value) ? value : default);
        }

        writer.WriteEndObject();
    }

    private static void WriteValue(Utf8JsonWriter writer, JsonElement column, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in value.EnumerateArray()) WriteValue(writer, column, item.ValueKind == JsonValueKind.Object && item.TryGetProperty("v", out var inner) ? inner : item);
                writer.WriteEndArray();
                break;
            case JsonValueKind.Object:
                WriteRecord(writer, column.ValueKind == JsonValueKind.Object ? column.Array("fields").ToList() : [], value);
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(value.GetString());
                break;
            default:
                writer.WriteNullValue();
                break;
        }
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string token)
    {
        var req = Authorised(new HttpRequestMessage(HttpMethod.Get, uri), token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    private static HttpRequestMessage Authorised(HttpRequestMessage request, string token)
    {
        request.Headers.UserAgent.ParseAdd("Riffle-Sovereign-DSPM/1.0");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static bool IsFixtureMode(SourceSettings settings) => SourceModes.IsSample(settings.Mode);

    private static ConnectorInventory BuildFixtureInventory(DataSourceConfig source)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sourceId = source.Id;
        var onshoreRegion = string.IsNullOrWhiteSpace(source.Settings.Region) ? "australia-southeast1" : source.Settings.Region.Trim();

        var allUsers = new PrincipalRecord("gcp:allUsers", "GCP allUsers (Public Internet)", "anonymous", External: true, BroadScope: true);
        var analystUser = new PrincipalRecord("gcp:user:liam.patel", "Liam Patel (Data Scientist)", "user", Email: "liam.patel@agency.gov.au");
        var domainGroup = new PrincipalRecord("gcp:domain:agency.gov.au", "Domain: agency.gov.au (All Staff)", "group", MemberIds: [analystUser.Id], BroadScope: true);
        var financeGroup = new PrincipalRecord("gcp:group:finance-analysts", "finance-analysts@agency.gov.au", "group", Email: "finance-analysts@agency.gov.au", MemberIds: [analystUser.Id], BroadScope: true);
        var secOps = new PrincipalRecord("gcp:sa:secops-bq-ro", "secops-bq-ro@agency-au.iam.gserviceaccount.com", "service-principal", BroadScope: false);

        var offshoreRepoId = $"bq:{sourceId}:us-public-grants";
        var sydRepoId = $"bq:{sourceId}:syd-sovereign";

        var pubGrants = new List<AccessGrant>
        {
            new("bq-fix-pub", allUsers.Id, allUsers.DisplayName, allUsers.Type, "READER", "bq-dataset-allusers", offshoreRepoId,
                "Offshore US multi-region BigQuery dataset grants READER to allUsers", External: true, Anonymous: true, LinkScope: "anonymous"),
        };
        var domGrants = new List<AccessGrant>
        {
            new("bq-fix-dom", domainGroup.Id, domainGroup.DisplayName, domainGroup.Type, "READER", "bq-dataset-domain", sydRepoId,
                "BigQuery dataset grants READER to entire agency.gov.au domain", LinkScope: "organization"),
        };
        var grpGrants = new List<AccessGrant>
        {
            new("bq-fix-grp", financeGroup.Id, financeGroup.DisplayName, financeGroup.Type, "READER", "bq-dataset-group", sydRepoId,
                "Broad finance analyst group has unmasked READER access to supplier credentials"),
        };
        var secGrants = new List<AccessGrant>
        {
            new("bq-fix-sec", secOps.Id, secOps.DisplayName, secOps.Type, "READER", "bq-dataset-scoped", sydRepoId,
                "Scoped SecOps service account with Data Catalog Policy Tags active"),
        };

        var repositories = new List<RepositoryRecord>
        {
            new(offshoreRepoId, sourceId, ConnectorTypes.BigQueryWarehouse, "BigQuery Dataset: agency-au.public_grants_us (US Multi-Region)",
                "bigquery://agency-au/public_grants_us", "bigquery-dataset", true, true, false,
                new Dictionary<string, string> { ["project"] = "agency-au", ["region"] = "us-multi-region" },
                pubGrants, Region: "us-multi-region", EncryptionDetails: "Google-managed encryption (US multi-region)", PublicAccessReason: "Dataset ACL grants READER to allUsers"),
            new(sydRepoId, sourceId, ConnectorTypes.BigQueryWarehouse, "BigQuery Dataset: agency-au.syd_sovereign (australia-southeast1)",
                "bigquery://agency-au/syd_sovereign", "bigquery-dataset", true, false, true,
                new Dictionary<string, string> { ["project"] = "agency-au", ["region"] = onshoreRegion },
                secGrants, Region: onshoreRegion, EncryptionDetails: "Cloud KMS CMEK (Sydney australia-southeast1)"),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: $"bq:{sourceId}:public-grants",
                CanonicalUri: "bigquery://agency-au/public_grants_us/applicants",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.BigQueryWarehouse,
                RepositoryId: offshoreRepoId,
                RepositoryName: repositories[0].Name,
                Name: "public_grants_us-applicants.jsonl",
                Path: "/agency-au/public_grants_us/applicants.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["bq:offshore:grants"]).Length,
                LastModifiedAt: now,
                Grants: pubGrants,
                OwnerDisplayName: "BigQuery Dataset: agency-au.public_grants_us",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "bq:offshore:grants", ["region"] = "us-multi-region" }),
            new(
                Id: $"bq:{sourceId}:syd-payroll",
                CanonicalUri: "bigquery://agency-au/syd_sovereign/payroll_banking",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.BigQueryWarehouse,
                RepositoryId: sydRepoId,
                RepositoryName: repositories[1].Name,
                Name: "syd_hr-payroll_banking.jsonl",
                Path: "/agency-au/syd_sovereign/payroll_banking.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["bq:domain:payroll"]).Length,
                LastModifiedAt: now,
                Grants: domGrants,
                OwnerDisplayName: "BigQuery Dataset: agency-au.syd_sovereign",
                DeclaredLabel: "OFFICIAL",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "bq:domain:payroll", ["region"] = onshoreRegion }),
            new(
                Id: $"bq:{sourceId}:syd-suppliers",
                CanonicalUri: "bigquery://agency-au/syd_sovereign/suppliers",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.BigQueryWarehouse,
                RepositoryId: sydRepoId,
                RepositoryName: repositories[1].Name,
                Name: "syd_finance-suppliers.jsonl",
                Path: "/agency-au/syd_sovereign/suppliers.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["bq:group:suppliers"]).Length,
                LastModifiedAt: now,
                Grants: grpGrants,
                OwnerDisplayName: "BigQuery Dataset: agency-au.syd_sovereign",
                DeclaredLabel: PspfLevels.OfficialSensitive,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "bq:group:suppliers", ["region"] = onshoreRegion }),
            new(
                Id: $"bq:{sourceId}:syd-secops",
                CanonicalUri: "bigquery://agency-au/syd_sovereign/masked_metrics",
                SourceId: sourceId,
                ConnectorType: ConnectorTypes.BigQueryWarehouse,
                RepositoryId: sydRepoId,
                RepositoryName: repositories[1].Name,
                Name: "syd_secops-masked_metrics.jsonl",
                Path: "/agency-au/syd_sovereign/masked_metrics.jsonl",
                MimeType: "application/x-ndjson",
                SizeBytes: FixturePayloads.Utf8(FixtureContentMap["bq:clean:secops"]).Length,
                LastModifiedAt: now,
                Grants: secGrants,
                OwnerDisplayName: "BigQuery Dataset: agency-au.syd_sovereign",
                DeclaredLabel: PspfLevels.Official,
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "bq:clean:secops", ["region"] = onshoreRegion }),
        };

        return new ConnectorInventory(
            ConnectorTypes.BigQueryWarehouse,
            sourceId,
            "fixture",
            now,
            [allUsers, analystUser, domainGroup, financeGroup, secOps],
            repositories,
            assets,
            [
                "BigQuery dataset agency-au.public_grants_us is hosted in US multi-region and grants READER to allUsers.",
            ]);
    }
}
