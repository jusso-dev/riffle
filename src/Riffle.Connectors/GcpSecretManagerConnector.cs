using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Riffle.Core.Models;

namespace Riffle.Connectors;

/// <summary>
/// Strictly metadata-only Google Cloud Secret Manager Control-Plane Posture &amp; IAM Policy Inspector.
/// In live mode, calls ONLY <c>GET /v1/projects/{project}/secrets</c> and <c>GET /v1/projects/{project}/secrets/{id}:getIamPolicy</c>.
/// It NEVER calls <c>:access</c> or <c>/versions/*/access</c> so secret payloads are never read.
/// Detects global <c>automatic</c> offshore replication under Privacy Act APP 8.1, <c>allUsers</c>/<c>allAuthenticatedUsers</c> IAM bindings,
/// missing CMEK encryption, missing rotation schedules, and accidental PII or credentials leaked in secret labels/annotations.
/// </summary>
public sealed class GcpSecretManagerConnector : IDataConnector
{
    public string ConnectorType => ConnectorTypes.GcpSecretMgr;

    public bool ObservesLocation => true;

    private const string TokenVariable = "RIFFLE_GCP_SECRET_TOKEN";

    /// <summary>Roles that let someone read a secret, for when Google will not say what a role allows.</summary>
    private static readonly HashSet<string> RolesThatRead = new(StringComparer.Ordinal)
    {
        "roles/secretmanager.admin", "roles/secretmanager.secretAccessor", "roles/owner",
    };

    private readonly GoogleTokenProvider _tokens = new();

    private static readonly IReadOnlyDictionary<string, string> FixtureContentMap =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["gcpsm:offshore:grants"] = """
                # PSPF: PROTECTED
                # GCP Secret Manager Control-Plane Posture Snapshot (Metadata & IAM Only; :access Never Invoked)
                SECRET_NAME=grants-staging-portal-creds
                PROJECT_ID=au-agency-grants-prod
                REPLICATION_MODE=automatic
                LOCATIONS=global
                CMEK_ENABLED=false
                ROTATION_ENABLED=false
                IAM_PUBLIC_BINDING=allUsers
                ANNOTATION_OWNER_TFN=123 456 782
                ANNOTATION_FALLBACK_DSN=postgresql://gcpsm_grants_ro:S3cur3GcpSm99!@pg-grants.internal:5432/grants
                LABEL_ORDER_ID=865 414 088
                """,
            ["gcpsm:ext:payroll"] = """
                # PSPF: OFFICIAL: Sensitive
                # GCP Secret Manager Control-Plane Posture Snapshot (Metadata & IAM Only; :access Never Invoked)
                SECRET_NAME=payroll-prod-disbursement
                PROJECT_ID=au-agency-payroll-prod
                REPLICATION_MODE=userManaged
                LOCATIONS=australia-southeast1
                CMEK_ENABLED=false
                ROTATION_ENABLED=false
                IAM_EXTERNAL_BINDING=domain:external-payroll-vendor.example
                ANNOTATION_MEDICARE_TEST=2123 45670 1
                ANNOTATION_PAYROLL_BSB=062-000
                ANNOTATION_PAYROLL_ACCOUNT=10495827
                """,
            ["gcpsm:broad:billing"] = """
                # PSPF: OFFICIAL: Sensitive
                # GCP Secret Manager Control-Plane Posture Snapshot (Metadata & IAM Only; :access Never Invoked)
                SECRET_NAME=billing-dev-webhook
                PROJECT_ID=au-agency-billing-dev
                REPLICATION_MODE=userManaged
                LOCATIONS=australia-southeast2
                CMEK_ENABLED=true
                ROTATION_ENABLED=false
                ANNOTATION_WEBHOOK_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz
                """,
            ["gcpsm:clean:secops"] = """
                # Hardened Sydney GCP Secret Manager Secret (User-Managed australia-southeast1, CMEK, 30d Rotation; :access Never Invoked)
                SECRET_NAME=secops-prod-cmek-rotated
                PROJECT_ID=au-agency-secops-prod
                REPLICATION_MODE=userManaged
                LOCATIONS=australia-southeast1
                CMEK_ENABLED=true
                ROTATION_ENABLED=true
                ROTATION_PERIOD=2592000s
                LABEL_ENVIRONMENT=production
                LABEL_OWNER=secops-platform
                """,
        };

    public static Uri ResolveBaseUri(SourceSettings settings)
    {
        var raw = string.IsNullOrWhiteSpace(settings.EndpointUrl)
            ? "https://secretmanager.googleapis.com"
            : settings.EndpointUrl.Trim().TrimEnd('/');

        return WebDavStoreConnector.ValidateAndNormaliseEndpoint(raw);
    }

    public Task<ConnectorTestResult> TestConnectionAsync(ConnectorContext context, CancellationToken cancellationToken = default) =>
        ConnectionTest.RunAsync(context, "Secret Manager", async client =>
        {
            var project = GoogleIam.RequireProject(context.Source.Settings);
            var server = ResolveBaseUri(context.Source.Settings);
            var (token, identity) = await _tokens.GetAsync(client, context.Source.Settings, GoogleTokenProvider.CloudScope, TokenVariable, cancellationToken);
            return new Question(server, () => CreateGetRequest(new Uri(server, $"/v1/projects/{Uri.EscapeDataString(project)}/secrets?pageSize=1"), token), identity);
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
        var (token, _) = await _tokens.GetAsync(client, settings, GoogleTokenProvider.CloudScope, TokenVariable, cancellationToken);
        var api = new PagedApi(client, context, uri => CreateGetRequest(uri, token));
        var iam = new GoogleIam(projectId, (method, url, scope, json, ct) => RetryHelper.SendWithRetryAsync(
            client,
            () =>
            {
                var request = CreateGetRequest(new Uri(url), token).ForCoverage(scope);
                request.Method = method;
                if (json is not null) request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                return request;
            },
            cancellationToken: ct));
        await iam.LoadProjectAsync(cancellationToken);
        var throughProject = await iam.HoldersAsync(iam.ProjectBindings, "secretmanager.versions.access", RolesThatRead, api, cancellationToken);

        var allowlist = new HashSet<string>(
            (settings.BucketAllowlist ?? settings.IncludeSites ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var now = DateTimeOffset.UtcNow.ToString("O");
        var repositories = new List<RepositoryRecord>();
        var assets = new List<DiscoveredAsset>();

        var listUri = new Uri(baseUri, $"/v1/projects/{Uri.EscapeDataString(projectId)}/secrets?pageSize=250");
        await foreach (var sec in api.ListAsync(listUri, PagedApi.In("secrets"), NextPage.Token("pageToken", static root => root.Text("nextPageToken")), cancellationToken, required: true))
        {
            if (api.IsFull(assets.Count, "secrets")) break;
            if (sec.Text("name") is not { } fullName) continue;
            var shortName = fullName.Split('/')[^1];
            if (allowlist.Count > 0 && !allowlist.Contains(shortName)) continue;

            // Replication & CMEK analysis
            var replicationMode = "automatic";
            var locations = new List<string>();
            var cmekEnabled = false;

            if (sec.TryGetProperty("replication", out var repEl) && repEl.ValueKind == JsonValueKind.Object)
            {
                if (repEl.TryGetProperty("userManaged", out var umEl) && umEl.ValueKind == JsonValueKind.Object)
                {
                    replicationMode = "userManaged";
                    if (umEl.TryGetProperty("replicas", out var repsEl) && repsEl.ValueKind == JsonValueKind.Array)
                    {
                        var allReplicasCmek = true;
                        foreach (var replica in repsEl.EnumerateArray())
                        {
                            if (replica.TryGetProperty("location", out var locEl) && locEl.ValueKind == JsonValueKind.String)
                            {
                                var loc = locEl.GetString();
                                if (!string.IsNullOrWhiteSpace(loc)) locations.Add(loc.Trim().ToLowerInvariant());
                            }
                            var hasReplicaCmek = replica.TryGetProperty("customerManagedEncryption", out var cmeEl) &&
                                                 cmeEl.ValueKind == JsonValueKind.Object &&
                                                 cmeEl.TryGetProperty("kmsKeyName", out var kEl) &&
                                                 !string.IsNullOrWhiteSpace(kEl.GetString());
                            if (!hasReplicaCmek) allReplicasCmek = false;
                        }
                        cmekEnabled = locations.Count > 0 && allReplicasCmek;
                    }
                }
                else if (repEl.TryGetProperty("automatic", out var autoEl) && autoEl.ValueKind == JsonValueKind.Object)
                {
                    replicationMode = "automatic";
                    cmekEnabled = autoEl.TryGetProperty("customerManagedEncryption", out var cmeEl) &&
                                  cmeEl.ValueKind == JsonValueKind.Object &&
                                  cmeEl.TryGetProperty("kmsKeyName", out var kEl) &&
                                  !string.IsNullOrWhiteSpace(kEl.GetString());
                }
            }

            // Automatic global replication is treated as offshore "global" under Privacy Act APP 8.1
            var effectiveRegion = DetermineEffectiveRegion(replicationMode, locations);
            var rotationEnabled = sec.TryGetProperty("rotation", out var rotEl) &&
                                  rotEl.ValueKind == JsonValueKind.Object &&
                                  rotEl.TryGetProperty("rotationPeriod", out var rpEl) &&
                                  !string.IsNullOrWhiteSpace(rpEl.GetString());

            // Who can read the value: from the secret's own policy, and from roles held on the project.
            var policy = await api.GetAsync(new Uri(baseUri, $"/v1/projects/{Uri.EscapeDataString(projectId)}/secrets/{Uri.EscapeDataString(shortName)}:getIamPolicy?options.requestedPolicyVersion=3"), cancellationToken, CoverageScopes.Identity);
            var throughSecret = policy is null ? [] : await iam.HoldersAsync(GoogleIam.ReadBindings(policy.Value), "secretmanager.versions.access", RolesThatRead, api, cancellationToken);
            var slug = shortName.ToLowerInvariant();
            var repoId = $"gcp-sm:{effectiveRegion}:{shortName}";
            var grants = throughSecret.Select(static h => (h.Who, h.Role, Mechanism: "gcp-secret-role"))
                .Concat(throughProject.Select(static h => (h.Who, h.Role, Mechanism: "gcp-project-role")))
                .DistinctBy(static h => (h.Who.Id, h.Mechanism))
                .Select(h => new AccessGrant(
                    $"{h.Mechanism}:{slug}:{h.Who.Id}", h.Who.Id, h.Who.DisplayName, h.Who.Type, "read", h.Mechanism, repoId, $"{h.Who.DisplayName} holds {h.Role}",
                    External: h.Who.External, Anonymous: h.Who.Type == "anonymous", LinkScope: h.Who.Type == "anonymous" ? "anonymous" : null))
                .ToList();
            var isPublic = grants.Any(static g => g.Anonymous);

            var sb = new StringBuilder(512);
            sb.AppendLine("# GCP Secret Manager Control-Plane Posture Snapshot (Metadata & IAM Only; :access Never Invoked)");
            sb.Append("SECRET_NAME=").AppendLine(shortName);
            sb.Append("PROJECT_ID=").AppendLine(projectId);
            sb.Append("REPLICATION_MODE=").AppendLine(replicationMode);
            sb.Append("LOCATIONS=").AppendLine(locations.Count > 0 ? string.Join(",", locations) : "global");
            sb.Append("CMEK_ENABLED=").AppendLine(cmekEnabled ? "true" : "false");
            sb.Append("ROTATION_ENABLED=").AppendLine(rotationEnabled ? "true" : "false");

            string? declaredLabel = null;
            AppendMetadataMap(sec, "labels", "LABEL_", sb, ref declaredLabel);
            AppendMetadataMap(sec, "annotations", "ANNOTATION_", sb, ref declaredLabel);

            var inlineContent = sb.ToString();
            var assetId = $"gcp-sm:asset:{shortName}";
            var repoTags = new Dictionary<string, string>
            {
                ["project"] = projectId,
                ["replicationMode"] = replicationMode,
                ["region"] = effectiveRegion,
                ["cmekEnabled"] = cmekEnabled ? "true" : "false",
                ["rotationEnabled"] = rotationEnabled ? "true" : "false",
            };

            repositories.Add(new RepositoryRecord(
                Id: repoId,
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                Name: $"gcp-sm://{projectId}/{shortName}",
                Location: fullName,
                Kind: "gcp-secret-manager",
                Encrypted: true,
                PublicAccessEnabled: isPublic,
                Managed: true,
                Tags: repoTags,
                Grants: grants,
                Region: effectiveRegion,
                EncryptionDetails: cmekEnabled ? $"Cloud KMS CMEK ({effectiveRegion}) | Rotation={rotationEnabled}" : $"Google-managed key (no CMEK) | Replication={replicationMode}",
                PublicAccessReason: isPublic ? "IAM policy binds allUsers or allAuthenticatedUsers" : null,
                DeclaredClassification: declaredLabel));

            assets.Add(new DiscoveredAsset(
                Id: assetId,
                CanonicalUri: $"gcp-sm://{projectId}/{shortName}/secret-posture-{slug}.env",
                SourceId: context.Source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                RepositoryId: repoId,
                RepositoryName: $"gcp-sm://{projectId}/{shortName}",
                Name: $"secret-posture-{slug}.env",
                Path: $"{projectId}/{shortName}/secret-posture-{slug}.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(inlineContent),
                LastModifiedAt: sec.Text("createTime") ?? string.Empty,
                Grants: grants.Select(g => g with { TargetResourceId = assetId }).ToList(),
                OwnerDisplayName: projectId,
                Encrypted: true,
                Metadata: new Dictionary<string, string>
                {
                    ["inlineContent"] = inlineContent,
                    ["region"] = effectiveRegion,
                }));
        }

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GcpSecretMgr,
            SourceId: context.Source.Id,
            Mode: "live",
            CollectedAt: now,
            Principals: iam.Principals.ToList(),
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }

    public Task<byte[]> ReadAssetSampleAsync(
        ConnectorContext context,
        DiscoveredAsset asset,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (asset.Metadata is not null && asset.Metadata.TryGetValue("inlineContent", out var inline))
        {
            var bytes = Encoding.UTF8.GetBytes(inline);
            return Task.FromResult(bytes.Length > maxBytes ? bytes[..maxBytes] : bytes);
        }

        if (asset.Metadata is not null &&
            asset.Metadata.TryGetValue("fixtureKey", out var key) &&
            FixtureContentMap.TryGetValue(key, out var fixture))
        {
            var bytes = Encoding.UTF8.GetBytes(fixture);
            return Task.FromResult(bytes.Length > maxBytes ? bytes[..maxBytes] : bytes);
        }

        return Task.FromResult(Array.Empty<byte>());
    }

    internal static string DetermineEffectiveRegion(string replicationMode, IReadOnlyList<string> locations)
    {
        if (!string.Equals(replicationMode, "userManaged", StringComparison.OrdinalIgnoreCase) || locations.Count == 0)
        {
            return "global";
        }

        // If any replica sits outside Australia, surface that offshore location first for APP 8.1 reporting
        foreach (var loc in locations)
        {
            if (!loc.StartsWith("australia-", StringComparison.OrdinalIgnoreCase))
            {
                return loc;
            }
        }

        return locations[0];
    }

    private static void AppendMetadataMap(JsonElement parent, string propName, string prefix, StringBuilder sb, ref string? declaredLabel)
    {
        if (!parent.TryGetProperty(propName, out var mapEl) || mapEl.ValueKind != JsonValueKind.Object) return;
        foreach (var prop in mapEl.EnumerateObject())
        {
            var val = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? string.Empty : prop.Value.ToString();
            var parsed = PspfLevels.TryParseLabel(val);
            if (parsed is not null && PspfLevels.Rank(parsed) > PspfLevels.Rank(declaredLabel))
            {
                declaredLabel = parsed;
            }
            sb.Append(prefix).Append(NormaliseEnvKey(prop.Name)).Append('=').AppendLine(SanitiseSingleLine(val));
        }
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri, string bearerToken)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    private static string NormaliseEnvKey(string key)
    {
        var sb = new StringBuilder(key.Length + 8);
        for (var i = 0; i < key.Length; i++)
        {
            var c = key[i];
            if (char.IsLetterOrDigit(c))
            {
                if (i > 0 && char.IsUpper(c) && char.IsLower(key[i - 1]) && sb.Length > 0 && sb[^1] != '_')
                {
                    sb.Append('_');
                }
                sb.Append(char.ToUpperInvariant(c));
            }
            else if (sb.Length > 0 && sb[^1] != '_')
            {
                sb.Append('_');
            }
        }
        return sb.ToString().Trim('_');
    }

    private static string SanitiseSingleLine(string raw) =>
        raw.Replace('\r', ' ').Replace('\n', ' ').Trim();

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
        var projectId = string.IsNullOrWhiteSpace(source.Settings.ProjectId) ? "au-agency-sovereign-prod" : source.Settings.ProjectId.Trim();

        var principals = new List<PrincipalRecord>
        {
            new("gcpsm:principal:allUsers", "GCP IAM allUsers (Public Secret Access)", "anonymous", External: true, BroadScope: true),
            new("gcpsm:principal:vendor-domain", "GCP External Domain: external-payroll-vendor.example", "group", External: true, BroadScope: true, MemberCount: 24),
            new("gcpsm:group:billing-devs", "Google Group: au-billing-devs@agency.gov.au (32 members)", "group", External: false, BroadScope: true, MemberCount: 32),
            new("gcpsm:sa:secops-viewer", "Service Account: secops-sm-viewer@au-agency-secops-prod.iam.gserviceaccount.com", "service-principal", External: false, BroadScope: false),
        };

        const string grantsRepoId = "gcp-sm:global:grants-staging-portal-creds";
        const string payrollRepoId = "gcp-sm:australia-southeast1:payroll-prod-disbursement";
        const string billingRepoId = "gcp-sm:australia-southeast2:billing-dev-webhook";
        const string secopsRepoId = "gcp-sm:australia-southeast1:secops-prod-cmek-rotated";

        var repositories = new List<RepositoryRecord>
        {
            new(
                Id: grantsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                Name: $"gcp-sm://{projectId}/grants-staging-portal-creds",
                Location: $"projects/{projectId}/secrets/grants-staging-portal-creds",
                Kind: "gcp-secret-manager",
                Encrypted: true,
                PublicAccessEnabled: true,
                Managed: false,
                Tags: new Dictionary<string, string> { ["replicationMode"] = "automatic", ["region"] = "global", ["cmekEnabled"] = "false" },
                Grants:
                [
                    new("gcpsm-f1", "gcpsm:principal:allUsers", "GCP IAM allUsers (Public Secret Access)", "anonymous", "read", "iam-public-binding", grantsRepoId, "Global automatic-replicated secret with allUsers IAM binding and no CMEK", External: true, Anonymous: true, LinkScope: "anonymous"),
                ],
                Region: "global",
                EncryptionDetails: "Encrypted with a key that Google manages",
                PublicAccessReason: "IAM policy binds allUsers",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: payrollRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                Name: $"gcp-sm://{projectId}/payroll-prod-disbursement",
                Location: $"projects/{projectId}/secrets/payroll-prod-disbursement",
                Kind: "gcp-secret-manager",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: false,
                Tags: new Dictionary<string, string> { ["replicationMode"] = "userManaged", ["region"] = configuredRegion, ["cmekEnabled"] = "false" },
                Grants:
                [
                    new("gcpsm-f2", "gcpsm:principal:vendor-domain", "GCP External Domain: external-payroll-vendor.example", "group", "read", "iam-external-binding", payrollRepoId, "External vendor domain granted access without CMEK or rotation", External: true),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Encrypted with a key that Google manages",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: billingRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                Name: $"gcp-sm://{projectId}/billing-dev-webhook",
                Location: $"projects/{projectId}/secrets/billing-dev-webhook",
                Kind: "gcp-secret-manager",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["replicationMode"] = "userManaged", ["region"] = "australia-southeast2", ["rotationEnabled"] = "false" },
                Grants:
                [
                    new("gcpsm-f3", "gcpsm:group:billing-devs", "Google Group: au-billing-devs@agency.gov.au (32 members)", "group", "read", "rotation-disabled", billingRepoId, "Broad 32-member developer group with automatic rotation disabled"),
                ],
                Region: "australia-southeast2",
                EncryptionDetails: "Cloud KMS CMEK (australia-southeast2, rotation disabled)",
                DeclaredClassification: PspfLevels.Official),
            new(
                Id: secopsRepoId,
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                Name: $"gcp-sm://{projectId}/secops-prod-cmek-rotated",
                Location: $"projects/{projectId}/secrets/secops-prod-cmek-rotated",
                Kind: "gcp-secret-manager",
                Encrypted: true,
                PublicAccessEnabled: false,
                Managed: true,
                Tags: new Dictionary<string, string> { ["replicationMode"] = "userManaged", ["region"] = configuredRegion, ["cmekEnabled"] = "true", ["rotationEnabled"] = "true" },
                Grants:
                [
                    new("gcpsm-f4", "gcpsm:sa:secops-viewer", "Service Account: secops-sm-viewer@au-agency-secops-prod.iam.gserviceaccount.com", "service-principal", "read", "iam-metadata-only", secopsRepoId, "Scoped user-managed Sydney CMEK secret with 30-day automatic rotation"),
                ],
                Region: configuredRegion,
                EncryptionDetails: "Cloud KMS CMEK (australia-southeast1, 30-day rotation)",
                DeclaredClassification: PspfLevels.Official),
        };

        var assets = new List<DiscoveredAsset>
        {
            new(
                Id: "gcp-sm:asset:grants-staging",
                CanonicalUri: $"gcp-sm://{projectId}/grants-staging-portal-creds/secret-posture-grants-staging.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                RepositoryId: grantsRepoId,
                RepositoryName: $"gcp-sm://{projectId}/grants-staging-portal-creds",
                Name: "secret-posture-grants-staging.env",
                Path: $"{projectId}/grants-staging-portal-creds/secret-posture-grants-staging.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["gcpsm:offshore:grants"]),
                LastModifiedAt: stale,
                Grants: repositories[0].Grants.Select(g => g with { TargetResourceId = "gcp-sm:asset:grants-staging" }).ToList(),
                OwnerDisplayName: "Grants Staging Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcpsm:offshore:grants", ["region"] = "global" }),
            new(
                Id: "gcp-sm:asset:payroll-prod",
                CanonicalUri: $"gcp-sm://{projectId}/payroll-prod-disbursement/secret-posture-payroll-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                RepositoryId: payrollRepoId,
                RepositoryName: $"gcp-sm://{projectId}/payroll-prod-disbursement",
                Name: "secret-posture-payroll-prod.env",
                Path: $"{projectId}/payroll-prod-disbursement/secret-posture-payroll-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["gcpsm:ext:payroll"]),
                LastModifiedAt: recent,
                Grants: repositories[1].Grants.Select(g => g with { TargetResourceId = "gcp-sm:asset:payroll-prod" }).ToList(),
                OwnerDisplayName: "Payroll Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcpsm:ext:payroll", ["region"] = configuredRegion }),
            new(
                Id: "gcp-sm:asset:billing-dev",
                CanonicalUri: $"gcp-sm://{projectId}/billing-dev-webhook/secret-posture-billing-dev.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                RepositoryId: billingRepoId,
                RepositoryName: $"gcp-sm://{projectId}/billing-dev-webhook",
                Name: "secret-posture-billing-dev.env",
                Path: $"{projectId}/billing-dev-webhook/secret-posture-billing-dev.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["gcpsm:broad:billing"]),
                LastModifiedAt: recent,
                Grants: repositories[2].Grants.Select(g => g with { TargetResourceId = "gcp-sm:asset:billing-dev" }).ToList(),
                OwnerDisplayName: "Billing Engineering",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcpsm:broad:billing", ["region"] = "australia-southeast2" }),
            new(
                Id: "gcp-sm:asset:secops-prod",
                CanonicalUri: $"gcp-sm://{projectId}/secops-prod-cmek-rotated/secret-posture-secops-prod.env",
                SourceId: source.Id,
                ConnectorType: ConnectorTypes.GcpSecretMgr,
                RepositoryId: secopsRepoId,
                RepositoryName: $"gcp-sm://{projectId}/secops-prod-cmek-rotated",
                Name: "secret-posture-secops-prod.env",
                Path: $"{projectId}/secops-prod-cmek-rotated/secret-posture-secops-prod.env",
                MimeType: "text/plain",
                SizeBytes: Encoding.UTF8.GetByteCount(FixtureContentMap["gcpsm:clean:secops"]),
                LastModifiedAt: recent,
                Grants: repositories[3].Grants.Select(g => g with { TargetResourceId = "gcp-sm:asset:secops-prod" }).ToList(),
                OwnerDisplayName: "SecOps Platform",
                Encrypted: true,
                Metadata: new Dictionary<string, string> { ["fixtureKey"] = "gcpsm:clean:secops", ["region"] = configuredRegion }),
        };

        return new ConnectorInventory(
            ConnectorType: ConnectorTypes.GcpSecretMgr,
            SourceId: source.Id,
            Mode: "fixture",
            CollectedAt: now.ToString("O"),
            Principals: principals,
            Repositories: repositories,
            Assets: assets,
            Warnings: []);
    }
}
