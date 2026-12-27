using System.Text.Json.Serialization;
namespace Riffle.Core.Models;

public static class ConnectorTypes
{
    public const string M365SharePoint = "m365-sharepoint";
    public const string AwsS3 = "aws-s3";
    public const string AzureBlob = "azure-blob";
    public const string LocalFs = "local-fs";
    public const string SqliteDb = "sqlite-db";
    public const string GcsBucket = "gcs-bucket";
    public const string GitRepo = "git-repo";
    public const string WebDavStore = "webdav-store";
    public const string ConfluenceDc = "confluence-dc";
    public const string GitLabRepo = "gitlab-repo";
    public const string BitbucketDc = "bitbucket-dc";
    public const string JiraDc = "jira-dc";
    public const string OpenSearchIndex = "opensearch-index";
    public const string GitHubEnterprise = "github-enterprise";
    public const string MattermostChat = "mattermost-chat";
    public const string OciRegistry = "oci-registry";
    public const string ArtifactRepo = "artifact-repo";
    public const string ConsulKv = "consul-kv";
    public const string M365TeamsMail = "m365-teams-mail";
    public const string K8sCluster = "k8s-cluster";
    public const string ServiceNowItsm = "servicenow-itsm";
    public const string GiteaRepo = "gitea-repo";
    public const string SchemaRegistry = "schema-registry";
    public const string SlackWorkspace = "slack-workspace";
    public const string AzureDevOps = "azure-devops";
    public const string AirflowVars = "airflow-vars";
    public const string GoogleDrive = "google-drive";
    public const string DatabricksWs = "databricks-ws";
    public const string JenkinsCi = "jenkins-ci";
    public const string ZendeskSupport = "zendesk-support";
    public const string GrafanaDashboards = "grafana-dashboards";
    public const string BoxEnterprise = "box-enterprise";
    public const string CouchDbStore = "couchdb-store";
    public const string NomadJobs = "nomad-jobs";
    public const string RedmineItsm = "redmine-itsm";
    public const string SonarQubeCode = "sonarqube-code";
    public const string PrometheusRules = "prometheus-rules";
    public const string DropboxBusiness = "dropbox-business";
    public const string NotionWorkspace = "notion-workspace";
    public const string ClickHouseDb = "clickhouse-db";
    public const string PostgreSql = "postgresql";
    public const string MySql = "mysql";
    public const string SqlServer = "sql-server";
    public const string MongoDb = "mongodb";
    public const string VaultPosture = "vault-posture";
    public const string MetabaseBi = "metabase-bi";
    public const string SupersetBi = "superset-bi";
    public const string SentryEvents = "sentry-events";
    public const string EtcdKv = "etcd-kv";
    public const string TrinoLakehouse = "trino-lakehouse";
    public const string KafkaConnect = "kafka-connect";
    public const string ArgoCdGitOps = "argocd-gitops";
    public const string LokiLogs = "loki-logs";
    public const string SnowflakeWarehouse = "snowflake-warehouse";
    public const string BigQueryWarehouse = "bigquery-warehouse";
    public const string TerraformCloud = "terraform-cloud";
    public const string RabbitMqBroker = "rabbitmq-broker";
    public const string PostgRestApi = "postgrest-api";
    public const string OctopusDeploy = "octopus-deploy";
    public const string BuildkiteCi = "buildkite-ci";
    public const string HasuraGraphql = "hasura-graphql";
    public const string CassandraStargate = "cassandra-stargate";
    public const string AwsSsmParams = "aws-ssm-params";
    public const string AzureAppConfig = "azure-appconfig";
    public const string AwsSecretsMgr = "aws-secrets-mgr";
    public const string AzureKeyVaultPosture = "azure-keyvault-posture";
    public const string GcpSecretMgr = "gcp-secret-mgr";
    public const string Neo4jGraph = "neo4j-graph";
    public const string AwsDynamoDb = "aws-dynamodb";
    public const string AzureCosmosDb = "azure-cosmosdb";
    public const string GcpFirestore = "gcp-firestore";
    public const string AwsRdsPosture = "aws-rds-posture";
    public const string AzureSqlPosture = "azure-sql-posture";
    public const string AwsKmsPosture = "aws-kms-posture";
}

public static class Severities
{
    public const string Critical = "critical";
    public const string High = "high";
    public const string Medium = "medium";
    public const string Low = "low";
    public const string Info = "info";

    public static int Rank(string? severity) => severity switch
    {
        Critical => 5,
        High => 4,
        Medium => 3,
        Low => 2,
        Info => 1,
        _ => 0,
    };
}

public static class PspfLevels
{
    public const string Official = "OFFICIAL";
    public const string OfficialSensitive = "OFFICIAL: Sensitive";
    public const string Protected = "PROTECTED";
    public const string Secret = "SECRET";
    public const string TopSecret = "TOP SECRET";

    public static int Rank(string? level) => level switch
    {
        Official => 100,
        OfficialSensitive => 110,
        Protected => 120,
        Secret => 130,
        TopSecret => 140,
        _ => 0,
    };

    public static string Severity(string level) => level switch
    {
        TopSecret => Severities.Critical,
        Secret => Severities.Critical,
        Protected => Severities.High,
        OfficialSensitive => Severities.Medium,
        _ => Severities.Info,
    };

    public static string? TryParseLabel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var norm = raw.Trim().ToUpperInvariant().Replace('_', ' ').Replace('-', ' ');
        if (norm.Contains("TOP SECRET", StringComparison.Ordinal)) return TopSecret;
        if (norm.Contains("SECRET", StringComparison.Ordinal)) return Secret;
        if (norm.Contains("PROTECTED", StringComparison.Ordinal)) return Protected;
        if (norm.Contains("OFFICIAL: SENSITIVE", StringComparison.Ordinal) ||
            norm.Contains("OFFICIAL SENSITIVE", StringComparison.Ordinal))
        {
            return OfficialSensitive;
        }

        if (norm.Contains("OFFICIAL", StringComparison.Ordinal)) return Official;
        return null;
    }

    public static string? TryParseExact(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var norm = raw.Trim().ToUpperInvariant().Replace('_', ' ').Replace('-', ' ');
        return norm switch
        {
            "OFFICIAL" => Official,
            "OFFICIAL: SENSITIVE" or "OFFICIAL SENSITIVE" => OfficialSensitive,
            "PROTECTED" => Protected,
            "SECRET" => Secret,
            "TOP SECRET" => TopSecret,
            _ => null,
        };
    }
}

public static class ClassifierRuleIds
{
    public const string AuTfn = "AU-TFN";
    public const string AuMedicare = "AU-MEDICARE";
    public const string AuIhi = "AU-IHI";
    public const string AuHpi = "AU-HPI";
    public const string AuCrn = "AU-CRN";
    public const string AuDva = "AU-DVA";
    public const string AuVisaGrant = "AU-VISA-GRANT";
    public const string AuAbn = "AU-ABN";
    public const string AuAcn = "AU-ACN";
    public const string AuDriverLicence = "AU-DRIVER-LICENCE";
    public const string AuPassport = "AU-PASSPORT";
    public const string AuBsbAccount = "AU-BSB-ACCOUNT";
    public const string AuSuperUsi = "AU-SUPER-USI";
    public const string AuDin = "AU-DIN";
    public const string AuNdis = "AU-NDIS";
    public const string AuStudentId = "AU-STUDENT-USI";
    public const string PaymentCardLuhn = "PAYMENT-CARD-LUHN";
    public const string SecretAwsAccessKey = "SECRET-AWS-ACCESS-KEY";
    public const string SecretAwsSecretKey = "SECRET-AWS-SECRET-KEY";
    public const string SecretAzureCredential = "SECRET-AZURE-CREDENTIAL";
    public const string SecretGcpServiceAccount = "SECRET-GCP-SERVICE-ACCOUNT";
    public const string SecretGithubToken = "SECRET-GITHUB-TOKEN";
    public const string SecretJwt = "SECRET-JWT";
    public const string SecretPemPrivateKey = "SECRET-PEM-PRIVATE-KEY";
    public const string SecretDbConnectionString = "SECRET-DB-CONNECTION-STRING";
    public const string SecretSaasApiToken = "SECRET-SAAS-API-TOKEN";
    public const string SecretPassword = "SECRET-PASSWORD";
    public const string HealthInformation = "PII-HEALTH";
    public const string SensitiveInformation = "PII-SENSITIVE";
    public const string ContactDetails = "PII-CONTACT";
    public const string PspfMarking = "PSPF-MARKING";
    public const string CustomRule = "CUSTOM-RULE";

    /// <summary>Short name for a kind of sensitive data, the same as the console shows.</summary>
    public static string Label(string ruleId) => Names.Data(ruleId);
}

public static class FindingStatuses
{
    public const string Open = "open";
    public const string InReview = "in_review";
    public const string AcceptedRisk = "accepted_risk";
    public const string Remediated = "remediated";
    public const string FalsePositive = "false_positive";

    /// <summary>
    /// The policy hides it: an ignore rule, a skipped path, or a kind of data that is turned off.
    /// The problem may still exist, so this is never reported as fixed. Set only by Riffle.
    /// </summary>
    public const string Ignored = "ignored";

    /// <summary>Statuses a person can choose.</summary>
    public static bool IsValid(string? status) =>
        status is Open or InReview or AcceptedRisk or Remediated or FalsePositive;
}

public sealed record CustomClassifierRule(
    string Id,
    string Name,
    string Pattern,
    string Severity = "high",
    bool CaseInsensitive = false);

public sealed record ClassifierHit(
    string RuleId,
    string RuleName,
    string Category,
    string Severity,
    string Confidence,
    string MaskedValue,
    [property: JsonIgnore] string ValueFingerprint,
    bool ChecksumVerified,
    bool ContextMatched,
    string? Jurisdiction,
    string SourceSegment,
    int OffsetStart,
    int OffsetEnd,
    string? PspfLevel = null,
    IReadOnlyList<string>? Caveats = null);

public sealed record MipLabelInfo(
    string Guid,
    string? Name,
    bool Enabled,
    string? MappedLevel,
    string Source);

public sealed record PspfMarkingSummary(
    string? HighestLevel,
    int HighestRank,
    IReadOnlyList<string> LevelsDetected,
    IReadOnlyList<string> Caveats,
    IReadOnlyList<MipLabelInfo> MipLabels);

public sealed record ClassificationResult(
    string FormatInspected,
    int BytesInspected,
    int TextLength,
    bool Truncated,
    IReadOnlyList<ClassifierHit> Hits,
    IReadOnlyList<string> UniqueRuleIds,
    Dictionary<string, int> CountsByRule,
    string? HighestSeverity,
    PspfMarkingSummary Pspf,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<FilePart>? FoundIn = null,
    int FoundInCount = 0);

/// <summary>A part of a file that holds something, such as a sheet, a page or an attachment, and how many different values of each kind.</summary>
public sealed record FilePart(string Name, Dictionary<string, int> Counts);

public sealed record PrincipalRecord(
    string Id,
    string DisplayName,
    string Type,
    string? Email = null,
    bool External = false,
    IReadOnlyList<string>? MemberIds = null,
    int? MemberCount = null,
    bool BroadScope = false,
    bool NameUnresolved = false);

public sealed record AccessGrant(
    string Id,
    string PrincipalId,
    string PrincipalName,
    string PrincipalType,
    string Permission,
    string Mechanism,
    string TargetResourceId,
    string Summary,
    bool External = false,
    bool Anonymous = false,
    string? LinkScope = null,
    string? ExpiresAt = null);

public sealed record RepositoryRecord(
    string Id,
    string SourceId,
    string ConnectorType,
    string Name,
    string Location,
    string Kind,
    bool Encrypted,
    bool PublicAccessEnabled,
    bool Managed,
    Dictionary<string, string> Tags,
    IReadOnlyList<AccessGrant> Grants,
    string? Region = null,
    string? EncryptionDetails = null,
    string? PublicAccessReason = null,
    string? DeclaredClassification = null,
    IReadOnlyList<string>? UnverifiedPosture = null);

public sealed record DiscoveredAsset(
    string Id,
    string CanonicalUri,
    string SourceId,
    string ConnectorType,
    string RepositoryId,
    string RepositoryName,
    string Name,
    string Path,
    string MimeType,
    long SizeBytes,
    string LastModifiedAt,
    IReadOnlyList<AccessGrant> Grants,
    string? CreatedAt = null,
    string? OwnerPrincipalId = null,
    string? OwnerDisplayName = null,
    string? DeclaredLabel = null,
    bool? Encrypted = null,
    Dictionary<string, string>? Metadata = null)
{
    /// <summary>The content type of rows from a table, each a line of JSON. A table can have any name, so its name says nothing about its format.</summary>
    public const string RowsType = "application/x-ndjson";

    /// <summary>Metadata a connector adds when it reads only some rows or messages of an item.</summary>
    public const string SampledKey = "sampled";

    /// <summary>Called while reading an item, when there was more of it than could be read.</summary>
    public void MarkSampled() => Metadata?.TryAdd(SampledKey, "true");

    /// <summary>Metadata for how many rows a table holds, when the source says so without counting them.</summary>
    public const string RowsHeldKey = "rowsHeld";

    private const string RowsReadKey = "rowsRead";

    /// <summary>Called after reading a table, with how many rows were read. Without a total, the one found with the table is used.</summary>
    public void CountRows(long read, long? held = null)
    {
        held ??= Number(RowsHeldKey);
        if (Metadata is null || held is not { } total || total <= read) return;
        MarkSampled();
        Metadata[RowsHeldKey] = total.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Metadata[RowsReadKey] = read.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>How many rows of a table were read, and how many it holds. Nothing when every row was read, or the source does not say.</summary>
    [JsonIgnore]
    public (long Read, long Held)? Rows => Number(RowsReadKey) is { } read && Number(RowsHeldKey) is { } held ? (read, held) : null;

    private long? Number(string key) => Metadata?.TryGetValue(key, out var text) == true && long.TryParse(text, out var number) ? number : null;
}

public sealed record ConnectorInventory(
    string ConnectorType,
    string SourceId,
    string Mode,
    string CollectedAt,
    IReadOnlyList<PrincipalRecord> Principals,
    IReadOnlyList<RepositoryRecord> Repositories,
    IReadOnlyList<DiscoveredAsset> Assets,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<CoverageGap>? Gaps = null);

/// <summary>What a failed request or skipped item would have told the scan.</summary>
public static class CoverageScopes
{
    /// <summary>Which repositories and items exist.</summary>
    public const string Inventory = "inventory";

    /// <summary>What is inside an item.</summary>
    public const string Content = "content";

    /// <summary>Whether a repository is public, encrypted, or restricted by policy.</summary>
    public const string Posture = "posture";

    /// <summary>Who belongs to the groups and roles that hold access.</summary>
    public const string Identity = "identity";
}

/// <summary>Something Riffle tried to observe and could not.</summary>
public sealed record CoverageGap(
    string Scope,
    string Detail,
    int? HttpStatus = null,
    int Count = 1);

public static class SourceCoverageStatuses
{
    public const string Complete = "complete";
    public const string Partial = "partial";
    public const string Failed = "failed";
    /// <summary>Left out of this scan on purpose, and fully observed the last time it was scanned.</summary>
    public const string NotTargeted = "not-targeted";

    /// <summary>Configured, but no scan has observed it yet.</summary>
    public const string NeverObserved = "never-observed";

    /// <summary>True when something in the source is not known, so a quiet result is not a clean one.</summary>
    public static bool IsUnresolved(string status) => status is Partial or Failed or NeverObserved;
}

/// <summary>
/// What is known about one data source as of a scan. A source the scan did not target keeps the
/// result of the last scan that did, so scanning one source never hides a fault in another.
/// </summary>
public sealed record ScanSourceOutcome(
    string SourceId,
    string SourceName,
    string ConnectorType,
    string Status,
    int AssetsObserved,
    int AssetsUnreadable,
    int AssetsCarriedForward,
    IReadOnlyList<CoverageGap> Gaps,
    string? SnapshotCollectedAt = null,
    string? ErrorMessage = null,
    bool Targeted = true,
    string? AttemptedAt = null,
    bool SampleData = false);

public static class InspectionStatuses
{
    /// <summary>The item was listed but its content could not be read in this scan.</summary>
    public const string Unreadable = "unreadable";

    /// <summary>The item was not observed in this scan; the last known state is shown.</summary>
    public const string CarriedForward = "carried-forward";

    /// <summary>The item was read, but its format holds no text Riffle can examine, or it needs a password.</summary>
    public const string NotInspected = "not-inspected";

    /// <summary>The item is larger than the inspection limit, so only its first part was examined.</summary>
    public const string PartlyInspected = "partly-inspected";
}

public sealed record ShadowSignal(
    string Type,
    string Label,
    string Detail,
    int SeverityWeight);

public sealed record ExposureFindingDetail(
    string Type,
    string Label,
    string Detail,
    IReadOnlyList<string> PrincipalIds,
    int SeverityWeight);

public sealed record ScannedAssetRecord(
    string Id,
    string ScanId,
    string SourceId,
    string ConnectorType,
    string RepositoryId,
    string RepositoryName,
    string CanonicalUri,
    string Name,
    string Path,
    string MimeType,
    long SizeBytes,
    string? ContentSha256,
    string? DuplicateKey,
    string LastModifiedAt,
    string? OwnerPrincipalId,
    string? OwnerDisplayName,
    string? DeclaredLabel,
    ClassificationResult Classification,
    IReadOnlyList<ExposureFindingDetail> Exposures,
    IReadOnlyList<ShadowSignal> ShadowSignals,
    bool IsSensitive,
    bool IsShadowData,
    int RiskScore,
    string RiskSeverity,
    int ReachablePrincipalCount,
    bool AnonymousReachable,
    bool ExternalReachable,
    string? InspectionStatus = null,
    string? LastObservedAt = null,
    string? Region = null,
    long? RowsRead = null,
    long? RowsHeld = null)
{
    /// <summary>Fewer rows than this say too little about the rest of a table.</summary>
    private const int FewestRows = 20;

    /// <summary>True when only some rows of a table were read, and there were enough to say what the rest are like.</summary>
    [JsonIgnore]
    public bool HasSampledRows => RowsRead >= FewestRows && RowsHeld > RowsRead;

    /// <summary>
    /// How many different values of a kind the item probably holds. Where at least every second row of a sample
    /// had one of its own, the rest of the table is taken to be the same. Otherwise it is what was found, because
    /// the same few values may simply repeat.
    /// </summary>
    public long Estimate(string ruleId)
    {
        long found = Classification.CountsByRule.GetValueOrDefault(ruleId);
        return HasSampledRows && found * 2 >= RowsRead ? (long)Math.Round(found * ((double)RowsHeld!.Value / RowsRead!.Value)) : found;
    }

    /// <summary>What "exposed" counts mean everywhere: a sensitive item that is open too widely or held unsafely.</summary>
    [JsonIgnore]
    public bool IsExposed => IsSensitive && Exposures.Count > 0;
}

public sealed record ComplianceControlRef(
    string Framework,
    string ControlId,
    string Title);

public sealed record MaskedSampleRef(
    string RuleId,
    string RuleName,
    string MaskedValue,
    string SourceSegment);

public sealed record ReachablePrincipalRef(
    string PrincipalId,
    string DisplayName,
    string Type,
    string ViaPath);

public sealed record FindingRecord(
    string Id,
    string Fingerprint,
    string ScanId,
    string SourceId,
    string ConnectorType,
    string RepositoryId,
    string RepositoryName,
    string AssetId,
    string AssetName,
    string AssetPath,
    string CanonicalUri,
    string Title,
    string Summary,
    string Category,
    string Severity,
    int RiskScore,
    string Status,
    string? Assignee,
    string? Notes,
    IReadOnlyList<string> DataClasses,
    string? PspfLevel,
    IReadOnlyList<string> Caveats,
    IReadOnlyList<string> Exposures,
    IReadOnlyList<string> ShadowSignals,
    IReadOnlyList<MaskedSampleRef> MaskedSamples,
    IReadOnlyList<ReachablePrincipalRef> ReachablePrincipals,
    IReadOnlyList<ComplianceControlRef> ComplianceControls,
    IReadOnlyList<string> RemediationSteps,
    string FirstSeenAt,
    string LastSeenAt,
    int OccurrenceCount,
    string? AcceptedUntil = null,
    Dictionary<string, int>? DataCounts = null,
    IReadOnlyList<FilePart>? FoundIn = null,
    int FoundInCount = 0);

public sealed record BlastRadiusNode(
    string Id,
    string Label,
    string Kind,
    string? ConnectorType = null,
    string? Severity = null,
    string? PspfLevel = null,
    int? RiskScore = null);

public sealed record BlastRadiusEdge(
    string Id,
    string From,
    string To,
    string Relation,
    string Label,
    string? Permission = null);

public sealed record BlastRadiusPath(
    string IdentityId,
    string IdentityName,
    string IdentityType,
    string AssetId,
    string AssetName,
    string RepositoryName,
    string ConnectorType,
    int RiskScore,
    string Severity,
    IReadOnlyList<string> DataClasses,
    string? PspfLevel,
    IReadOnlyList<string> Hops,
    string AccessMechanism,
    bool Anonymous,
    bool External);

public sealed record IdentityReachSummary(
    string IdentityId,
    string DisplayName,
    string Type,
    bool External,
    bool Anonymous,
    bool BroadScope,
    int ReachableSensitiveAssetCount,
    int CriticalAssetCount,
    int HighestRiskScore,
    string? HighestPspfLevel,
    IReadOnlyList<string> DataClassesReachable,
    IReadOnlyList<BlastRadiusPath> SamplePaths);

/// <summary>Who has access and how, for one search. The totals count every match, not only those listed.</summary>
public sealed record AccessSearchResponse(
    IReadOnlyList<IdentityReachSummary> Identities,
    int TotalIdentities,
    IReadOnlyList<BlastRadiusPath> Paths,
    long TotalPaths);

public sealed record AssetReachSummary(
    string AssetId,
    string AssetName,
    string RepositoryName,
    string ConnectorType,
    int RiskScore,
    string? PspfLevel,
    IReadOnlyList<string> DataClasses,
    int ReachableIdentityCount,
    bool AnonymousReachable,
    bool ExternalReachable,
    IReadOnlyList<BlastRadiusPath> Paths);

public sealed record BlastRadiusGraph(
    string? ScanId,
    string GeneratedAt,
    IReadOnlyList<BlastRadiusNode> Nodes,
    IReadOnlyList<BlastRadiusEdge> Edges,
    IReadOnlyList<BlastRadiusPath> Paths,
    IReadOnlyList<IdentityReachSummary> TopIdentities,
    IReadOnlyList<AssetReachSummary> ExposedAssets,
    int TotalIdentities = 0,
    long TotalPaths = 0,
    bool Truncated = false);

public sealed record ComplianceControlAssessment(
    string Framework,
    string ControlId,
    string Section,
    string Title,
    string Obligation,
    string Status,
    int FindingCount,
    int AffectedAssetCount,
    string? HighestSeverity,
    IReadOnlyList<string> FindingIds);

public sealed record FrameworkReadinessStats(
    string Label,
    int TotalControls,
    int CompliantControls,
    int AttentionControls,
    int NonCompliantControls,
    int ReadinessPercent,
    string? Edition = null,
    string? Source = null);

public sealed record ComplianceSummary(
    string? ScanId,
    string GeneratedAt,
    int OverallReadinessScore,
    Dictionary<string, FrameworkReadinessStats> ByFramework,
    IReadOnlyList<ComplianceControlAssessment> Controls,
    string? Limitation = null);

public static class SourceModes
{
    /// <summary>Reads the real source.</summary>
    public const string Live = "live";

    /// <summary>Reads files on this server. Behaves the same as live.</summary>
    public const string Local = "local";

    /// <summary>Returns made-up data that ships with Riffle. It never contacts anything.</summary>
    public const string Sample = "fixture";

    /// <summary>
    /// Sample data is used only when it is asked for by name. A source with a missing or misspelt
    /// setting must fail, because made-up findings would be mistaken for real ones.
    /// </summary>
    public static bool IsSample(string? mode) => string.Equals(mode?.Trim(), Sample, StringComparison.OrdinalIgnoreCase);

    /// <summary>True when what a source holds is made up, including the files that come with the demonstration.</summary>
    public static bool HoldsSampleData(SourceSettings settings) => IsSample(settings.Mode) || !string.IsNullOrWhiteSpace(settings.FixtureScenario);

    public static bool IsValid(string? mode) => mode?.Trim().ToLowerInvariant() is Live or Local or Sample;
}

public sealed record SourceSettings(
    string Mode = SourceModes.Live,
    string? Cloud = null,
    string? TenantId = null,
    string? ClientId = null,
    string? ClientSecretEnvVar = null,
    string? DelegatedTokenEnvVar = null,
    IReadOnlyList<string>? IncludeSites = null,
    bool? IncludeOneDrive = null,
    string? FixtureScenario = null,
    string? Region = null,
    string? RoleArn = null,
    string? ExternalId = null,
    string? AccountId = null,
    IReadOnlyList<string>? BucketAllowlist = null,
    string? AuthMode = null,
    string? SubscriptionId = null,
    IReadOnlyList<string>? StorageAccountAllowlist = null,
    string? RootPath = null,
    bool? IncludeHidden = null,
    bool? FollowSymlinks = null,
    int? MaxDepth = null,
    IReadOnlyList<string>? ExcludeDirs = null,
    string? EndpointUrl = null,
    bool? ForcePathStyle = null,
    int? MaxSampleRows = null,
    IReadOnlyList<string>? TableAllowlist = null,
    string? ProjectId = null,
    string? ServiceAccountJsonEnvVar = null,
    string? Branch = null,
    int? MaxCommits = null,
    bool? PublicAccess = null,
    string? UsernameEnvVar = null,
    int? MaxItemsPerRepository = null,
    string? ClientCertificatePath = null);

public sealed record DataSourceConfig(
    string Id,
    string Name,
    string ConnectorType,
    bool Enabled,
    SourceSettings Settings,
    string CreatedAt,
    string UpdatedAt,
    string? LastTestedAt = null,
    string? LastTestStatus = null,
    string? LastTestMessage = null);

public sealed record ScanRecord(
    string Id,
    string Status,
    string StartedAt,
    string? CompletedAt,
    IReadOnlyList<string> SourceIds,
    int AssetsScanned,
    int SensitiveAssetsFound,
    int ShadowAssetsFound,
    int ExposedAssetsFound,
    int FindingsTotal,
    int FindingsCritical,
    int FindingsHigh,
    int FindingsMedium,
    int FindingsLow,
    int PostureScore,
    int NewFindingsCount,
    int ResolvedFindingsCount,
    int CacheHits,
    int FreshlyClassified,
    long DurationMs,
    IReadOnlyList<string> Warnings,
    string? ErrorMessage,
    IReadOnlyList<ScanSourceOutcome>? SourceOutcomes = null,
    int AssetsUnreadable = 0,
    int AssetsCarriedForward = 0,
    string? ClassifierRulesetVersion = null,
    int AssetsNotInspected = 0,
    int AssetsPartlyInspected = 0)
{
    /// <summary>True when every enabled source was fully observed by this scan.</summary>
    public bool CoverageComplete =>
        SourceOutcomes is null || SourceOutcomes.All(static o => o.Status == SourceCoverageStatuses.Complete);
}

public static class ScanStatuses
{
    public const string Running = "running";
    public const string Completed = "completed";
    public const string Failed = "failed";
    public const string Cancelled = "cancelled";
}

public sealed record SovereigntyPosture(
    bool SelfHosted,
    bool OutboundTelemetryEnabled,
    bool RawSecretsStored,
    string DataResidency);

public sealed record ScanTrendSummary(
    int? PreviousPostureScore,
    int PostureScoreDelta,
    int NewFindingsCount,
    int ResolvedFindingsCount,
    int CacheHitRatePercent);

public sealed record DataClassBreakdownItem(
    string RuleId,
    string Label,
    int AssetCount,
    int HitCount);

public sealed record PspfBreakdownItem(
    string Level,
    int AssetCount);

public sealed record ExposureBreakdownItem(
    string Type,
    int AssetCount);

public sealed record ConnectorPostureItem(
    string ConnectorType,
    int AssetCount,
    int SensitiveAssets,
    int ExposedAssets,
    int OpenFindings,
    int CriticalFindings);

public sealed record FindingSlaPolicy(
    int CriticalDays = 7,
    int HighDays = 30,
    int MediumDays = 90,
    int LowDays = 180)
{
    /// <summary>What "due soon" means everywhere: due within this many days.</summary>
    public const int DueSoonDays = 7;

    public static FindingSlaPolicy Default() => new(7, 30, 90, 180);

    /// <summary>How many days the policy allows to fix a finding this severe.</summary>
    public int DaysFor(string severity) => severity switch
    {
        Severities.Critical => CriticalDays,
        Severities.High => HighDays,
        Severities.Medium => MediumDays,
        _ => LowDays,
    };
}

public sealed record FindingSlaSummary(
    int BreachedCount,
    int DueSoonCount,
    int OnTrackCount,
    int BreachedCriticalCount,
    int BreachedHighCount,
    int OldestOpenDays,
    FindingSlaPolicy Policy);

public sealed record FindingHistoryResponse(
    string FindingId,
    string WorkspaceId,
    int TotalEvents,
    IReadOnlyList<AuditLogEntry> Events);

public sealed record DashboardSummary(
    SovereigntyPosture Sovereignty,
    ScanRecord? LatestScan,
    ScanTrendSummary ScanTrend,
    int PostureScore,
    int SourcesConfigured,
    int AssetsScanned,
    int SensitiveAssets,
    int ShadowAssets,
    int ExposedAssets,
    int DuplicateSensitiveClusters,
    Dictionary<string, int> FindingsBySeverity,
    Dictionary<string, int> FindingsByStatus,
    IReadOnlyList<DataClassBreakdownItem> DataClassBreakdown,
    IReadOnlyList<PspfBreakdownItem> PspfBreakdown,
    IReadOnlyList<ExposureBreakdownItem> ExposureBreakdown,
    IReadOnlyList<IdentityReachSummary> TopBlastRadiusIdentities,
    IReadOnlyList<ScanRecord> RecentScans,
    IReadOnlyList<ConnectorPostureItem>? ConnectorBreakdown = null,
    FindingSlaSummary? SlaSummary = null,
    int? ScoreIfWorstFixed = null,
    string? NextScanAt = null);

/// <summary>
/// Matches the native CheckResult structure so
/// Riffle DSPM findings embed directly into alignr scans and evidence packs.
/// </summary>
public sealed record AlignrCheckResult(
    string CheckId,
    string ResourceId,
    string ResourceName,
    string ResourceType,
    string Status,
    string Severity,
    string Engine,
    string Title,
    string Description,
    string? Remediation,
    Dictionary<string, string>? Details);

public sealed record ConnectorTestResult(
    bool Ok,
    string Mode,
    string Message,
    string? Identity = null);

// Request / Response DTOs for the Minimal API
public sealed record CreateSourceRequest(
    string Name,
    string ConnectorType,
    bool? Enabled,
    SourceSettings Settings);

public sealed record UpdateSourceRequest(
    string? Name,
    bool? Enabled,
    SourceSettings? Settings);

public sealed record TriggerScanRequest(
    IReadOnlyList<string>? SourceIds = null,
    int? MaxSampleBytes = null,
    bool? Incremental = null,
    IReadOnlyList<CustomClassifierRule>? CustomRules = null);

public sealed record UpdateFindingRequest(
    string? Status = null,
    string? Assignee = null,
    string? Notes = null,
    string? AcceptedUntil = null);

public sealed record BulkTriageRequest(
    IReadOnlyList<string> FindingIds,
    string Status,
    string? Assignee = null,
    string? Notes = null,
    string? AcceptedUntil = null);

public sealed record ClassifyPreviewRequest(
    string? Filename,
    string Content,
    IReadOnlyList<CustomClassifierRule>? CustomRules = null);

public sealed record HealthResponse(
    string Status,
    string Product,
    string Version,
    string Runtime,
    SovereigntyPosture Sovereignty,
    bool AuthEnabled,
    string Timestamp);

public sealed record ScanProgressResponse(
    string WorkspaceId,
    bool Running,
    string? ScanId = null,
    string? Phase = null,
    int SourcesListed = 0,
    int SourcesTotal = 0,
    int ItemsInspected = 0,
    int ItemsTotal = 0,
    string? StartedAt = null);

public sealed record SignInRequest(string? ApiKey);

/// <summary>Whether sign-in is needed, and the role of the current session if there is one.</summary>
public sealed record SessionResponse(bool SignInRequired, string? Role);

public sealed record SourcesListResponse(IReadOnlyList<DataSourceConfig> Sources);
public sealed record ScansListResponse(IReadOnlyList<ScanRecord> Scans);
/// <param name="Total">How many match, of which this is one page.</param>
/// <param name="All">How many there are in the workspace.</param>
/// <param name="Active">How many in the workspace still need something done.</param>
/// <param name="ConnectorTypes">The kinds of source with findings.</param>
/// <param name="Unconfirmed">Items of these findings that the latest scan could not see again.</param>
public sealed record FindingsListResponse(
    IReadOnlyList<FindingRecord> Findings, int Total, int Offset, int Limit, int All, int Active, IReadOnlyList<string> ConnectorTypes, IReadOnlyList<UnconfirmedItem> Unconfirmed);

/// <summary>An item the latest scan could not see again, so what is known of it is from before.</summary>
public sealed record UnconfirmedItem(string AssetId, string InspectionStatus, string? LastObservedAt);

public sealed record FindingDetailResponse(FindingRecord Finding, UnconfirmedItem? Unconfirmed);

public sealed record FindingIdsResponse(IReadOnlyList<string> Ids);

/// <param name="Total">How many match, of which this is one page.</param>
/// <param name="All">How many there are in the workspace.</param>
/// <param name="ConnectorTypes">The kinds of source with items.</param>
public sealed record AssetsListResponse(IReadOnlyList<ScannedAssetRecord> Assets, int Total, int Offset, int Limit, int All, IReadOnlyList<string> ConnectorTypes);
public sealed record BootstrapResponse(int SourcesConfigured, ScanRecord Scan, int FindingsCount);
public sealed record TriggerScanResponse(ScanRecord Scan, int AssetsScanned, int FindingsCount, int ComplianceReadiness);
public sealed record BulkTriageResponse(int UpdatedCount, IReadOnlyList<string> NotFoundIds, IReadOnlyList<FindingRecord> Findings);
public sealed record DeleteResponse(bool Deleted);
public sealed record ErrorResponse(string Error);
public sealed record AlignrChecksResponse(string WorkspaceId, string? ScanId, int TotalChecks, IReadOnlyList<AlignrCheckResult> Checks);

public sealed record EvidenceSovereigntyAttestation(
    bool SelfHosted,
    bool OffshoreDataTransfer,
    bool RawSensitiveValuesRetained,
    string Note);

public sealed record EvidenceSummaryStats(
    int AssetsScanned,
    int SensitiveAssets,
    int ShadowAssets,
    int FindingsTotal,
    int ComplianceReadinessPercent);

public sealed record EvidencePackPayload(
    string SchemaVersion,
    string GeneratedAt,
    EvidenceSovereigntyAttestation SovereigntyAttestation,
    string OrganisationName,
    ScanRecord? Scan,
    EvidenceSummaryStats Summary,
    ComplianceSummary Compliance,
    IReadOnlyList<FindingRecord> Findings,
    IReadOnlyList<IdentityReachSummary> TopBlastRadiusIdentities);

public sealed record SignedEvidencePack(
    string ManifestSha256,
    string SchemaVersion,
    string GeneratedAt,
    EvidenceSovereigntyAttestation SovereigntyAttestation,
    string OrganisationName,
    ScanRecord? Scan,
    EvidenceSummaryStats Summary,
    ComplianceSummary Compliance,
    IReadOnlyList<FindingRecord> Findings,
    IReadOnlyList<IdentityReachSummary> TopBlastRadiusIdentities,
    EvidenceSignature? Signature = null);

/// <param name="Fingerprint">A short form of the public key, for people to compare.</param>
/// <param name="PublicKey">The public key, in PEM form.</param>
/// <param name="Value">The signature in Base64, over the kind of file and its SHA-256.</param>
public sealed record EvidenceSignature(string Algorithm, string Fingerprint, string PublicKey, string Value);

/// <summary>The key this Riffle signs evidence with, for assessors to compare.</summary>
public sealed record EvidenceKeyResponse(string Algorithm, string Fingerprint, string PublicKey);

public static class SignatureStates
{
    /// <summary>Nothing shows who made it.</summary>
    public const string Unsigned = "unsigned";

    /// <summary>Signed with the key that was expected.</summary>
    public const string Trusted = "trusted";

    /// <summary>Signed, with a key the reader has to recognise.</summary>
    public const string UnknownKey = "unknown-key";

    /// <summary>The signature does not match, so something was changed.</summary>
    public const string Broken = "broken";
}

public sealed record BlastRadiusSummaryExport(
    string? ScanId,
    string? GeneratedAt,
    IReadOnlyList<IdentityReachSummary> TopIdentities,
    IReadOnlyList<AssetReachSummary> ExposedAssets);

public sealed record AssessorPackFileHash(
    string Path,
    string Sha256,
    long SizeBytes);

public sealed record AssessorPackManifest(
    string SchemaVersion,
    string GeneratedAt,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    bool SovereignSelfHosted,
    IReadOnlyList<AssessorPackFileHash> Files);

public sealed record AssessorPackVerificationResult(
    bool Valid,
    string? SchemaVersion,
    string? WorkspaceId,
    string? OrganisationName,
    string? ScanId,
    int FilesVerified,
    bool EvidenceSignatureValid,
    bool AuditChainValid,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings,
    string Signature = SignatureStates.Unsigned,
    string? SignedBy = null);

/// <param name="AssetId">The one item it covers. Without it, the pattern applies to every source.</param>
public sealed record SuppressionRule(
    string Id,
    string PathPattern,
    string? RuleId,
    string Reason,
    string? CreatedBy = null,
    string? ExpiresAt = null,
    string? AssetId = null);

/// <summary>When a workspace is scanned by itself.</summary>
/// <param name="Time">The time of day, such as 02:00.</param>
/// <param name="TimeZone">Such as Australia/Sydney, so that daylight saving is followed.</param>
/// <param name="Days">Any of mon, tue, wed, thu, fri, sat and sun. Leave it out for every day.</param>
public sealed record ScanSchedule(string Time, string TimeZone, IReadOnlyList<string>? Days = null);

public sealed record WorkspaceScanPolicy(
    IReadOnlyList<CustomClassifierRule> CustomRules,
    IReadOnlyList<string> DisabledRuleIds,
    IReadOnlyList<string> ExcludePathPatterns,
    int StaleThresholdDays = 180,
    int MinFindingRiskScore = 0,
    string? UpdatedAt = null,
    string? AlertWebhookUrl = null,
    string AlertMinSeverity = Severities.High,
    bool AlertOnExposureDrift = true,
    string? AlertSecretEnvVar = null,
    int RetainLastNScans = 50,
    Dictionary<string, string>? PurviewLabelPspfMap = null,
    IReadOnlyList<SuppressionRule>? Suppressions = null,
    FindingSlaPolicy? SlaPolicy = null,
    IReadOnlyList<string>? AllowedRegions = null,
    IReadOnlyList<string>? Frameworks = null,
    ScanSchedule? Schedule = null,
    string? AlertFormat = null)
{
    public static WorkspaceScanPolicy Default() =>
        new([], [], [], StaleThresholdDays: 180, MinFindingRiskScore: 0, UpdatedAt: null, RetainLastNScans: 50, PurviewLabelPspfMap: null, Suppressions: [], SlaPolicy: FindingSlaPolicy.Default(), AllowedRegions: null);
}

public sealed record ScanDiffAssetRef(
    string AssetId,
    string Name,
    string RepositoryName,
    string ConnectorType,
    int RiskScore,
    IReadOnlyList<string> Exposures,
    IReadOnlyList<string> DataClasses);

public sealed record ScanExposureDriftItem(
    string AssetId,
    string Name,
    string RepositoryName,
    IReadOnlyList<string> AddedExposures,
    IReadOnlyList<string> RemovedExposures,
    int PreviousRiskScore,
    int CurrentRiskScore);

/// <param name="NewSensitiveCount">How many there are. The API lists only the first of them, as it does with the other lists.</param>
public sealed record ScanDiffReport(
    string CurrentScanId,
    string? PreviousScanId,
    string GeneratedAt,
    int CurrentPostureScore,
    int? PreviousPostureScore,
    int PostureScoreDelta,
    int NewSensitiveCount,
    int RemovedSensitiveCount,
    int ExposureChangeCount,
    IReadOnlyList<ScanDiffAssetRef> NewSensitiveAssets,
    IReadOnlyList<ScanDiffAssetRef> RemovedSensitiveAssets,
    IReadOnlyList<ScanExposureDriftItem> ExposureChanges);

public static class RemediationLanguages
{
    public const string Shell = "bash";
    public const string PowerShell = "powershell";

    /// <summary>Steps for a person to follow, not something to run.</summary>
    public const string Words = "text";
}

/// <param name="Warning">What this breaks or replaces, or null if it only reads, copies or adds.</param>
public sealed record RemediationCommand(
    string Platform,
    string Title,
    string Command,
    string Notes,
    string Language = RemediationLanguages.Shell,
    string? Warning = null);

public sealed record RemediationPlaybook(
    string FindingId,
    string Title,
    string Severity,
    string ConnectorType,
    string CanonicalUri,
    IReadOnlyList<string> ChecklistSteps,
    IReadOnlyList<RemediationCommand> Commands,
    IReadOnlyList<ComplianceControlRef> ComplianceControls);

public sealed record AuditLogEntry(
    string Id,
    string WorkspaceId,
    string Timestamp,
    string Actor,
    string Action,
    string? TargetId,
    string Summary,
    string PreviousHash,
    string EntryHash);

public sealed record AuditLogResponse(
    string WorkspaceId,
    bool ChainVerified,
    int TotalEvents,
    IReadOnlyList<AuditLogEntry> Events,
    int? MatchingEvents = null);

public sealed record WebhookAlertFindingSummary(
    string Id,
    string Title,
    string Severity,
    int RiskScore,
    string Category,
    string ConnectorType,
    string RepositoryName,
    string AssetPath,
    string? PspfLevel,
    IReadOnlyList<string> DataClasses,
    IReadOnlyList<string> Exposures,
    IReadOnlyList<string> ComplianceControls,
    IReadOnlyList<string> MaskedSamples);

public static class AlertFormats
{
    /// <summary>Riffle's own JSON, for a SIEM or a script. This is what is sent when no format is chosen.</summary>
    public const string Riffle = "riffle";

    public const string Slack = "slack";
    public const string Teams = "teams";

    public static bool IsKnown(string? format) => format is null or Riffle or Slack or Teams;
}

public static class AlertEvents
{
    public const string Test = "riffle.webhook.test";
    public const string Findings = "riffle.findings.alert";
    public const string AccessChanged = "riffle.exposure.drift";

    /// <summary>A source that could be read before cannot be now.</summary>
    public const string SourceProblem = "riffle.source.problem";

    public const string ScanFailed = "riffle.scan.failed";
}

/// <param name="TriggeringFindings">The riskiest of them. TriggeringFindingsCount is how many there are.</param>
/// <param name="Problems">What stopped the scan, or which sources can no longer be read.</param>
public sealed record WebhookAlertPayload(
    string SchemaVersion,
    string EventType,
    string Timestamp,
    string WorkspaceId,
    string? ScanId,
    int PostureScore,
    int NewFindingsCount,
    int ExposureDriftCount,
    IReadOnlyList<WebhookAlertFindingSummary> TriggeringFindings,
    string SovereigntyNote,
    int TriggeringFindingsCount,
    IReadOnlyList<string> Problems);

public sealed record WebhookDispatchResult(
    bool Delivered,
    int? StatusCode,
    string Message,
    string EventType,
    int AlertFindingCount,
    bool Signed);

public sealed record DuplicateClusterCopy(
    string AssetId,
    string Name,
    string ConnectorType,
    string RepositoryName,
    string Path,
    string CanonicalUri,
    int RiskScore,
    string RiskSeverity,
    IReadOnlyList<string> Exposures,
    string LastModifiedAt,
    bool IsShadowData);

public sealed record DuplicateClusterSummary(
    string ClusterFingerprint,
    string PrimaryAssetName,
    int CopyCount,
    IReadOnlyList<string> ConnectorsInvolved,
    IReadOnlyList<string> DataClasses,
    string? HighestPspfLevel,
    int HighestRiskScore,
    IReadOnlyList<DuplicateClusterCopy> Copies);

public sealed record DuplicateClustersResponse(
    string WorkspaceId,
    string? ScanId,
    int TotalClusters,
    int TotalDuplicateAssets,
    IReadOnlyList<DuplicateClusterSummary> Clusters);

/// <param name="Clusters">Each lists its riskiest copies. CopyCount is how many there are.</param>
/// <param name="Total">How many match, of which this is one page.</param>
/// <param name="All">How many there are in the workspace.</param>
/// <param name="ConnectorTypes">The kinds of source that hold a copy.</param>
public sealed record CopiesListResponse(IReadOnlyList<DuplicateClusterSummary> Clusters, int Total, int Offset, int Limit, int All, IReadOnlyList<string> ConnectorTypes);

public sealed record WorkspaceOverview(
    string WorkspaceId,
    int SourcesConfigured,
    int OpenFindings,
    int CriticalFindings,
    int PostureScore,
    string? LatestScanAt);

public sealed record WorkspacesListResponse(
    IReadOnlyList<WorkspaceOverview> Workspaces);

public sealed record EntitlementMatrixRow(
    string IdentityId,
    string IdentityName,
    string IdentityType,
    bool Anonymous,
    bool External,
    string AccessMechanism,
    int HopCount,
    string AccessPath,
    string AssetId,
    string AssetName,
    string RepositoryName,
    string ConnectorType,
    int RiskScore,
    string Severity,
    string? PspfLevel,
    IReadOnlyList<string> DataClasses);

public sealed record EntitlementMatrixExport(
    string WorkspaceId,
    string? ScanId,
    string GeneratedAt,
    long TotalEntitlements,
    IReadOnlyList<EntitlementMatrixRow> Entitlements,
    bool Truncated = false);

/// <param name="AccessPathCount">How many can reach it. The API lists only the first of them, and of its copies.</param>
public sealed record AssetDetailResponse(
    ScannedAssetRecord Asset,
    IReadOnlyList<FindingRecord> Findings,
    int AccessPathCount,
    int CopyCount,
    IReadOnlyList<BlastRadiusPath> AccessPaths,
    IReadOnlyList<DuplicateClusterCopy> DuplicateSiblings);

public sealed record SystemDiagnosticsResponse(
    string Product,
    string Version,
    string Runtime,
    string OsArchitecture,
    bool NativeAotCompiled,
    long UptimeSeconds,
    double WorkingSetMiB,
    string StorageEngine,
    long? DatabaseSizeBytes,
    int WorkspacesCount,
    IReadOnlyList<string> RegisteredConnectors,
    int ComplianceControlsCount,
    bool AuthEnabled,
    long MaxRequestBodyBytes,
    int RateLimitRequestsPerMinute,
    int ScheduledScanIntervalMinutes,
    SovereigntyPosture Sovereignty,
    string Timestamp,
    bool ReadOnlyKeyEnabled = false,
    bool SqliteIntegrityOk = true,
    long? SqliteWalBytes = null);

public sealed record WalCheckpointResponse(
    bool Ok,
    string StorageEngine,
    int BusyFrames,
    int LogFrames,
    int CheckpointedFrames,
    long? DatabaseSizeBytesAfter,
    long? WalBytesAfter,
    bool IntegrityOk,
    string Timestamp);

public sealed record WorkspaceConfigSourceTemplate(
    string Name,
    string ConnectorType,
    bool Enabled,
    SourceSettings Settings);

public sealed record WorkspaceConfigBundle(
    string SchemaVersion,
    string ExportedAt,
    string WorkspaceId,
    WorkspaceScanPolicy Policy,
    IReadOnlyList<WorkspaceConfigSourceTemplate> Sources);

public sealed record WorkspaceConfigImportResult(
    string WorkspaceId,
    bool PolicyUpdated,
    int SourcesAdded,
    int SourcesUpdated,
    IReadOnlyList<string> Warnings);

public sealed record SuppressFindingRequest(
    string Reason,
    string ExpiresAt,
    string? RuleId = null,
    string? PathPattern = null);

public sealed record SuppressFindingResponse(
    FindingRecord Finding,
    SuppressionRule Rule,
    int TotalPolicySuppressions);

public sealed record AlignrWorkspaceSnapshot(
    string SchemaVersion,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    string GeneratedAt,
    int PostureScore,
    int ComplianceReadinessScore,
    int AssetsScanned,
    int SensitiveAssets,
    int ShadowAssets,
    int ExposedAssets,
    int OpenFindings,
    int OpenCriticalFindings,
    int OpenHighFindings,
    FindingSlaSummary SlaSummary,
    SovereigntyPosture Sovereignty,
    bool AuditChainVerified,
    int AuditEventsCount,
    int DuplicateClustersCount,
    int DuplicateAssetsCount,
    Dictionary<string, FrameworkReadinessStats> FrameworkReadiness,
    IReadOnlyList<AlignrCheckResult> Checks,
    IReadOnlyList<IdentityReachSummary> TopBlastRadiusIdentities,
    string? NdbRiskTier = null,
    bool LikelyEligibleDataBreach = false);

/// <param name="TotalReachablePaths">How many items they can reach. The API lists only the riskiest of them, and of the findings.</param>
public sealed record IdentityDetailResponse(
    IdentityReachSummary Identity,
    int TotalReachablePaths,
    int LinkedFindingCount,
    IReadOnlyList<BlastRadiusPath> Paths,
    IReadOnlyList<FindingRecord> LinkedFindings,
    Dictionary<string, int> ByConnector,
    Dictionary<string, int> ByPspfLevel);

public sealed record DataClassAnalyticsItem(
    string RuleId,
    string Label,
    int SensitiveAssetCount,
    int ExposedAssetCount,
    int ShadowAssetCount,
    int OpenFindingCount);

public sealed record RepositoryRiskItem(
    string RepositoryId,
    string RepositoryName,
    string ConnectorType,
    int TotalAssets,
    int SensitiveAssets,
    int ExposedAssets,
    int OpenFindings,
    int PeakRiskScore,
    string? HighestPspfLevel,
    bool OffshoreFlagged);

public sealed record PostureAnalyticsResponse(
    string WorkspaceId,
    string? ScanId,
    string GeneratedAt,
    IReadOnlyList<DataClassAnalyticsItem> ByDataClass,
    IReadOnlyList<RepositoryRiskItem> TopRiskRepositories,
    Dictionary<string, int> ByFormat,
    Dictionary<string, int> ByExposureType);

public sealed record NdbExposedIdentifierSummary(
    string RuleId,
    string Category,
    string SeriousHarmRationale,
    int ExposedAssetCount,
    int TotalMatchHits,
    bool AnonymousOrPublicExposure,
    bool OffshoreExposure);

public sealed record NdbAffectedRepository(
    string RepositoryName,
    string ConnectorType,
    int ExposedSensitiveAssets,
    IReadOnlyList<string> IdentifierClasses,
    IReadOnlyList<string> ExposureVectors);

public sealed record NdbChecklistItem(
    string StepId,
    string StatutoryReference,
    string Action,
    string Status);

public sealed record NdbTriageReport(
    string SchemaVersion,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    string GeneratedAt,
    string RiskTier,
    string AssessmentSummary,
    int StatutoryAssessmentWindowDays,
    bool LikelyEligibleDataBreach,
    bool ExternalOrAnonymousExposureDetected,
    bool OffshoreExposureDetected,
    int ExposedPersonalInfoAssets,
    int EstimatedAffectedRecords,
    int OpenHighRiskPrivacyFindings,
    IReadOnlyList<NdbExposedIdentifierSummary> ExposedIdentifiers,
    IReadOnlyList<NdbAffectedRepository> AffectedRepositories,
    IReadOnlyList<NdbChecklistItem> StatutoryChecklist,
    IReadOnlyList<string> ImmediateContainmentActions);

public sealed record WorkspacePurgeResponse(
    string WorkspaceId,
    bool Purged,
    string Timestamp);

public sealed record PolicyDryRunAffectedFinding(
    string FindingId,
    string AssetName,
    string AssetPath,
    string Severity,
    int RiskScore,
    string ImpactReason);

public sealed record PolicyDryRunResult(
    string WorkspaceId,
    string? ScanId,
    int CurrentOpenFindings,
    int ProjectedOpenFindings,
    int SuppressedByPathExclusions,
    int SuppressedByTimeBoundRules,
    int SuppressedByDisabledRules,
    int FilteredByMinRiskScore,
    int ProjectedSlaBreaches,
    int ProjectedOffshoreRegionFindings,
    IReadOnlyList<PolicyDryRunAffectedFinding> SampleImpactedFindings,
    // Findings the policy would raise from what is already known, such as data in a region that is no longer approved.
    int NewFindings = 0,
    // True when part of the change needs the files to be read again, so its effect cannot be counted yet.
    bool NeedsScan = false);

public sealed record PostureTrendPoint(
    string ScanId,
    string CompletedAt,
    int PostureScore,
    int AssetsScanned,
    int SensitiveAssetsFound,
    int ShadowAssetsFound,
    int ExposedAssetsFound,
    int FindingsTotal,
    int FindingsCritical,
    int FindingsHigh,
    int NewFindingsCount,
    int ResolvedFindingsCount,
    int CacheHitRatePercent,
    long DurationMs);

public sealed record PostureTrendsResponse(
    string WorkspaceId,
    string GeneratedAt,
    int TotalCompletedScans,
    int? LatestPostureScore,
    int? FirstPostureScore,
    int PostureDelta,
    string Trajectory,
    int PeakOpenCriticalFindings,
    int AverageCacheHitRatePercent,
    IReadOnlyList<PostureTrendPoint> Points);

public sealed record CliRuntimeInfo(
    string Product,
    string Version,
    string Runtime,
    string OsArchitecture,
    bool NativeAotCompiled,
    IReadOnlyList<string> RegisteredConnectors,
    IReadOnlyList<string> ComplianceFrameworks,
    int ComplianceControlsCount,
    SovereigntyPosture Sovereignty);

public sealed record RemediationPlanAction(
    int Priority,
    string ConnectorType,
    string RepositoryName,
    string Platform,
    string Title,
    string Command,
    string Notes,
    string HighestSeverity,
    int PeakRiskScore,
    int AffectedFindingsCount,
    IReadOnlyList<string> AffectedAssets,
    IReadOnlyList<string> ComplianceControls,
    string Language = RemediationLanguages.Shell,
    string? Warning = null);

public sealed record RemediationPlanResponse(
    string SchemaVersion,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    string GeneratedAt,
    int TotalOpenFindings,
    int UniqueActionsCount,
    IReadOnlyList<RemediationPlanAction> Actions);

public sealed record FindingTicketDraftResponse(
    string SchemaVersion,
    string Format,
    string FindingId,
    string WorkspaceId,
    string Priority,
    string Severity,
    string Summary,
    string Description,
    string? SlaDueDate,
    IReadOnlyList<string> Labels,
    IReadOnlyList<string> ComplianceControls,
    Dictionary<string, string> PlatformFields);

public sealed record PruneScansRequest(int? RetainLastN = null);

public sealed record PruneScansResponse(
    string WorkspaceId,
    int RetainedLimit,
    int PrunedCount,
    int RemainingScans,
    string Timestamp);

public sealed record SchedulerWorkspaceStatus(
    string WorkspaceId,
    int EnabledSources,
    bool ScanInProgress,
    string? LatestScanId,
    string? LatestScanCompletedAt,
    string? NextScanAt = null);

public sealed record SchedulerStatusResponse(
    bool Enabled,
    int IntervalMinutes,
    IReadOnlyList<string> ActiveScanWorkspaces,
    IReadOnlyList<SchedulerWorkspaceStatus> Workspaces,
    string Timestamp);

public sealed record FleetWorkspaceSummary(
    string WorkspaceId,
    int SourcesConfigured,
    int AssetsScanned,
    int SensitiveAssets,
    int ExposedAssets,
    int OpenFindings,
    int CriticalFindings,
    int HighFindings,
    int BreachedSlaFindings,
    int PostureScore,
    string NdbRiskTier,
    bool LikelyEligibleDataBreach,
    bool AuditChainVerified,
    string? LatestScanAt);

public sealed record FleetExecutiveSummaryResponse(
    string SchemaVersion,
    string GeneratedAt,
    int TotalWorkspaces,
    int AveragePostureScore,
    int LowestPostureScore,
    int HighestPostureScore,
    int TotalSources,
    int TotalAssetsScanned,
    int TotalSensitiveAssets,
    int TotalExposedAssets,
    int TotalOpenFindings,
    int TotalCriticalFindings,
    int TotalHighFindings,
    int TotalBreachedSlaFindings,
    int WorkspacesWithLikelyNdbBreach,
    bool AllAuditChainsVerified,
    Dictionary<string, int> FrameworkAverageReadiness,
    IReadOnlyList<FleetWorkspaceSummary> Workspaces);

public sealed record PolicyValidationResult(
    bool Valid,
    string? PolicyFile,
    int CustomRulesCount,
    int SuppressionsCount,
    int ExcludePatternsCount,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings);

public sealed record EvidenceSignatureVerificationResult(
    bool Valid,
    string? SchemaVersion,
    string? ExpectedSha256,
    string? ActualSha256,
    string? OrganisationName,
    string? ScanId,
    int FindingsCount,
    string? Error,
    string Signature = SignatureStates.Unsigned,
    string? SignedBy = null);

public sealed record AssetLabelRecommendation(
    string SchemaVersion,
    string AssetId,
    string AssetName,
    string RepositoryName,
    string ConnectorType,
    string? CurrentDeclaredLabel,
    string? ContentDetectedPspfLevel,
    string RecommendedPspfLevel,
    string RecommendedPurviewLabel,
    IReadOnlyList<string> RecommendedCaveats,
    string AlignmentStatus,
    bool ActionRequired,
    IReadOnlyList<string> Rationale,
    string RemediationCommand);

public sealed record EvidenceDiffFindingItem(
    string Id,
    string Fingerprint,
    string Severity,
    int RiskScore,
    string Title,
    string ConnectorType,
    string RepositoryName,
    string AssetPath);

public sealed record EvidencePackDiffReport(
    string SchemaVersion,
    string GeneratedAt,
    string? BaselineScanId,
    string? CurrentScanId,
    int BaselineFindingsCount,
    int CurrentFindingsCount,
    int ReadinessDelta,
    int NewFindingsCount,
    int ResolvedFindingsCount,
    int UnchangedFindingsCount,
    int NewCriticalCount,
    int NewHighCount,
    IReadOnlyList<EvidenceDiffFindingItem> NewFindings,
    IReadOnlyList<EvidenceDiffFindingItem> ResolvedFindings);

public sealed record LabellingAuditAssetItem(
    string AssetId,
    string AssetName,
    string AssetPath,
    string RepositoryName,
    string ConnectorType,
    int RiskScore,
    string RiskSeverity,
    string? CurrentDeclaredLabel,
    string RecommendedPspfLevel,
    string RecommendedPurviewLabel,
    string AlignmentStatus,
    string RemediationCommand);

public sealed record LabellingAuditResponse(
    string SchemaVersion,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    string GeneratedAt,
    int TotalAssets,
    int SensitiveAssets,
    int CompliantCount,
    int UnlabelledCount,
    int UnderLabelledCount,
    int OverLabelledCount,
    int ActionRequiredCount,
    int AlignmentPercent,
    IReadOnlyList<LabellingAuditAssetItem> MismatchedAssets,
    int NotInspectedCount = 0)
{
    /// <summary>The share of labels that were right, in words, because no files checked is not 0% or 100%.</summary>
    public string AlignmentText => TotalAssets == NotInspectedCount ? "Not assessed" : $"{AlignmentPercent}%";
}

public sealed record FindingSlaEscalationItem(
    string FindingId,
    string Title,
    string Severity,
    int RiskScore,
    string Status,
    string ConnectorType,
    string RepositoryName,
    string AssetPath,
    string? Assignee,
    string FirstSeenAt,
    string DueDate,
    int TargetDays,
    int AgeDays,
    int DaysOverdue,
    int DaysRemaining,
    string SlaState,
    string EscalationTier);

public sealed record FindingSlaEscalationDigestResponse(
    string SchemaVersion,
    string WorkspaceId,
    string GeneratedAt,
    FindingSlaPolicy Policy,
    int TotalActiveFindings,
    int BreachedCount,
    int DueSoonCount,
    int ExecutiveEscalationsCount,
    IReadOnlyList<FindingSlaEscalationItem> BreachedFindings,
    IReadOnlyList<FindingSlaEscalationItem> DueSoonFindings);

public sealed record IrapReadinessCheck(
    string CheckId,
    string Domain,
    string ControlReference,
    string Title,
    string Status,
    int Weight,
    string Evidence,
    string Recommendation);

public sealed record IrapReadinessReport(
    string SchemaVersion,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    string GeneratedAt,
    int OverallScore,
    string ReadinessBand,
    int PassedCount,
    int WarningCount,
    int FailedCount,
    IReadOnlyList<IrapReadinessCheck> Checks);

public sealed record PolicyPresetDefinition(
    string Id,
    string Name,
    string Sector,
    string Description,
    IReadOnlyList<string> TargetFrameworks,
    WorkspaceScanPolicy PolicyTemplate);

public sealed record PolicyPresetsResponse(
    string SchemaVersion,
    IReadOnlyList<PolicyPresetDefinition> Presets);

public sealed record ApplyPolicyPresetRequest(
    string PresetId,
    bool PreserveExistingCustomRules = true,
    bool PreserveExistingSuppressions = true,
    bool PreserveWebhookSettings = true);

public sealed record ApplyPolicyPresetResponse(
    string WorkspaceId,
    string AppliedPresetId,
    string AppliedPresetName,
    WorkspaceScanPolicy Policy);

public sealed record DbCheckWorkspaceStatus(
    string WorkspaceId,
    bool AuditChainVerified,
    int AuditEventCount);

public sealed record DbCheckReport(
    bool Ok,
    string DatabasePath,
    bool SqliteIntegrityOk,
    bool AllAuditChainsVerified,
    int WorkspacesChecked,
    IReadOnlyList<DbCheckWorkspaceStatus> Workspaces,
    string CheckedAt);

public sealed record FleetIrapWorkspaceRow(
    string WorkspaceId,
    int IrapScore,
    string ReadinessBand,
    int PassedGates,
    int WarningGates,
    int FailedGates,
    int LabellingAlignmentPercent,
    int OpenCriticalFindings,
    int OpenHighFindings,
    int BreachedSlaFindings,
    string? LatestScanAt);

public sealed record FleetIrapSummaryResponse(
    string SchemaVersion,
    string OrganisationName,
    string GeneratedAt,
    int TotalWorkspaces,
    int AverageIrapScore,
    int AssessmentReadyWorkspaces,
    int RemediationRequiredWorkspaces,
    int CriticalGapsWorkspaces,
    string? LowestScoringWorkspaceId,
    IReadOnlyList<FleetIrapWorkspaceRow> Workspaces);

public sealed record ControlDrilldownFindingItem(
    string FindingId,
    string Severity,
    string Status,
    int RiskScore,
    string ConnectorType,
    string RepositoryName,
    string AssetName,
    string AssetPath,
    string? HighestPspfLevel,
    IReadOnlyList<string> DataClasses,
    IReadOnlyList<string> ExposureTypes,
    string? PrimaryRemediationCommand);

public sealed record ComplianceControlDrilldownResponse(
    string SchemaVersion,
    string WorkspaceId,
    string Framework,
    string FrameworkLabel,
    string ControlId,
    string Section,
    string Title,
    string Obligation,
    string Status,
    int OpenFindingCount,
    int RemediatedFindingCount,
    int AcceptedOrSuppressedCount,
    IReadOnlyList<string> AffectedConnectors,
    IReadOnlyList<string> AffectedRepositories,
    IReadOnlyList<ControlDrilldownFindingItem> Findings,
    IReadOnlyList<RemediationCommand> PriorityRemediationCommands,
    string GeneratedAt);

public sealed record ResidencyRegionSummary(
    string Region,
    bool IsSovereignAllowed,
    int TotalAssets,
    int SensitiveAssets,
    int ExposedAssets,
    IReadOnlyList<string> Connectors);

public sealed record OffshoreSensitiveAssetItem(
    string AssetId,
    string AssetName,
    string AssetPath,
    string RepositoryName,
    string ConnectorType,
    string Region,
    int RiskScore,
    string RiskSeverity,
    string? HighestPspfLevel,
    IReadOnlyList<string> DataClasses,
    string MigrationGuidance);

public sealed record DataResidencyAuditResponse(
    string SchemaVersion,
    string WorkspaceId,
    string OrganisationName,
    string? ScanId,
    string GeneratedAt,
    IReadOnlyList<string> AllowedRegions,
    int TotalAssets,
    int SensitiveAssets,
    int SovereignSensitiveAssets,
    int OffshoreSensitiveAssets,
    int SovereignResidencyPercent,
    string ComplianceStatus,
    IReadOnlyList<ResidencyRegionSummary> Regions,
    IReadOnlyList<OffshoreSensitiveAssetItem> OffshoreAssets,
    int UnknownLocationSensitiveAssets = 0);

/// <summary>Exposures that let anyone on the internet reach an item without signing in.</summary>
public static class PublicExposures
{
    public const string PublicRepository = "public-repository";

    /// <summary>
    /// Anyone on the internet can connect, but still has to sign in. It is not public, so
    /// <see cref="Contains"/> leaves it out.
    /// </summary>
    public const string OpenNetwork = "open-network";

    public static bool Contains(string exposureType) =>
        exposureType is "public-bucket" or "public-container" or "anonymous-link" or PublicRepository;
}

public static class AssuranceStatuses
{
    public const string Compliant = "compliant";
    public const string Attention = "attention";
    public const string NonCompliant = "non-compliant";

    /// <summary>There is evidence, but not enough to support a conclusion.</summary>
    public const string Unverified = "unverified";

    /// <summary>No completed scan has produced any evidence.</summary>
    public const string NotAssessed = "not-assessed";

    /// <summary>Label given to repositories whose location nobody has stated.</summary>
    public const string UnknownRegion = "unknown";
}

public sealed record FleetResidencyWorkspaceRow(
    string WorkspaceId,
    string ComplianceStatus,
    int SovereignResidencyPercent,
    int TotalAssets,
    int SensitiveAssets,
    int SovereignSensitiveAssets,
    int OffshoreSensitiveAssets,
    IReadOnlyList<string> OffshoreRegions,
    IReadOnlyList<string> AllowedRegions,
    string? LatestScanAt,
    int UnknownLocationSensitiveAssets = 0);

public sealed record FleetResidencySummaryResponse(
    string SchemaVersion,
    string OrganisationName,
    string GeneratedAt,
    int TotalWorkspaces,
    int CompliantWorkspaces,
    int NonCompliantWorkspaces,
    int TotalSensitiveAssets,
    int TotalSovereignSensitiveAssets,
    int TotalOffshoreSensitiveAssets,
    int FleetSovereignResidencyPercent,
    string? HighestOffshoreWorkspaceId,
    IReadOnlyList<string> OffshoreRegionsObserved,
    IReadOnlyList<FleetResidencyWorkspaceRow> Workspaces,
    int UnverifiedWorkspaces = 0,
    int TotalUnknownLocationSensitiveAssets = 0);
