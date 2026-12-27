export type ConnectorType =
  | "m365-sharepoint"
  | "aws-s3"
  | "azure-blob"
  | "gcs-bucket"
  | "local-fs"
  | "sqlite-db"
  | "git-repo"
  | "webdav-store"
  | "confluence-dc"
  | "gitlab-repo"
  | "bitbucket-dc"
  | "jira-dc"
  | "opensearch-index"
  | "github-enterprise"
  | "mattermost-chat"
  | "oci-registry"
  | "artifact-repo"
  | "consul-kv"
  | "m365-teams-mail"
  | "k8s-cluster"
  | "servicenow-itsm"
  | "gitea-repo"
  | "schema-registry"
  | "slack-workspace"
  | "azure-devops"
  | "airflow-vars"
  | "google-drive"
  | "databricks-ws"
  | "jenkins-ci"
  | "zendesk-support"
  | "grafana-dashboards"
  | "box-enterprise"
  | "couchdb-store"
  | "nomad-jobs"
  | "redmine-itsm"
  | "sonarqube-code"
  | "prometheus-rules"
  | "dropbox-business"
  | "notion-workspace"
  | "clickhouse-db"
  | "postgresql"
  | "mysql"
  | "sql-server"
  | "mongodb"
  | "vault-posture"
  | "metabase-bi"
  | "superset-bi"
  | "sentry-events"
  | "etcd-kv"
  | "trino-lakehouse"
  | "kafka-connect"
  | "argocd-gitops"
  | "loki-logs"
  | "snowflake-warehouse"
  | "bigquery-warehouse"
  | "terraform-cloud"
  | "rabbitmq-broker"
  | "postgrest-api"
  | "octopus-deploy"
  | "buildkite-ci"
  | "hasura-graphql"
  | "cassandra-stargate"
  | "aws-ssm-params"
  | "azure-appconfig"
  | "aws-secrets-mgr"
  | "azure-keyvault-posture"
  | "gcp-secret-mgr"
  | "neo4j-graph"
  | "aws-dynamodb"
  | "azure-cosmosdb"
  | "gcp-firestore"
  | "aws-rds-posture"
  | "azure-sql-posture"
  | "aws-kms-posture";

export type ConnectorMode = "live" | "local" | "fixture";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type PspfLevel =
  | "OFFICIAL"
  | "OFFICIAL: Sensitive"
  | "PROTECTED"
  | "SECRET"
  | "TOP SECRET";

export type DataClassCategory =
  | "au-government-id"
  | "au-financial"
  | "secret"
  | "pspf-marking";

export type ClassifierRuleId =
  | "AU-TFN"
  | "AU-MEDICARE"
  | "AU-IHI"
  | "AU-HPI"
  | "AU-CRN"
  | "AU-DVA"
  | "AU-VISA-GRANT"
  | "AU-SUPER-USI"
  | "AU-DIN"
  | "AU-NDIS"
  | "AU-STUDENT-USI"
  | "AU-ABN"
  | "AU-ACN"
  | "AU-DRIVER-LICENCE"
  | "AU-PASSPORT"
  | "AU-BSB-ACCOUNT"
  | "PAYMENT-CARD-LUHN"
  | "SECRET-AWS-ACCESS-KEY"
  | "SECRET-AWS-SECRET-KEY"
  | "SECRET-AZURE-CREDENTIAL"
  | "SECRET-GCP-SERVICE-ACCOUNT"
  | "SECRET-GITHUB-TOKEN"
  | "SECRET-JWT"
  | "SECRET-PEM-PRIVATE-KEY"
  | "SECRET-DB-CONNECTION-STRING"
  | "SECRET-SAAS-API-TOKEN"
  | "SECRET-PASSWORD"
  | "PII-HEALTH"
  | "PII-SENSITIVE"
  | "PII-CONTACT"
  | "PSPF-MARKING"
  | "CUSTOM-RULE";

export interface ClassifierHit {
  ruleId: ClassifierRuleId;
  ruleName: string;
  category: DataClassCategory;
  severity: Severity;
  confidence: "high" | "medium";
  maskedValue: string;
  checksumVerified: boolean;
  contextMatched: boolean;
  jurisdiction?: string | null;
  sourceSegment: string;
  offsetStart: number;
  offsetEnd: number;
  pspfLevel?: PspfLevel | null;
  caveats?: string[] | null;
}

export interface PspfMarkingSummary {
  highestLevel: PspfLevel | null;
  highestRank: number;
  levelsDetected: PspfLevel[];
  caveats: string[];
  mipLabels: Array<{
    guid: string;
    name: string | null;
    enabled: boolean;
    mappedLevel: PspfLevel | null;
    source: string;
  }>;
}

export interface ClassificationResult {
  formatInspected: string;
  bytesInspected: number;
  textLength: number;
  truncated: boolean;
  hits: ClassifierHit[];
  uniqueRuleIds: ClassifierRuleId[];
  countsByRule: Record<string, number>;
  highestSeverity: Severity | null;
  pspf: PspfMarkingSummary;
  warnings: string[];
  /** Where in the file it was found, most first, up to 20 parts. Absent when it was all in the main text. */
  foundIn?: FilePart[] | null;
  /** How many parts hold something, including those not listed. */
  foundInCount?: number;
}

/** A sheet, page, message or attachment, and how many different values of each kind it holds. */
export interface FilePart {
  name: string;
  counts: Partial<Record<ClassifierRuleId, number>>;
}

export type PrincipalType =
  | "user"
  | "group"
  | "role"
  | "service-principal"
  | "external-guest"
  | "anonymous"
  | "aws-account";

export type ExposureType =
  | "public-bucket"
  | "public-container"
  | "public-repository"
  | "anonymous-link"
  | "external-share"
  | "tenant-wide-link"
  | "overly-broad-group"
  | "cross-account-access"
  | "world-readable"
  | "open-network"
  | "unencrypted-storage"
  | "offshore-region";

export interface ShadowSignal {
  type:
    | "duplicate-sensitive-copy"
    | "unmanaged-location"
    | "stale-sensitive-data"
    | "unlabelled-high-sensitivity"
    | "classification-mismatch"
    | "personal-drive-sensitive-data"
    | "git-history-leak";
  label: string;
  detail: string;
  severityWeight: number;
}

export interface ExposureFindingDetail {
  type: ExposureType;
  label: string;
  detail: string;
  principalIds: string[];
  severityWeight: number;
}

export interface ScannedAssetRecord {
  id: string;
  scanId: string;
  sourceId: string;
  connectorType: ConnectorType;
  repositoryId: string;
  repositoryName: string;
  canonicalUri: string;
  name: string;
  path: string;
  mimeType: string;
  sizeBytes: number;
  contentSha256: string | null;
  lastModifiedAt: string;
  ownerPrincipalId: string | null;
  ownerDisplayName: string | null;
  declaredLabel: PspfLevel | null;
  classification: ClassificationResult;
  exposures: ExposureFindingDetail[];
  shadowSignals: ShadowSignal[];
  isSensitive: boolean;
  isShadowData: boolean;
  riskScore: number;
  riskSeverity: Severity;
  reachablePrincipalCount: number;
  anonymousReachable: boolean;
  externalReachable: boolean;
  inspectionStatus?: "unreadable" | "carried-forward" | "not-inspected" | "partly-inspected" | null;
  lastObservedAt?: string | null;
  region?: string | null;
  /** Set for a table that was read only in part, when the source says how large it is. */
  rowsRead?: number | null;
  rowsHeld?: number | null;
}

export type FindingStatus =
  | "open"
  | "in_review"
  | "accepted_risk"
  | "remediated"
  | "false_positive"
  /** Set by Riffle when the policy hides a finding. Nobody can choose it. */
  | "ignored";

export type ComplianceFramework =
  | "PRIVACY_ACT_1988"
  | "PSPF"
  | "ASD_ISM"
  | "APRA_CPS_234"
  | "SOCI_CIRMP"
  | "ESSENTIAL_EIGHT"
  | "STATE_CYBER_AU"
  | "HEALTH_RECORDS_AU"
  | "DEFENCE_DISP"
  | "CDR_OPEN_BANKING"
  | "APRA_CPS_230"
  | "DIGITAL_ID";

export interface ComplianceControlRef {
  framework: ComplianceFramework;
  controlId: string;
  title: string;
}

export interface FindingRecord {
  id: string;
  fingerprint: string;
  scanId: string;
  sourceId: string;
  connectorType: ConnectorType;
  repositoryId: string;
  repositoryName: string;
  assetId: string;
  assetName: string;
  assetPath: string;
  canonicalUri: string;
  title: string;
  summary: string;
  category: string;
  severity: Severity;
  riskScore: number;
  status: FindingStatus;
  assignee: string | null;
  notes: string | null;
  dataClasses: ClassifierRuleId[];
  pspfLevel: PspfLevel | null;
  caveats: string[];
  exposures: ExposureType[];
  shadowSignals: ShadowSignal["type"][];
  maskedSamples: Array<{
    ruleId: ClassifierRuleId;
    ruleName: string;
    maskedValue: string;
    sourceSegment: string;
  }>;
  reachablePrincipals: Array<{
    principalId: string;
    displayName: string;
    type: PrincipalType;
    viaPath: string;
  }>;
  complianceControls: ComplianceControlRef[];
  remediationSteps: string[];
  firstSeenAt: string;
  lastSeenAt: string;
  occurrenceCount: number;
  acceptedUntil?: string | null;
  /** How many different values of each kind the item holds. Absent on findings from before Riffle kept it. */
  dataCounts?: Partial<Record<ClassifierRuleId, number>> | null;
  foundIn?: FilePart[] | null;
  foundInCount?: number;
}

export interface BlastRadiusNode {
  id: string;
  label: string;
  kind:
    | "identity"
    | "group"
    | "role"
    | "external"
    | "anonymous"
    | "repository"
    | "asset"
    | "data-class";
  connectorType?: ConnectorType | null;
  severity?: Severity | null;
  pspfLevel?: PspfLevel | null;
  riskScore?: number | null;
}

export interface BlastRadiusEdge {
  id: string;
  from: string;
  to: string;
  relation: "member-of" | "granted-access" | "contains" | "classified-as";
  label: string;
}

export interface BlastRadiusPath {
  identityId: string;
  identityName: string;
  identityType: PrincipalType;
  assetId: string;
  assetName: string;
  repositoryName: string;
  connectorType: ConnectorType;
  riskScore: number;
  severity: Severity;
  dataClasses: ClassifierRuleId[];
  pspfLevel: PspfLevel | null;
  hops: string[];
  accessMechanism: string;
  anonymous: boolean;
  external: boolean;
}

export interface IdentityReachSummary {
  identityId: string;
  displayName: string;
  type: PrincipalType;
  external: boolean;
  anonymous: boolean;
  broadScope: boolean;
  reachableSensitiveAssetCount: number;
  criticalAssetCount: number;
  highestRiskScore: number;
  highestPspfLevel: PspfLevel | null;
  dataClassesReachable: ClassifierRuleId[];
  samplePaths: BlastRadiusPath[];
}

/** Who has access and how, for one search. The totals count every match, not only those listed. */
export interface AccessSearchResponse {
  identities: IdentityReachSummary[];
  totalIdentities: number;
  paths: BlastRadiusPath[];
  totalPaths: number;
}

export interface AssetReachSummary {
  assetId: string;
  assetName: string;
  repositoryName: string;
  connectorType: ConnectorType;
  riskScore: number;
  pspfLevel: PspfLevel | null;
  dataClasses: ClassifierRuleId[];
  reachableIdentityCount: number;
  anonymousReachable: boolean;
  externalReachable: boolean;
  paths: BlastRadiusPath[];
}

export interface BlastRadiusGraph {
  scanId: string | null;
  generatedAt: string;
  nodes: BlastRadiusNode[];
  edges: BlastRadiusEdge[];
  paths: BlastRadiusPath[];
  topIdentities: IdentityReachSummary[];
  exposedAssets: AssetReachSummary[];
  /** Every identity and path found, which can be more than the lists above hold. */
  totalIdentities: number;
  totalPaths: number;
  truncated: boolean;
}

export interface ComplianceControlAssessment {
  framework: ComplianceFramework;
  controlId: string;
  section: string;
  title: string;
  obligation: string;
  status: AssuranceStatus;
  findingCount: number;
  affectedAssetCount: number;
  highestSeverity: Severity | null;
  findingIds: string[];
}

export interface ComplianceSummary {
  scanId: string | null;
  generatedAt: string;
  overallReadinessScore: number;
  limitation?: string | null;
  byFramework: Record<
    ComplianceFramework,
    {
      label: string;
      totalControls: number;
      compliantControls: number;
      attentionControls: number;
      nonCompliantControls: number;
      readinessPercent: number;
      /** Which version of the instrument the controls were checked against. */
      edition?: string | null;
      source?: string | null;
    }
  >;
  controls: ComplianceControlAssessment[];
}

export interface SourceSettings {
  mode: ConnectorMode;
  cloud?: "COMMERCIAL" | "GCC_HIGH" | "DOD";
  tenantId?: string;
  clientId?: string;
  clientSecretEnvVar?: string;
  delegatedTokenEnvVar?: string;
  includeSites?: string[];
  includeOneDrive?: boolean;
  fixtureScenario?: "au-gov-agency" | "regulated-enterprise";
  region?: string;
  roleArn?: string;
  externalId?: string;
  accountId?: string;
  bucketAllowlist?: string[];
  endpointUrl?: string;
  forcePathStyle?: boolean;
  authMode?: string;
  subscriptionId?: string;
  storageAccountAllowlist?: string[];
  rootPath?: string;
  includeHidden?: boolean;
  followSymlinks?: boolean;
  maxDepth?: number;
  excludeDirs?: string[];
  maxSampleRows?: number;
  tableAllowlist?: string[];
  projectId?: string;
  serviceAccountJsonEnvVar?: string;
  branch?: string;
  maxCommits?: number;
  publicAccess?: boolean;
  usernameEnvVar?: string;
  maxItemsPerRepository?: number;
  clientCertificatePath?: string;
}

export interface DataSourceConfig {
  id: string;
  name: string;
  connectorType: ConnectorType;
  enabled: boolean;
  settings: SourceSettings;
  createdAt: string;
  updatedAt: string;
  lastTestedAt: string | null;
  lastTestStatus: "ok" | "error" | null;
  lastTestMessage: string | null;
}

export interface ScanProgress {
  workspaceId: string;
  running: boolean;
  scanId?: string | null;
  phase?: "listing" | "inspecting" | "finishing" | "cancelling" | null;
  sourcesListed: number;
  sourcesTotal: number;
  itemsInspected: number;
  itemsTotal: number;
  startedAt?: string | null;
}

export interface SessionResponse {
  signInRequired: boolean;
  role?: "admin" | "read-only" | null;
}

export type AssuranceStatus = "compliant" | "attention" | "non-compliant" | "unverified" | "not-assessed";

export type SourceCoverageStatus = "complete" | "partial" | "failed" | "not-targeted" | "never-observed";

export interface CoverageGap {
  scope: "inventory" | "content" | "posture" | "identity";
  detail: string;
  httpStatus?: number | null;
  count: number;
}

export interface ScanSourceOutcome {
  sourceId: string;
  sourceName: string;
  connectorType: ConnectorType;
  status: SourceCoverageStatus;
  assetsObserved: number;
  assetsUnreadable: number;
  assetsCarriedForward: number;
  gaps: CoverageGap[];
  snapshotCollectedAt?: string | null;
  errorMessage?: string | null;
  /** False when the latest scan left this source out and its last known result is shown. */
  targeted?: boolean;
  sampleData?: boolean;
  attemptedAt?: string | null;
}

export interface ScanRecord {
  id: string;
  status: "running" | "completed" | "failed" | "cancelled";
  startedAt: string;
  completedAt: string | null;
  sourceIds: string[];
  assetsScanned: number;
  sensitiveAssetsFound: number;
  shadowAssetsFound: number;
  exposedAssetsFound: number;
  findingsTotal: number;
  findingsCritical: number;
  findingsHigh: number;
  findingsMedium: number;
  findingsLow: number;
  postureScore: number;
  newFindingsCount?: number;
  resolvedFindingsCount?: number;
  cacheHits?: number;
  freshlyClassified?: number;
  durationMs?: number;
  warnings: string[];
  errorMessage: string | null;
  sourceOutcomes?: ScanSourceOutcome[] | null;
  assetsUnreadable?: number;
  assetsCarriedForward?: number;
  assetsNotInspected?: number;
  assetsPartlyInspected?: number;
  coverageComplete?: boolean;
}

export interface ConnectorPostureItem {
  connectorType: ConnectorType;
  assetCount: number;
  sensitiveAssets: number;
  exposedAssets: number;
  openFindings: number;
  criticalFindings: number;
}

export interface WorkspaceOverview {
  workspaceId: string;
  sourcesConfigured: number;
  openFindings: number;
  criticalFindings: number;
  postureScore: number;
  latestScanAt: string | null;
}

export interface WorkspacesListResponse {
  workspaces: WorkspaceOverview[];
}

export interface DashboardSummary {
  sovereignty: {
    selfHosted: boolean;
    outboundTelemetryEnabled: boolean;
    rawSecretsStored: boolean;
    dataResidency: string;
  };
  latestScan: ScanRecord | null;
  scanTrend?: {
    previousPostureScore: number | null;
    postureScoreDelta: number;
    newFindingsCount: number;
    resolvedFindingsCount: number;
    cacheHitRatePercent: number;
  };
  postureScore: number;
  /** What the score would be without the open findings of the highest severity present. */
  scoreIfWorstFixed?: number | null;
  sourcesConfigured: number;
  assetsScanned: number;
  sensitiveAssets: number;
  shadowAssets: number;
  exposedAssets: number;
  duplicateSensitiveClusters: number;
  findingsBySeverity: Record<Severity, number>;
  findingsByStatus: Record<FindingStatus, number>;
  dataClassBreakdown: Array<{
    ruleId: ClassifierRuleId;
    label: string;
    assetCount: number;
    hitCount: number;
  }>;
  pspfBreakdown: Array<{
    level: PspfLevel;
    assetCount: number;
  }>;
  exposureBreakdown: Array<{
    type: ExposureType;
    assetCount: number;
  }>;
  topBlastRadiusIdentities: IdentityReachSummary[];
  recentScans: ScanRecord[];
  connectorBreakdown?: ConnectorPostureItem[];
  slaSummary?: FindingSlaSummary | null;
  /** Null when no schedule is set. */
  nextScanAt?: string | null;
}

export interface FindingSlaPolicy {
  criticalDays: number;
  highDays: number;
  mediumDays: number;
  lowDays: number;
}

export interface FindingSlaSummary {
  breachedCount: number;
  dueSoonCount: number;
  onTrackCount: number;
  breachedCriticalCount: number;
  breachedHighCount: number;
  oldestOpenDays: number;
  policy: FindingSlaPolicy;
}

export interface FindingHistoryResponse {
  findingId: string;
  workspaceId: string;
  totalEvents: number;
  events: AuditLogEntry[];
}

export interface WorkspaceConfigSourceTemplate {
  name: string;
  connectorType: ConnectorType;
  enabled: boolean;
  settings: SourceSettings;
}

export interface WorkspaceConfigBundle {
  schemaVersion: string;
  exportedAt: string;
  workspaceId: string;
  policy: WorkspaceScanPolicy;
  sources: WorkspaceConfigSourceTemplate[];
}

export interface WorkspaceConfigImportResult {
  workspaceId: string;
  policyUpdated: boolean;
  sourcesAdded: number;
  sourcesUpdated: number;
  warnings: string[];
}

export interface RemediationCommand {
  platform: string;
  title: string;
  command: string;
  notes: string;
  /** "text" means steps to follow, not something to run. */
  language: "bash" | "powershell" | "text";
  /** What it breaks or replaces, or null if it only reads, copies or adds. */
  warning?: string | null;
}

export interface RemediationPlaybook {
  findingId: string;
  title: string;
  severity: Severity;
  connectorType: ConnectorType;
  canonicalUri: string;
  checklistSteps: string[];
  commands: RemediationCommand[];
  complianceControls: ComplianceControlRef[];
}

export interface CustomClassifierRule {
  id: string;
  name: string;
  pattern: string;
  severity: Severity;
  caseInsensitive?: boolean;
}

export interface SuppressionRule {
  id: string;
  pathPattern: string;
  ruleId?: string | null;
  reason: string;
  /** The one item it covers. Without it, the pattern applies to every source. */
  assetId?: string | null;
  createdBy?: string | null;
  expiresAt?: string | null;
}

export type Weekday = "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun";

/** When a workspace is scanned by itself. */
export interface ScanSchedule {
  /** The time of day, such as "02:00". */
  time: string;
  timeZone: string;
  /** Null for every day. */
  days?: Weekday[] | null;
}

export interface WorkspaceScanPolicy {
  customRules: CustomClassifierRule[];
  disabledRuleIds: string[];
  excludePathPatterns: string[];
  staleThresholdDays: number;
  minFindingRiskScore: number;
  updatedAt?: string | null;
  /** An address, or the name of an environment variable that holds one. */
  alertWebhookUrl?: string | null;
  /** Null for Riffle's own JSON. */
  alertFormat?: "slack" | "teams" | null;
  alertMinSeverity?: Severity;
  alertOnExposureDrift?: boolean;
  alertSecretEnvVar?: string | null;
  retainLastNScans?: number;
  purviewLabelPspfMap?: Record<string, PspfLevel> | null;
  suppressions?: SuppressionRule[];
  slaPolicy?: FindingSlaPolicy | null;
  allowedRegions?: string[] | null;
  /** The obligations that apply, or null for all of them. */
  frameworks?: ComplianceFramework[] | null;
  schedule?: ScanSchedule | null;
}

export interface WebhookDispatchResult {
  delivered: boolean;
  statusCode?: number | null;
  message: string;
  eventType: string;
  alertFindingCount: number;
  signed: boolean;
}

export interface AuditLogEntry {
  id: string;
  workspaceId: string;
  timestamp: string;
  actor: string;
  action: string;
  targetId?: string | null;
  summary: string;
  previousHash: string;
  entryHash: string;
}

export interface AuditLogResponse {
  workspaceId: string;
  chainVerified: boolean;
  /** Every entry in the log, which is usually more than the ones below. */
  totalEvents: number;
  events: AuditLogEntry[];
  matchingEvents?: number | null;
}

export interface ScanDiffAssetRef {
  assetId: string;
  name: string;
  repositoryName: string;
  connectorType: ConnectorType;
  riskScore: number;
  exposures: ExposureType[];
  dataClasses: ClassifierRuleId[];
}

export interface ScanExposureDriftItem {
  assetId: string;
  name: string;
  repositoryName: string;
  addedExposures: ExposureType[];
  removedExposures: ExposureType[];
  previousRiskScore: number;
  currentRiskScore: number;
}

export interface ScanDiffReport {
  currentScanId: string;
  previousScanId: string | null;
  generatedAt: string;
  currentPostureScore: number;
  previousPostureScore: number | null;
  postureScoreDelta: number;
  /** How many there are. The lists hold only the first of them. */
  newSensitiveCount: number;
  removedSensitiveCount: number;
  exposureChangeCount: number;
  newSensitiveAssets: ScanDiffAssetRef[];
  removedSensitiveAssets: ScanDiffAssetRef[];
  exposureChanges: ScanExposureDriftItem[];
}

export interface DuplicateClusterCopy {
  assetId: string;
  name: string;
  connectorType: ConnectorType;
  repositoryName: string;
  path: string;
  canonicalUri: string;
  riskScore: number;
  riskSeverity: Severity;
  exposures: ExposureType[];
  lastModifiedAt: string;
  isShadowData: boolean;
}

export interface DuplicateClusterSummary {
  clusterFingerprint: string;
  primaryAssetName: string;
  copyCount: number;
  connectorsInvolved: ConnectorType[];
  dataClasses: ClassifierRuleId[];
  highestPspfLevel: PspfLevel | null;
  highestRiskScore: number;
  copies: DuplicateClusterCopy[];
}

/** One page of a list. */
interface ListPage {
  /** How many match. */
  total: number;
  offset: number;
  limit: number;
  /** How many there are in the workspace. */
  all: number;
  /** The kinds of source there are results from. */
  connectorTypes: ConnectorType[];
}

export interface FindingsListResponse extends ListPage {
  findings: FindingRecord[];
  /** How many in the workspace still need something done. */
  active: number;
  unconfirmed: UnconfirmedItem[];
}

export interface AssetsListResponse extends ListPage {
  assets: ScannedAssetRecord[];
}

export interface CopiesListResponse extends ListPage {
  /** Each lists its riskiest copies. `copyCount` is how many there are. */
  clusters: DuplicateClusterSummary[];
}

/** An item the latest scan could not see again, so what is known of it is from before. */
export interface UnconfirmedItem {
  assetId: string;
  inspectionStatus: NonNullable<ScannedAssetRecord["inspectionStatus"]>;
  lastObservedAt: string | null;
}

export interface FindingDetailResponse {
  finding: FindingRecord;
  unconfirmed: UnconfirmedItem | null;
}

export interface AssetDetailResponse {
  asset: ScannedAssetRecord;
  findings: FindingRecord[];
  /** How many there are. The lists hold only the first of them. */
  accessPathCount: number;
  copyCount: number;
  accessPaths: BlastRadiusPath[];
  duplicateSiblings: DuplicateClusterCopy[];
}

export interface SystemDiagnosticsResponse {
  product: string;
  version: string;
  runtime: string;
  osArchitecture: string;
  nativeAotCompiled: boolean;
  uptimeSeconds: number;
  workingSetMiB: number;
  storageEngine: string;
  databaseSizeBytes?: number | null;
  workspacesCount: number;
  registeredConnectors: ConnectorType[];
  complianceControlsCount: number;
  authEnabled: boolean;
  maxRequestBodyBytes: number;
  rateLimitRequestsPerMinute: number;
  scheduledScanIntervalMinutes: number;
  sovereignty: {
    selfHosted: boolean;
    outboundTelemetryEnabled: boolean;
    rawSecretsStored: boolean;
    dataResidency: string;
  };
  timestamp: string;
  readOnlyKeyEnabled?: boolean;
  sqliteIntegrityOk?: boolean;
  sqliteWalBytes?: number | null;
}

export interface WalCheckpointResponse {
  ok: boolean;
  storageEngine: string;
  busyFrames: number;
  logFrames: number;
  checkpointedFrames: number;
  databaseSizeBytesAfter?: number | null;
  walBytesAfter?: number | null;
  integrityOk: boolean;
  timestamp: string;
}

export interface AssessorPackVerificationResult {
  valid: boolean;
  schemaVersion: string | null;
  workspaceId: string | null;
  organisationName: string | null;
  scanId: string | null;
  filesVerified: number;
  evidenceSignatureValid: boolean;
  auditChainValid: boolean;
  errors: string[];
  warnings: string[];
  signature: SignatureState;
  signedBy?: string | null;
}

/** "trusted" is signed with this server's key, and "unknown-key" with one the reader has to recognise. */
export type SignatureState = "unsigned" | "trusted" | "unknown-key" | "broken";

export interface EvidenceVerification {
  valid: boolean;
  organisationName?: string | null;
  findingsCount: number;
  error?: string | null;
  signature: SignatureState;
  signedBy?: string | null;
}

export interface EvidenceKey {
  algorithm: string;
  fingerprint: string;
  publicKey: string;
}

export interface SuppressFindingRequest {
  reason: string;
  expiresAt: string;
  ruleId?: string | null;
  pathPattern?: string | null;
}

export interface SuppressFindingResponse {
  finding: FindingRecord;
  rule: SuppressionRule;
  totalPolicySuppressions: number;
}

export interface IdentityDetailResponse {
  identity: IdentityReachSummary;
  /** How many there are. The lists hold only the riskiest of them. */
  totalReachablePaths: number;
  linkedFindingCount: number;
  paths: BlastRadiusPath[];
  linkedFindings: FindingRecord[];
  byConnector: Record<string, number>;
  byPspfLevel: Record<string, number>;
}

export interface DataClassAnalyticsItem {
  ruleId: string;
  label: string;
  sensitiveAssetCount: number;
  exposedAssetCount: number;
  shadowAssetCount: number;
  openFindingCount: number;
}

export interface RepositoryRiskItem {
  repositoryId: string;
  repositoryName: string;
  connectorType: ConnectorType;
  totalAssets: number;
  sensitiveAssets: number;
  exposedAssets: number;
  openFindings: number;
  peakRiskScore: number;
  highestPspfLevel: PspfLevel | null;
  offshoreFlagged: boolean;
}

export interface PostureAnalyticsResponse {
  workspaceId: string;
  scanId: string | null;
  generatedAt: string;
  byDataClass: DataClassAnalyticsItem[];
  topRiskRepositories: RepositoryRiskItem[];
  byFormat: Record<string, number>;
  byExposureType: Record<string, number>;
}

export type NdbRiskTier =
  | "not-assessed"
  | "likely-eligible"
  | "expedited-assessment"
  | "containment-monitoring"
  | "no-current-indicators";

export interface NdbExposedIdentifierSummary {
  ruleId: string;
  category: string;
  seriousHarmRationale: string;
  exposedAssetCount: number;
  totalMatchHits: number;
  anonymousOrPublicExposure: boolean;
  offshoreExposure: boolean;
}

export interface NdbAffectedRepository {
  repositoryName: string;
  connectorType: ConnectorType;
  exposedSensitiveAssets: number;
  identifierClasses: string[];
  exposureVectors: string[];
}

export interface NdbChecklistItem {
  stepId: string;
  statutoryReference: string;
  action: string;
  status: "action-required" | "standby" | "clear" | string;
}

export interface NdbTriageReport {
  schemaVersion: string;
  workspaceId: string;
  organisationName: string;
  scanId: string | null;
  generatedAt: string;
  riskTier: NdbRiskTier;
  assessmentSummary: string;
  statutoryAssessmentWindowDays: number;
  likelyEligibleDataBreach: boolean;
  externalOrAnonymousExposureDetected: boolean;
  offshoreExposureDetected: boolean;
  exposedPersonalInfoAssets: number;
  estimatedAffectedRecords: number;
  openHighRiskPrivacyFindings: number;
  exposedIdentifiers: NdbExposedIdentifierSummary[];
  affectedRepositories: NdbAffectedRepository[];
  statutoryChecklist: NdbChecklistItem[];
  immediateContainmentActions: string[];
}

export interface WorkspacePurgeResponse {
  workspaceId: string;
  purged: boolean;
  timestamp: string;
}

export interface PolicyDryRunAffectedFinding {
  findingId: string;
  assetName: string;
  assetPath: string;
  severity: Severity;
  riskScore: number;
  impactReason: string;
}

export interface PolicyDryRunResult {
  workspaceId: string;
  scanId: string | null;
  currentOpenFindings: number;
  projectedOpenFindings: number;
  suppressedByPathExclusions: number;
  suppressedByTimeBoundRules: number;
  suppressedByDisabledRules: number;
  filteredByMinRiskScore: number;
  projectedSlaBreaches: number;
  projectedOffshoreRegionFindings: number;
  sampleImpactedFindings: PolicyDryRunAffectedFinding[];
  newFindings: number;
  /** Part of the change needs the files to be read again, so its effect cannot be counted yet. */
  needsScan: boolean;
}

export interface RemediationPlanAction {
  priority: number;
  connectorType: ConnectorType;
  repositoryName: string;
  platform: string;
  title: string;
  command: string;
  notes: string;
  highestSeverity: Severity;
  peakRiskScore: number;
  affectedFindingsCount: number;
  affectedAssets: string[];
  complianceControls: string[];
}

export interface RemediationPlanResponse {
  schemaVersion: string;
  workspaceId: string;
  organisationName: string;
  scanId: string | null;
  generatedAt: string;
  totalOpenFindings: number;
  uniqueActionsCount: number;
  actions: RemediationPlanAction[];
}

export interface FindingTicketDraftResponse {
  schemaVersion: string;
  format: "jira" | "servicenow" | "generic" | string;
  findingId: string;
  workspaceId: string;
  priority: string;
  severity: Severity;
  summary: string;
  description: string;
  slaDueDate?: string | null;
  labels: string[];
  complianceControls: string[];
  platformFields: Record<string, string>;
}

export interface PruneScansResponse {
  workspaceId: string;
  retainedLimit: number;
  prunedCount: number;
  remainingScans: number;
  timestamp: string;
}

export interface SchedulerWorkspaceStatus {
  workspaceId: string;
  enabledSources: number;
  scanInProgress: boolean;
  latestScanId?: string | null;
  latestScanCompletedAt?: string | null;
}

export interface SchedulerStatusResponse {
  enabled: boolean;
  intervalMinutes: number;
  activeScanWorkspaces: string[];
  workspaces: SchedulerWorkspaceStatus[];
  timestamp: string;
}

export interface FleetWorkspaceSummary {
  workspaceId: string;
  sourcesConfigured: number;
  assetsScanned: number;
  sensitiveAssets: number;
  exposedAssets: number;
  openFindings: number;
  criticalFindings: number;
  highFindings: number;
  breachedSlaFindings: number;
  postureScore: number;
  ndbRiskTier: NdbRiskTier;
  likelyEligibleDataBreach: boolean;
  auditChainVerified: boolean;
  latestScanAt?: string | null;
}

export interface FleetExecutiveSummaryResponse {
  schemaVersion: string;
  generatedAt: string;
  totalWorkspaces: number;
  averagePostureScore: number;
  lowestPostureScore: number;
  highestPostureScore: number;
  totalSources: number;
  totalAssetsScanned: number;
  totalSensitiveAssets: number;
  totalExposedAssets: number;
  totalOpenFindings: number;
  totalCriticalFindings: number;
  totalHighFindings: number;
  totalBreachedSlaFindings: number;
  workspacesWithLikelyNdbBreach: number;
  allAuditChainsVerified: boolean;
  frameworkAverageReadiness: Record<string, number>;
  workspaces: FleetWorkspaceSummary[];
}

export interface AssetLabelRecommendation {
  schemaVersion: string;
  assetId: string;
  assetName: string;
  repositoryName: string;
  connectorType: ConnectorType;
  currentDeclaredLabel?: string | null;
  contentDetectedPspfLevel?: PspfLevel | null;
  recommendedPspfLevel: PspfLevel;
  recommendedPurviewLabel: string;
  recommendedCaveats: string[];
  alignmentStatus: "compliant" | "unlabelled" | "under-labelled" | "over-labelled" | "not-inspected";
  actionRequired: boolean;
  rationale: string[];
  remediationCommand: string;
}

export interface LabellingAuditAssetItem {
  assetId: string;
  assetName: string;
  assetPath: string;
  repositoryName: string;
  connectorType: ConnectorType;
  riskScore: number;
  riskSeverity: Severity;
  currentDeclaredLabel?: string | null;
  recommendedPspfLevel: PspfLevel;
  recommendedPurviewLabel: string;
  alignmentStatus: "compliant" | "unlabelled" | "under-labelled" | "over-labelled" | "not-inspected";
  remediationCommand: string;
}

export interface LabellingAuditResponse {
  schemaVersion: string;
  workspaceId: string;
  organisationName: string;
  scanId?: string | null;
  generatedAt: string;
  totalAssets: number;
  sensitiveAssets: number;
  compliantCount: number;
  unlabelledCount: number;
  underLabelledCount: number;
  overLabelledCount: number;
  actionRequiredCount: number;
  alignmentPercent: number;
  alignmentText: string;
  notInspectedCount: number;
  mismatchedAssets: LabellingAuditAssetItem[];
}

export interface FindingSlaEscalationItem {
  findingId: string;
  title: string;
  severity: Severity;
  riskScore: number;
  status: FindingStatus;
  connectorType: ConnectorType;
  repositoryName: string;
  assetPath: string;
  assignee?: string | null;
  firstSeenAt: string;
  dueDate: string;
  targetDays: number;
  ageDays: number;
  daysOverdue: number;
  daysRemaining: number;
  slaState: "breached" | "due-soon";
  escalationTier: "executive" | "manager" | "upcoming";
}

export interface FindingSlaEscalationDigestResponse {
  schemaVersion: string;
  workspaceId: string;
  generatedAt: string;
  totalActiveFindings: number;
  breachedCount: number;
  dueSoonCount: number;
  executiveEscalationsCount: number;
  breachedFindings: FindingSlaEscalationItem[];
  dueSoonFindings: FindingSlaEscalationItem[];
}

export interface IrapReadinessCheck {
  checkId: string;
  domain: string;
  controlReference: string;
  title: string;
  status: "pass" | "warning" | "fail";
  weight: number;
  evidence: string;
  recommendation: string;
}

export interface IrapReadinessReport {
  schemaVersion: string;
  workspaceId: string;
  organisationName: string;
  scanId?: string | null;
  generatedAt: string;
  overallScore: number;
  readinessBand: "assessment-ready" | "remediation-required" | "critical-gaps" | "not-assessed";
  passedCount: number;
  warningCount: number;
  failedCount: number;
  checks: IrapReadinessCheck[];
}

export interface PolicyPresetDefinition {
  id: string;
  name: string;
  sector: string;
  description: string;
  targetFrameworks: string[];
  policyTemplate: WorkspaceScanPolicy;
}

export interface PolicyPresetsResponse {
  schemaVersion: string;
  presets: PolicyPresetDefinition[];
}

export interface ApplyPolicyPresetResponse {
  workspaceId: string;
  appliedPresetId: string;
  appliedPresetName: string;
  policy: WorkspaceScanPolicy;
}

export interface FleetIrapWorkspaceRow {
  workspaceId: string;
  irapScore: number;
  readinessBand: "assessment-ready" | "remediation-required" | "critical-gaps" | "not-assessed";
  passedGates: number;
  warningGates: number;
  failedGates: number;
  labellingAlignmentPercent: number;
  openCriticalFindings: number;
  openHighFindings: number;
  breachedSlaFindings: number;
  latestScanAt?: string | null;
}

export interface FleetIrapSummaryResponse {
  schemaVersion: string;
  organisationName: string;
  generatedAt: string;
  totalWorkspaces: number;
  averageIrapScore: number;
  assessmentReadyWorkspaces: number;
  remediationRequiredWorkspaces: number;
  criticalGapsWorkspaces: number;
  lowestScoringWorkspaceId?: string | null;
  workspaces: FleetIrapWorkspaceRow[];
}

export interface ControlDrilldownFindingItem {
  findingId: string;
  severity: Severity;
  status: FindingStatus;
  riskScore: number;
  connectorType: ConnectorType;
  repositoryName: string;
  assetName: string;
  assetPath: string;
  highestPspfLevel?: PspfLevel | null;
  dataClasses: string[];
  exposureTypes: string[];
  primaryRemediationCommand?: string | null;
}

export interface ComplianceControlDrilldownResponse {
  schemaVersion: string;
  workspaceId: string;
  framework: ComplianceFramework;
  frameworkLabel: string;
  controlId: string;
  section: string;
  title: string;
  obligation: string;
  status: AssuranceStatus;
  openFindingCount: number;
  remediatedFindingCount: number;
  acceptedOrSuppressedCount: number;
  affectedConnectors: string[];
  affectedRepositories: string[];
  findings: ControlDrilldownFindingItem[];
  priorityRemediationCommands: RemediationCommand[];
  generatedAt: string;
}

export interface ResidencyRegionSummary {
  region: string;
  isSovereignAllowed: boolean;
  totalAssets: number;
  sensitiveAssets: number;
  exposedAssets: number;
  connectors: string[];
}

export interface OffshoreSensitiveAssetItem {
  assetId: string;
  assetName: string;
  assetPath: string;
  repositoryName: string;
  connectorType: ConnectorType;
  region: string;
  riskScore: number;
  riskSeverity: Severity;
  highestPspfLevel?: PspfLevel | null;
  dataClasses: string[];
  migrationGuidance: string;
}

export interface DataResidencyAuditResponse {
  schemaVersion: string;
  workspaceId: string;
  organisationName: string;
  scanId?: string | null;
  generatedAt: string;
  allowedRegions: string[];
  totalAssets: number;
  sensitiveAssets: number;
  sovereignSensitiveAssets: number;
  offshoreSensitiveAssets: number;
  unknownLocationSensitiveAssets: number;
  sovereignResidencyPercent: number;
  complianceStatus: AssuranceStatus;
  regions: ResidencyRegionSummary[];
  offshoreAssets: OffshoreSensitiveAssetItem[];
}

export interface FleetResidencyWorkspaceRow {
  workspaceId: string;
  complianceStatus: AssuranceStatus;
  sovereignResidencyPercent: number;
  totalAssets: number;
  sensitiveAssets: number;
  sovereignSensitiveAssets: number;
  offshoreSensitiveAssets: number;
  offshoreRegions: string[];
  allowedRegions: string[];
  latestScanAt?: string | null;
}

export interface FleetResidencySummaryResponse {
  schemaVersion: string;
  organisationName: string;
  generatedAt: string;
  totalWorkspaces: number;
  compliantWorkspaces: number;
  nonCompliantWorkspaces: number;
  totalSensitiveAssets: number;
  totalSovereignSensitiveAssets: number;
  totalOffshoreSensitiveAssets: number;
  fleetSovereignResidencyPercent: number;
  highestOffshoreWorkspaceId?: string | null;
  offshoreRegionsObserved: string[];
  workspaces: FleetResidencyWorkspaceRow[];
}
