import type {
  AccessSearchResponse,
  AssetDetailResponse,
  AssetLabelRecommendation,
  AssetsListResponse,
  AssessorPackVerificationResult,
  AuditLogResponse,
  BlastRadiusGraph,
  ClassificationResult,
  ComplianceControlDrilldownResponse,
  ComplianceSummary,
  ConnectorType,
  CopiesListResponse,
  DashboardSummary,
  DataResidencyAuditResponse,
  DataSourceConfig,
  EvidenceKey,
  EvidenceVerification,
  FindingDetailResponse,
  FindingHistoryResponse,
  FindingRecord,
  FindingSlaEscalationDigestResponse,
  FindingStatus,
  FindingTicketDraftResponse,
  FindingsListResponse,
  FleetExecutiveSummaryResponse,
  FleetIrapSummaryResponse,
  FleetResidencySummaryResponse,
  IdentityDetailResponse,
  IrapReadinessReport,
  LabellingAuditResponse,
  NdbTriageReport,
  PolicyDryRunResult,
  PolicyPresetsResponse,
  ApplyPolicyPresetResponse,
  WalCheckpointResponse,
  PostureAnalyticsResponse,
  PruneScansResponse,
  RemediationPlanResponse,
  RemediationPlaybook,
  ScanDiffReport,
  ScanProgress,
  SchedulerStatusResponse,
  SessionResponse,
  SourceSettings,
  SuppressFindingRequest,
  SuppressFindingResponse,
  SystemDiagnosticsResponse,
  WebhookDispatchResult,
  WorkspaceConfigBundle,
  WorkspaceConfigImportResult,
  WorkspacePurgeResponse,
  WorkspaceScanPolicy,
  WorkspacesListResponse,
} from "./types";
import { sanitiseWorkspaceId } from "./formatting";
import type { Range } from "./serverList";

const WORKSPACE_STORAGE_KEY = "riffle.activeWorkspaceId";

let currentWorkspaceId = (() => {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return sanitiseWorkspaceId(window.localStorage.getItem(WORKSPACE_STORAGE_KEY));
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
  return "default";
})();

export function getActiveWorkspaceId(): string {
  return currentWorkspaceId;
}

export function setActiveWorkspaceId(workspaceId: string): string {
  const clean = sanitiseWorkspaceId(workspaceId);
  currentWorkspaceId = clean;
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(WORKSPACE_STORAGE_KEY, clean);
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
  return clean;
}

const SESSION_PATH = "/api/v1/session";
let signedOutListener: (() => void) | null = null;

/** Calls back when the server no longer accepts the session, for example after it expires. */
export function onSignedOut(listener: (() => void) | null): void {
  signedOutListener = listener;
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      "X-Riffle-Workspace": currentWorkspaceId,
      ...(init?.headers ?? {}),
    },
  });
  if (response.status === 401 && path !== SESSION_PATH) signedOutListener?.();
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { error?: string };
    throw new Error(body.error ?? `Request failed (${response.status})`);
  }
  return (await response.json()) as T;
}

/** What to look for. Anything left out, empty or false is not asked for. */
export interface ListQuery {
  search?: string;
  connectorType?: string;
  shadowOnly?: boolean;
  sortBy?: string;
  sortDir?: "asc" | "desc";
}

export interface FindingQuery extends ListQuery {
  severity?: string;
  status?: string;
  dueOnly?: boolean;
}

export interface AssetQuery extends ListQuery {
  sensitiveOnly?: boolean;
  /** With `sensitiveOnly`, keeps items that could not be read, because they might be sensitive. */
  orUnread?: boolean;
  exposedOnly?: boolean;
}

export function queryString(params: object): string {
  const asked = Object.entries(params).filter(([, value]) => value !== undefined && value !== "" && value !== false);
  return asked.length > 0 ? `?${new URLSearchParams(asked.map(([name, value]) => [name, String(value)])).toString()}` : "";
}

export const riffleApi = {
  getSession: () => apiFetch<SessionResponse>(SESSION_PATH),
  signIn: (apiKey: string) =>
    apiFetch<SessionResponse>(SESSION_PATH, { method: "POST", body: JSON.stringify({ apiKey }) }),
  signOut: () => apiFetch<SessionResponse>(SESSION_PATH, { method: "DELETE" }),
  getSystemDiagnostics: () =>
    apiFetch<SystemDiagnosticsResponse>("/api/v1/system/diagnostics"),
  getSchedulerStatus: () =>
    apiFetch<SchedulerStatusResponse>("/api/v1/scheduler/status"),
  pruneScans: (retainLastN?: number) =>
    apiFetch<PruneScansResponse>("/api/v1/scans/prune", {
      method: "POST",
      body: JSON.stringify(retainLastN ? { retainLastN } : {}),
    }),
  listWorkspaces: () => apiFetch<WorkspacesListResponse>("/api/v1/workspaces"),
  getFleetSummary: () => apiFetch<FleetExecutiveSummaryResponse>("/api/v1/fleet/summary"),
  getFleetIrapSummary: () => apiFetch<FleetIrapSummaryResponse>("/api/v1/fleet/irap-summary"),
  getFleetResidencySummary: () => apiFetch<FleetResidencySummaryResponse>("/api/v1/fleet/residency-summary"),
  purgeWorkspace: (workspaceId: string) =>
    apiFetch<WorkspacePurgeResponse>(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}`, {
      method: "DELETE",
    }),
  getDashboard: () => apiFetch<DashboardSummary>("/api/v1/dashboard"),
  getPostureAnalytics: () => apiFetch<PostureAnalyticsResponse>("/api/v1/analytics/posture"),
  bootstrapDemo: () =>
    apiFetch<{ sourcesConfigured: number; findingsCount: number }>("/api/v1/demo/bootstrap", {
      method: "POST",
    }),
  getScanProgress: () => apiFetch<ScanProgress>("/api/v1/scans/progress"),
  cancelScan: () => apiFetch<ScanProgress>("/api/v1/scans/cancel", { method: "POST" }),
  startScan: (sourceIds?: string[]) =>
    apiFetch<ScanProgress>("/api/v1/scans?wait=false", {
      method: "POST",
      body: JSON.stringify(sourceIds ? { sourceIds } : {}),
    }),
  listSources: () => apiFetch<{ sources: DataSourceConfig[] }>("/api/v1/sources"),
  createSource: (payload: {
    name: string;
    connectorType: ConnectorType;
    enabled: boolean;
    settings: SourceSettings;
  }) =>
    apiFetch<DataSourceConfig>("/api/v1/sources", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateSource: (id: string, payload: { name?: string; enabled?: boolean; settings?: SourceSettings }) =>
    apiFetch<DataSourceConfig>(`/api/v1/sources/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteSource: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/v1/sources/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  testSource: (id: string) =>
    apiFetch<{ ok: boolean; message: string; identity?: string }>(
      `/api/v1/sources/${encodeURIComponent(id)}/test`,
      { method: "POST" },
    ),
  listFindings: (query: FindingQuery & Range) => apiFetch<FindingsListResponse>(`/api/v1/findings${queryString(query)}`),
  /** The ID of every finding that matches, however many pages they fill. */
  listFindingIds: (query: FindingQuery) => apiFetch<{ ids: string[] }>(`/api/v1/findings/ids${queryString(query)}`),
  getFinding: (id: string) => apiFetch<FindingDetailResponse>(`/api/v1/findings/${encodeURIComponent(id)}`),
  triageFinding: (
    id: string,
    patch: {
      status?: FindingStatus;
      assignee?: string | null;
      notes?: string | null;
      acceptedUntil?: string | null;
    },
  ) =>
    apiFetch<FindingRecord>(`/api/v1/findings/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  bulkTriageFindings: (payload: {
    findingIds: string[];
    status: FindingStatus;
    assignee?: string | null;
    notes?: string | null;
    acceptedUntil?: string | null;
  }) =>
    apiFetch<{ updatedCount: number }>("/api/v1/findings/bulk-triage", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getRemediationPlaybook: (id: string) =>
    apiFetch<RemediationPlaybook>(`/api/v1/findings/${encodeURIComponent(id)}/remediation`),
  getFindingTicketDraft: (id: string, format: "jira" | "servicenow" | "generic" = "jira") =>
    apiFetch<FindingTicketDraftResponse>(
      `/api/v1/findings/${encodeURIComponent(id)}/ticket-draft?format=${encodeURIComponent(format)}`,
    ),
  getRemediationPlan: () => apiFetch<RemediationPlanResponse>("/api/v1/remediation/plan"),
  getSlaEscalationDigest: (dueWithinDays = 7, connectorType?: string) => {
    const params = new URLSearchParams({ dueWithinDays: String(dueWithinDays) });
    if (connectorType && connectorType !== "all") params.set("connectorType", connectorType);
    return apiFetch<FindingSlaEscalationDigestResponse>(
      `/api/v1/findings/sla-breaches?${params.toString()}`,
    );
  },
  getFindingHistory: (id: string) =>
    apiFetch<FindingHistoryResponse>(`/api/v1/findings/${encodeURIComponent(id)}/history`),
  suppressFinding: (id: string, payload: SuppressFindingRequest) =>
    apiFetch<SuppressFindingResponse>(`/api/v1/findings/${encodeURIComponent(id)}/suppress`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getEvidenceKey: () => apiFetch<EvidenceKey>("/api/v1/evidence/key"),
  verifyEvidence: (file: Blob) => apiFetch<EvidenceVerification>("/api/v1/reports/verify-signature", { method: "POST", body: file }),
  verifyAssessorPack: (file: Blob) =>
    apiFetch<AssessorPackVerificationResult>("/api/v1/alignr/assessor-pack/verify", { method: "POST", headers: { "Content-Type": "application/zip" }, body: file }),
  listAssets: (query: AssetQuery & Range) => apiFetch<AssetsListResponse>(`/api/v1/assets${queryString(query)}`),
  listCopies: (query: AssetQuery & Range) => apiFetch<CopiesListResponse>(`/api/v1/shadow/duplicates${queryString(query)}`),
  getAssetDetail: (id: string, limit?: number) =>
    apiFetch<AssetDetailResponse>(`/api/v1/assets/${encodeURIComponent(id)}${queryString({ limit })}`),
  getAssetLabelRecommendation: (id: string) =>
    apiFetch<AssetLabelRecommendation>(
      `/api/v1/assets/${encodeURIComponent(id)}/label-recommendation`,
    ),
  getGraph: () => apiFetch<BlastRadiusGraph>("/api/v1/graph"),
  searchAccess: (text: string, scope: string, limit: number) =>
    apiFetch<AccessSearchResponse>(`/api/v1/graph/access?${new URLSearchParams({ q: text, scope, limit: String(limit) }).toString()}`),
  getIdentityDetail: (id: string, limit?: number) =>
    apiFetch<IdentityDetailResponse>(`/api/v1/graph/identities/${encodeURIComponent(id)}${queryString({ limit })}`),
  getCompliance: () => apiFetch<ComplianceSummary>("/api/v1/compliance"),
  getComplianceControlDrilldown: (controlId: string) =>
    apiFetch<ComplianceControlDrilldownResponse>(
      `/api/v1/compliance/controls/${encodeURIComponent(controlId)}`,
    ),
  getNdbTriage: () => apiFetch<NdbTriageReport>("/api/v1/compliance/ndb-triage"),
  getLabellingAudit: (connectorType?: string) => {
    const qs = connectorType && connectorType !== "all" ? `?connectorType=${encodeURIComponent(connectorType)}` : "";
    return apiFetch<LabellingAuditResponse>(`/api/v1/compliance/labelling-audit${qs}`);
  },
  getDataResidencyAudit: (connectorType?: string) => {
    const qs = connectorType && connectorType !== "all" ? `?connectorType=${encodeURIComponent(connectorType)}` : "";
    return apiFetch<DataResidencyAuditResponse>(`/api/v1/compliance/residency-audit${qs}`);
  },
  getIrapReadiness: () => apiFetch<IrapReadinessReport>("/api/v1/compliance/irap-readiness"),
  getPolicy: () => apiFetch<WorkspaceScanPolicy>("/api/v1/policy"),
  getPolicyPresets: () => apiFetch<PolicyPresetsResponse>("/api/v1/policy/presets"),
  applyPolicyPreset: (presetId: string) =>
    apiFetch<ApplyPolicyPresetResponse>("/api/v1/policy/apply-preset", {
      method: "POST",
      body: JSON.stringify({ presetId }),
    }),
  savePolicy: (policy: WorkspaceScanPolicy) =>
    apiFetch<WorkspaceScanPolicy>("/api/v1/policy", {
      method: "PUT",
      body: JSON.stringify(policy),
    }),
  dryRunPolicy: (policy: WorkspaceScanPolicy) =>
    apiFetch<PolicyDryRunResult>("/api/v1/policy/dry-run", {
      method: "POST",
      body: JSON.stringify(policy),
    }),
  importConfigBundle: (bundle: WorkspaceConfigBundle) =>
    apiFetch<WorkspaceConfigImportResult>("/api/v1/workspace/config-bundle", {
      method: "POST",
      body: JSON.stringify(bundle),
    }),
  testWebhook: () =>
    apiFetch<WebhookDispatchResult>("/api/v1/policy/webhook/test", {
      method: "POST",
    }),
  checkpointWal: () =>
    apiFetch<WalCheckpointResponse>("/api/v1/system/wal-checkpoint", {
      method: "POST",
    }),
  getAuditLog: (limit = 100, kind?: string) =>
    apiFetch<AuditLogResponse>(`/api/v1/audit?limit=${limit}${kind ? `&kind=${encodeURIComponent(kind)}` : ""}`),
  getScanDiff: (scanId: string, againstScanId?: string | null) => {
    const qs = againstScanId ? `?against=${encodeURIComponent(againstScanId)}` : "";
    return apiFetch<ScanDiffReport>(`/api/v1/scans/${encodeURIComponent(scanId)}/diff${qs}`);
  },
  classifyPreview: (
    filename: string,
    content: string,
    customRules?: Array<{
      id: string;
      name: string;
      pattern: string;
      severity: "critical" | "high" | "medium" | "low" | "info";
      caseInsensitive?: boolean;
    }>,
  ) =>
    apiFetch<ClassificationResult>("/api/v1/classify/preview", {
      method: "POST",
      body: JSON.stringify({ filename, content, customRules }),
    }),
};
