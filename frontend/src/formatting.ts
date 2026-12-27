import { CONNECTOR_NAMES } from "./connectorNames";
import names from "./names.json";
import type {
  AssuranceStatus,
  ClassifierRuleId,
  ComplianceFramework,
  ConnectorType,
  CoverageGap,
  ExposureType,
  FindingRecord,
  FindingSlaPolicy,
  FindingStatus,
  NdbRiskTier,
  PrincipalType,
  PspfLevel,
  ScanProgress,
  ScanRecord,
  ScanSourceOutcome,
  ScannedAssetRecord,
  Severity,
  ShadowSignal,
  SourceCoverageStatus,
} from "./types";

/**
 * What a code is called. The names are in names.json, which the server also reads for its reports and
 * exports, so everything has one name everywhere. A code with no name is shown as words.
 */
function nameOf(known: Record<string, string>, code: string): string {
  const words = code.replace(/[._-]+/g, " ").trim();
  return known[code] ?? words.charAt(0).toUpperCase() + words.slice(1);
}

/** A number with its noun, such as "1 item" or "1,200 items". */
export function count(n: number, noun: string): string {
  const plural = /(ch|sh|s|x)$/.test(noun) ? `${noun}es` : /[^aeiou]y$/.test(noun) ? `${noun.slice(0, -1)}ies` : `${noun}s`;
  return `${n.toLocaleString("en-AU")} ${n === 1 ? noun : plural}`;
}

/** One line describing where a running scan is up to. */
export function describeScanProgress(progress: ScanProgress): string {
  switch (progress.phase) {
    case "inspecting":
      return `Inspecting ${progress.itemsInspected.toLocaleString("en-AU")} of ${progress.itemsTotal.toLocaleString("en-AU")} items`;
    case "finishing":
      return "Working out access and exposure";
    case "cancelling":
      return "Stopping the scan";
    default:
      return progress.sourcesTotal > 0
        ? `Listing items, ${progress.sourcesListed} of ${progress.sourcesTotal} sources done`
        : "Starting the scan";
  }
}

const UNRESOLVED_ORDER: SourceCoverageStatus[] = ["failed", "never-observed", "partial"];

/** Sources whose current contents are not fully known, worst first. */
export function unobservedSources(scan: ScanRecord | null | undefined): ScanSourceOutcome[] {
  return (scan?.sourceOutcomes ?? [])
    .filter((o) => UNRESOLVED_ORDER.includes(o.status))
    .sort((a, b) => UNRESOLVED_ORDER.indexOf(a.status) - UNRESOLVED_ORDER.indexOf(b.status));
}

export function coverageLabel(status: SourceCoverageStatus): string {
  switch (status) {
    case "complete":
      return "Fully checked";
    case "partial":
      return "Partly checked";
    case "failed":
      return "Not checked";
    case "never-observed":
      return "Never scanned";
    case "not-targeted":
      return "Observed in an earlier scan";
  }
}

/** Wording for a step in the breach assessment checklist. */
export function checklistStatusLabel(status: string): string {
  switch (status) {
    case "action-required":
      return "Action required";
    case "standby":
      return "If needed";
    case "clear":
      return "Nothing found";
    case "unverified":
      return "Not verified";
    default:
      return "Not assessed";
  }
}

export function checklistStatusMark(status: string): string {
  return status === "action-required" ? "bg-danger-solid" : status === "clear" ? "bg-ok-solid" : "bg-idle";
}

/** True when nothing found in an item means nothing, because its content was never read. */
export function contentUnknown(asset: ScannedAssetRecord): boolean {
  return asset.classification.hits.length === 0 && (asset.inspectionStatus === "unreadable" || asset.inspectionStatus === "not-inspected");
}

/** Says that the latest scan did not see an item again, or returns null if it did. */
export function unconfirmedNote(item: Pick<ScannedAssetRecord, "inspectionStatus" | "lastObservedAt"> | null): string | null {
  switch (item?.inspectionStatus) {
    case "unreadable":
      return "Contents could not be read in the latest scan";
    case "carried-forward":
      return `Not confirmed since ${formatShortDate(item.lastObservedAt)}`;
    default:
      return null;
  }
}

/** Explains why an item's classification may be incomplete, or returns null if it is not. */
export function inspectionNote(asset: ScannedAssetRecord): string | null {
  switch (asset.inspectionStatus) {
    case "not-inspected":
      return asset.classification.formatInspected.endsWith("password-protected")
        ? "Needs a password, so not inspected"
        : "Holds no text that can be inspected";
    case "partly-inspected":
      return asset.classification.warnings.length > 0 ? "Inspected in part" : "Inspected in part, because it is long";
    default:
      return unconfirmedNote(asset);
  }
}

/** What was left out of an item that was not fully inspected, a few at most. */
export function missedInItem(asset: ScannedAssetRecord): string[] {
  if (asset.inspectionStatus !== "partly-inspected" && asset.inspectionStatus !== "not-inspected") return [];
  const number = (rows: number) => rows.toLocaleString("en-AU");
  const rows = asset.rowsRead && asset.rowsHeld ? [`${number(asset.rowsRead)} of ${number(asset.rowsHeld)} rows were read`] : [];
  const warnings = [...rows, ...asset.classification.warnings];
  return warnings.length > 5 ? [...warnings.slice(0, 4), `And ${(warnings.length - 4).toLocaleString("en-AU")} more`] : warnings;
}

const GAP_CONSEQUENCE: Record<CoverageGap["scope"], string> = {
  inventory: "Some items may be missing.",
  content: "Their contents were not classified in this scan.",
  posture: "Public access or encryption could not be confirmed.",
  identity: "Group and role membership may be incomplete.",
};

export function describeCoverageGap(gap: CoverageGap): string {
  const detail = gap.detail.replace(/\.$/, "");
  const times = gap.count > 1 ? ` (${gap.count} times)` : "";
  return `${detail}${times}. ${GAP_CONSEQUENCE[gap.scope]}`;
}

/** The colour of the mark beside a severity. The word is always shown with it. */
export function severityMark(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "bg-danger-solid";
    case "high":
      return "bg-high-solid";
    case "medium":
      return "bg-warn-solid";
    default:
      return "bg-idle";
  }
}

/** Protective markings use the colours the PSPF prefers, so people who handle them know them at a glance. */
export function pspfClasses(level: PspfLevel): string {
  switch (level) {
    case "TOP SECRET":
      return "bg-mark-top-secret text-surface";
    case "SECRET":
      return "bg-mark-secret text-ink";
    case "PROTECTED":
      return "bg-mark-protected text-surface";
    case "OFFICIAL: Sensitive":
      return "bg-mark-sensitive text-ink";
    default:
      return "bg-mark-official text-ink";
  }
}

/**
 * Wording for a control or audit result. "No issues found" is used in place of "compliant",
 * because a scan supports a compliance decision and does not make one.
 */
export function assuranceLabel(status: AssuranceStatus): string {
  return nameOf(names.assurance, status);
}

export function assuranceMark(status: AssuranceStatus): string {
  switch (status) {
    case "compliant":
      return "bg-ok-solid";
    case "non-compliant":
      return "bg-danger-solid";
    case "attention":
      return "bg-warn-solid";
    case "unverified":
    case "not-assessed":
      return "bg-idle";
  }
}

/** Colours for a status worth noticing, or null for an open finding, which is the normal case. */
export function statusClasses(status: FindingStatus): string | null {
  switch (status) {
    case "open":
      return null;
    case "in_review":
      return "bg-accent-soft text-accent";
    case "accepted_risk":
      return "bg-warn-soft text-warn";
    case "remediated":
      return "bg-ok-soft text-ok";
    case "false_positive":
    case "ignored":
      return "bg-sunken text-muted";
  }
}

export function connectorLabel(type: ConnectorType): string {
  return nameOf(CONNECTOR_NAMES, type);
}

/** Where something is held. A cloud region with no name is known by its code. */
export function placeLabel(region: string): string {
  return (names.places as Record<string, string>)[region] ?? region;
}

export function ndbRiskTierLabel(tier: NdbRiskTier): string {
  return nameOf(names.breach, tier);
}

export function ndbRiskTierMark(tier: NdbRiskTier): string {
  switch (tier) {
    case "likely-eligible":
      return "bg-danger-solid";
    case "expedited-assessment":
      return "bg-high-solid";
    case "containment-monitoring":
      return "bg-warn-solid";
    case "no-current-indicators":
      return "bg-ok-solid";
    case "not-assessed":
      return "bg-idle";
  }
}

export const FRAMEWORK_IDS: ComplianceFramework[] = [
  "PRIVACY_ACT_1988",
  "PSPF",
  "ASD_ISM",
  "ESSENTIAL_EIGHT",
  "APRA_CPS_234",
  "APRA_CPS_230",
  "SOCI_CIRMP",
  "STATE_CYBER_AU",
  "HEALTH_RECORDS_AU",
  "DEFENCE_DISP",
  "CDR_OPEN_BANKING",
  "DIGITAL_ID",
];

export function frameworkShortLabel(framework: ComplianceFramework): string {
  switch (framework) {
    case "PRIVACY_ACT_1988":
      return "Privacy Act";
    case "PSPF":
      return "PSPF";
    case "ASD_ISM":
      return "ASD ISM";
    case "APRA_CPS_234":
      return "APRA CPS 234";
    case "SOCI_CIRMP":
      return "SOCI Act";
    case "ESSENTIAL_EIGHT":
      return "Essential Eight";
    case "STATE_CYBER_AU":
      return "State policies";
    case "HEALTH_RECORDS_AU":
      return "Health and NDIS";
    case "DEFENCE_DISP":
      return "Defence DISP";
    case "CDR_OPEN_BANKING":
      return "Consumer Data Right";
    case "APRA_CPS_230":
      return "APRA CPS 230";
    case "DIGITAL_ID":
      return "Digital ID";
  }
}

export function exposureLabel(exposure: ExposureType): string {
  return nameOf(names.exposures, exposure);
}

/** Red when anyone can open it and orange when people outside can, as everywhere else in the console. */
export function exposureMark(exposure: ExposureType): string {
  switch (exposure) {
    case "public-bucket":
    case "public-container":
    case "public-repository":
    case "anonymous-link":
      return "bg-danger-solid";
    case "external-share":
    case "cross-account-access":
    case "open-network":
      return "bg-high-solid";
    default:
      return "bg-idle";
  }
}

export function shadowSignalLabel(type: ShadowSignal["type"]): string {
  return nameOf(names.shadow, type);
}

const DATA_CLASS_LABELS: Record<ClassifierRuleId, string> = names.data;

export const DATA_CLASS_IDS = Object.keys(DATA_CLASS_LABELS) as ClassifierRuleId[];

/** Short name for a kind of sensitive data. A rule of your own is known by its ID. */
export function dataClassLabel(ruleId: ClassifierRuleId | string): string {
  return DATA_CLASS_LABELS[ruleId as ClassifierRuleId] ?? ruleId;
}

export function principalTypeLabel(type: PrincipalType | string): string {
  return nameOf(names.people, type);
}

/** How an item's label compares with what is inside it. */
export function labelAlignmentText(status: string): string {
  return nameOf(names.labels, status);
}

/** How access was granted, in words. */
export function mechanismLabel(mechanism: string): string {
  return nameOf(names.access, mechanism);
}

/** "Anyone with the link -> sharing-link-anonymous (read)" as "Link that anyone can open (read)". */
export function viaLabel(path: string, name: string): string {
  return path
    .split(" -> ")
    .filter((hop, index) => index > 0 || hop !== name)
    .map((hop) => hop.replace(/^[a-z][a-z0-9_-]*(?= \()/, mechanismLabel))
    .join(" → ");
}

const PROPER_NAME = /^(Medicare|Centrelink|GitHub|Google|Azure|Git)\b|^[A-Z]{2}/;

/** "Duplicate copy, unmanaged location" reads better in a row than a coloured tag for each. */
export function sentence(parts: string[]): string {
  return parts.map((part, index) => (index === 0 || PROPER_NAME.test(part) ? part : part.charAt(0).toLowerCase() + part.slice(1))).join(", ");
}

export interface Due {
  state: "overdue" | "soon" | "later";
  daysLeft: number;
  date: string;
}

/** When a finding has to be fixed by, or null once someone has dealt with it. The server counts the same way. */
export function dueDate(finding: Pick<FindingRecord, "status" | "severity" | "firstSeenAt">, policy: FindingSlaPolicy | undefined, now = new Date()): Due | null {
  if (!policy || !isActive(finding)) return null;
  const days = Math.max(1, { critical: policy.criticalDays, high: policy.highDays, medium: policy.mediumDays, low: policy.lowDays, info: policy.lowDays }[finding.severity]);
  const seen = new Date(finding.firstSeenAt).getTime();
  const daysLeft = days - Math.max(0, Math.floor((now.getTime() - seen) / 86_400_000));
  return { state: daysLeft < 0 ? "overdue" : daysLeft <= 7 ? "soon" : "later", daysLeft, date: new Date(seen + days * 86_400_000).toISOString() };
}

/** A finding's title without the file name, for places that show the file name beside it. */
export function shortTitle(finding: Pick<FindingRecord, "title" | "assetName">): string {
  return finding.title.replace(` (${finding.assetName})`, "");
}

export function findingStatusLabel(status: FindingStatus): string {
  return nameOf(names.findingStatuses, status);
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-AU", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

/** A time for use as evidence, to the second and with its zone. */
export function formatExactTime(iso: string): string {
  const time = new Date(iso);
  if (Number.isNaN(time.getTime())) return iso;
  return time.toLocaleString("en-AU", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
  });
}

/** Turns an audit action such as "policy.suppression_expired" into words. */
export function auditActionLabel(action: string): string {
  return nameOf(names.audit, action);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const WORKSPACE_ID_PATTERN = /^[a-zA-Z0-9_-]{1,64}$/;

export function isWorkspaceId(id: string): boolean {
  return WORKSPACE_ID_PATTERN.test(id);
}

/** Findings that still need something done. This is what "open" counts mean everywhere. */
export function isActive(finding: { status: FindingStatus }): boolean {
  return finding.status === "open" || finding.status === "in_review";
}

export function sanitiseWorkspaceId(raw: string | null | undefined): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "default";
  return WORKSPACE_ID_PATTERN.test(trimmed) ? trimmed : "default";
}

export function buildWorkspaceExportUrl(basePath: string, workspaceId: string): string {
  const ws = sanitiseWorkspaceId(workspaceId);
  if (ws === "default") return basePath;
  const separator = basePath.includes("?") ? "&" : "?";
  return `${basePath}${separator}workspace=${encodeURIComponent(ws)}`;
}

export function buildFilteredReportUrl(
  format:
    | "json"
    | "csv"
    | "sarif"
    | "ndjson"
    | "inventory-csv"
    | "compliance-csv"
    | "labelling-csv"
    | "residency-csv"
    | "ndb-json"
    | "irap-json"
    | "board-brief-md"
    | "remediation-md"
    | "html",
  workspaceId: string,
  options?: {
    inline?: boolean;
    connectorType?: string;
    severity?: string;
  },
): string {
  const params = new URLSearchParams();
  params.set("format", format);
  if (options?.inline) params.set("inline", "true");
  if (options?.connectorType && options.connectorType !== "all") {
    params.set("connectorType", options.connectorType);
  }
  if (options?.severity && options.severity !== "all") {
    params.set("severity", options.severity);
  }
  const ws = sanitiseWorkspaceId(workspaceId);
  if (ws !== "default") params.set("workspace", ws);
  return `/api/v1/reports/export?${params.toString()}`;
}

export function buildEntitlementExportUrl(
  format: "csv" | "json",
  workspaceId: string,
  scope?: string,
): string {
  const params = new URLSearchParams();
  params.set("format", format);
  if (scope && scope !== "all") {
    params.set("scope", scope);
  }
  const ws = sanitiseWorkspaceId(workspaceId);
  if (ws !== "default") params.set("workspace", ws);
  return `/api/v1/graph/export?${params.toString()}`;
}

/** The day a time falls on where the reader is, as a date field expects it. */
export function dayOf(time: string | Date | null | undefined): string {
  if (!time) return "";
  const date = new Date(time);
  if (Number.isNaN(date.getTime())) return "";
  return [date.getFullYear(), date.getMonth() + 1, date.getDate()].map((part) => String(part).padStart(2, "0")).join("-");
}

/** A change in score, always with its sign. */
export function signed(change: number): string {
  return change > 0 ? `+${change}` : String(change);
}

export function dayFromNow(days: number, from = new Date()): string {
  const date = new Date(from);
  date.setDate(date.getDate() + days);
  return dayOf(date);
}

/** The last second of a chosen day where the reader is, so "until 3 March" includes 3 March. */
export function endOfDay(day: string): string {
  return new Date(`${day}T23:59:59`).toISOString();
}

export function formatDay(time: string | null | undefined): string {
  if (!time) return "";
  const date = new Date(time);
  return Number.isNaN(date.getTime()) ? time : date.toLocaleDateString("en-AU", { day: "numeric", month: "short", year: "numeric" });
}

export function buildSparklinePoints(scores: number[], width = 120, height = 28): string {
  if (scores.length < 2) return "";
  const padX = 2;
  const padY = 3;
  const innerW = Math.max(1, width - padX * 2);
  const innerH = Math.max(1, height - padY * 2);
  return scores
    .map((score, idx) => {
      const clamped = Math.max(0, Math.min(100, score));
      const x = padX + (idx / (scores.length - 1)) * innerW;
      const y = padY + (1 - clamped / 100) * innerH;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
}
