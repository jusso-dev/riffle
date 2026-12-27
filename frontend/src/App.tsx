import { Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import {
  Database,
  FileCheck2,
  FlaskConical,
  LayoutDashboard,
  Menu,
  Network,
  Play,
  Plug,
  RefreshCw,
  ScrollText,
  ShieldAlert,
  X,
} from "lucide-react";
import type {
  AuditLogResponse,
  BlastRadiusGraph,
  ComplianceSummary,
  DashboardSummary,
  DataSourceConfig,
  FindingStatus,
  NdbTriageReport,
  PostureAnalyticsResponse,
  ScanDiffReport,
  ScanProgress,
  ScanRecord,
  SessionResponse,
  SourceSettings,
  SystemDiagnosticsResponse,
  WorkspaceOverview,
  WorkspaceScanPolicy,
} from "./types";
import { getActiveWorkspaceId, onSignedOut, riffleApi, setActiveWorkspaceId } from "./api";
import type { Fleet } from "./components/AllWorkspaces";
import type { FindingPatch } from "./components/FindingUpdate";
import type { PolicyDraft } from "./components/PolicyForm";
import { ScanProgressBar } from "./components/ScanProgressBar";
import { Logo } from "./components/Logo";
import { SignIn } from "./components/SignIn";
import type { SourceDraft } from "./components/SourceForm";
import { EmptyState, Notice, PRIMARY_BUTTON, SECONDARY_BUTTON, Skeleton, Tag } from "./components/ui";
import { WorkspaceSwitcher } from "./components/WorkspaceSwitcher";
import { count, formatShortDate, isWorkspaceId, unobservedSources } from "./formatting";
import { useRoute, type TabId } from "./navigation";

const BlastRadiusView = lazy(() =>
  import("./components/BlastRadiusView").then((m) => ({ default: m.BlastRadiusView })),
);
const ComplianceView = lazy(() =>
  import("./components/ComplianceView").then((m) => ({ default: m.ComplianceView })),
);
const FindingsView = lazy(() =>
  import("./components/FindingsView").then((m) => ({ default: m.FindingsView })),
);
const GovernanceView = lazy(() =>
  import("./components/GovernanceView").then((m) => ({ default: m.GovernanceView })),
);
const InventoryView = lazy(() =>
  import("./components/InventoryView").then((m) => ({ default: m.InventoryView })),
);
const PostureView = lazy(() =>
  import("./components/PostureView").then((m) => ({ default: m.PostureView })),
);
const SandboxView = lazy(() =>
  import("./components/SandboxView").then((m) => ({ default: m.SandboxView })),
);
const SourcesView = lazy(() =>
  import("./components/SourcesView").then((m) => ({ default: m.SourcesView })),
);

/** Everything the console shows for one workspace. It is replaced as a whole, never mixed. */
interface WorkspaceData {
  dashboard: DashboardSummary;
  analytics: PostureAnalyticsResponse;
  scanDiff: ScanDiffReport | null;
  sources: DataSourceConfig[];
  graph: BlastRadiusGraph;
  compliance: ComplianceSummary;
  ndbTriage: NdbTriageReport;
  policy: WorkspaceScanPolicy;
  audit: AuditLogResponse;
  diagnostics: SystemDiagnosticsResponse;
  workspaces: WorkspaceOverview[];
  /** Null when there is only one workspace. */
  fleet: Fleet | null;
}

async function loadFleet(): Promise<Fleet> {
  const [summary, irap, residency] = await Promise.all([riffleApi.getFleetSummary(), riffleApi.getFleetIrapSummary(), riffleApi.getFleetResidencySummary()]);
  return { summary, irap, residency };
}

async function loadWorkspace(baselineScanId: string): Promise<WorkspaceData> {
  const [ws, dashboard, analytics, src, graph, compliance, ndbTriage, policy, audit, diagnostics] = await Promise.all([
    riffleApi.listWorkspaces(),
    riffleApi.getDashboard(),
    riffleApi.getPostureAnalytics(),
    riffleApi.listSources(),
    riffleApi.getGraph(),
    riffleApi.getCompliance(),
    riffleApi.getNdbTriage(),
    riffleApi.getPolicy(),
    riffleApi.getAuditLog(),
    riffleApi.getSystemDiagnostics(),
  ]);
  const fleet = ws.workspaces.length > 1 ? await loadFleet().catch(() => null) : null;
  const scanDiff = dashboard.latestScan
    ? await riffleApi.getScanDiff(dashboard.latestScan.id, baselineScanId || null).catch(() => null)
    : null;
  return {
    dashboard,
    analytics,
    scanDiff,
    sources: src.sources,
    graph,
    compliance,
    ndbTriage,
    policy,
    audit,
    diagnostics,
    workspaces: ws.workspaces,
    fleet,
  };
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

interface NavItem {
  id: TabId;
  label: string;
  icon: typeof LayoutDashboard;
}

const NAV_GROUPS: Array<{ label: string; items: NavItem[] }> = [
  { label: "Overview", items: [{ id: "posture", label: "Overview", icon: LayoutDashboard }] },
  {
    label: "Investigate",
    items: [
      { id: "findings", label: "Findings", icon: ShieldAlert },
      { id: "inventory", label: "Data", icon: Database },
      { id: "graph", label: "Who can reach it", icon: Network },
    ],
  },
  {
    label: "Report",
    items: [
      { id: "compliance", label: "Compliance and reports", icon: FileCheck2 },
      { id: "governance", label: "Policy and audit", icon: ScrollText },
    ],
  },
  {
    label: "Set up",
    items: [
      { id: "sources", label: "Sources", icon: Plug },
      { id: "sandbox", label: "Try some text", icon: FlaskConical },
    ],
  },
];

const NAV_ITEMS = NAV_GROUPS.flatMap((group) => group.items);

/** Shows the console once the server confirms that the browser may use it. */
export function App() {
  const [session, setSession] = useState<SessionResponse | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const checkSession = useCallback(async () => {
    try {
      setSession(await riffleApi.getSession());
      setProblem(null);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : "Riffle could not be reached.");
    }
  }, []);

  useEffect(() => {
    void checkSession();
    onSignedOut(() => setSession({ signInRequired: true, role: null }));
    return () => onSignedOut(null);
  }, [checkSession]);

  if (problem) {
    return (
      <main className="flex min-h-screen flex-col items-center justify-center gap-3 p-6 text-center">
        <p className="max-w-md text-sm text-ink">{problem}</p>
        <button
          type="button"
          onClick={() => void checkSession()}
          className={PRIMARY_BUTTON}
        >
          Try again
        </button>
      </main>
    );
  }

  if (!session) return null;
  if (session.signInRequired && !session.role) return <SignIn onSignedIn={() => void checkSession()} />;
  return (
    <Console
      session={session}
      onSignOut={() => void riffleApi.signOut().finally(() => void checkSession())}
    />
  );
}

function Console({ session, onSignOut }: { session: SessionResponse; onSignOut: () => void }) {
  const [{ tab: activeTab, item: openItem }, setActiveTab] = useRoute();
  const policyDraft = useRef<PolicyDraft | null>(null);
  const [workspaceId, setWorkspaceIdState] = useState<string>(() => getActiveWorkspaceId());
  const [selectedBaselineScanId, setSelectedBaselineScanId] = useState<string>("");
  const [data, setData] = useState<WorkspaceData | null>(null);
  const [loadProblem, setLoadProblem] = useState<string | null>(null);
  const latestRequest = useRef(0);

  const [selectedIdentityId, setSelectedIdentityId] = useState<string | null>(null);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const scanning = loadingDemo || progress?.running === true;
  const canEdit = session.role !== "read-only";
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLElement>(null);
  const [bannerMessage, setBannerMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const loaded = await loadWorkspace(selectedBaselineScanId);
      // A slower answer for a workspace that is no longer open must not replace this one.
      if (request !== latestRequest.current) return null;
      setData(loaded);
      setLoadProblem(null);
      return loaded;
    } catch (err) {
      if (request === latestRequest.current) setLoadProblem(errorText(err, "Riffle could not be reached."));
      return null;
    }
  }, [selectedBaselineScanId]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll, workspaceId]);

  // Messages and the menu belong to the view they were opened on.
  useEffect(() => {
    setBannerMessage(null);
    setErrorMessage(null);
    setMenuOpen(false);
    document.title = `${NAV_ITEMS.find((item) => item.id === activeTab)?.label} | Riffle`;
  }, [activeTab]);

  useEffect(() => {
    if (!menuOpen) return;
    menu.current?.querySelector("a")?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setMenuOpen(false);
      menuButton.current?.focus();
    };
    // The menu is always shown on a wide screen, so it stops being a layer over the page.
    const wide = window.matchMedia("(min-width: 64rem)");
    const onWide = () => setMenuOpen(false);
    window.addEventListener("keydown", onKeyDown);
    wide.addEventListener("change", onWide);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      wide.removeEventListener("change", onWide);
    };
  }, [menuOpen]);

  const openWorkspace = (id: string) => {
    setActiveWorkspaceId(id);
    if (id !== workspaceId) {
      setData(null);
      setProgress(null);
    }
    setLoadProblem(null);
    setWorkspaceIdState(id);
    setSelectedIdentityId(null);
    setSelectedAssetId(null);
    setSelectedBaselineScanId("");
  };

  const handleSwitchWorkspace = (name: string) => {
    const id = name.trim();
    setBannerMessage(null);
    setMenuOpen(false);
    if (!isWorkspaceId(id)) {
      setErrorMessage("A workspace name can use letters, numbers, hyphens and underscores, up to 64 characters.");
      return;
    }
    openWorkspace(id);
    setErrorMessage(null);
  };

  const handlePurgeWorkspace = async (targetWs: string) => {
    if (targetWs === "default") return;
    if (
      !window.confirm(
        `Permanently delete workspace '${targetWs}', including its sources, scans, findings and policy? This cannot be undone. The deletion is recorded in the audit log of the default workspace.`,
      )
    ) {
      return;
    }

    try {
      await riffleApi.purgeWorkspace(targetWs);
      openWorkspace("default");
      setBannerMessage(`Workspace '${targetWs}' was deleted.`);
      setErrorMessage(null);
    } catch (err) {
      setErrorMessage(errorText(err, `Workspace '${targetWs}' could not be deleted.`));
    }
  };

  const announceScan = (scan: ScanRecord) => {
    const missed = unobservedSources(scan).length;
    if (scan.status === "failed") {
      setErrorMessage(`The scan failed. ${scan.errorMessage ?? ""} The results shown are from the last scan that finished.`);
    } else if (scan.status === "cancelled") {
      setBannerMessage("The scan was cancelled. The results shown are from the last scan that finished.");
    } else if (missed > 0) {
      setErrorMessage(`The scan finished, but ${count(missed, "source")} could not be fully checked. The overview lists what was missed.`);
    } else {
      setBannerMessage(`The scan finished. ${count(scan.newFindingsCount ?? 0, "new finding")}, ${scan.resolvedFindingsCount ?? 0} fixed.`);
    }
  };

  // Follow a scan wherever it was started: here, in another tab, or by the schedule.
  const following = progress?.running === true;
  useEffect(() => {
    let current = true;
    const check = async () => {
      try {
        const next = await riffleApi.getScanProgress();
        if (!current) return;
        setProgress(next);
        if (!following || next.running) return;
        const ended = (await refreshAll())?.dashboard.recentScans[0];
        if (current && ended) announceScan(ended);
      } catch {
        // The connection may be down for a moment. The next check will catch up.
      }
    };
    void check();
    const timer = window.setInterval(() => void check(), following ? 1_500 : 15_000);
    return () => {
      current = false;
      window.clearInterval(timer);
    };
  }, [following, refreshAll, workspaceId]);

  const handleRunScan = async (sourceIds?: string[]) => {
    setBannerMessage(null);
    setErrorMessage(null);
    try {
      setProgress(await riffleApi.startScan(sourceIds));
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "The scan could not be started.");
    }
  };

  const handleCancelScan = async () => {
    try {
      setProgress(await riffleApi.cancelScan());
    } catch {
      // It finished before it could be cancelled. The next check will show the result.
    }
  };

  const handleBootstrapDemo = async () => {
    setLoadingDemo(true);
    setBannerMessage(null);
    setErrorMessage(null);
    try {
      const res = await riffleApi.bootstrapDemo();
      await refreshAll();
      setBannerMessage(
        `Loaded ${res.sourcesConfigured} sample sources and scanned them (${res.findingsCount} findings).`,
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "The sample data could not be loaded.");
    } finally {
      setLoadingDemo(false);
    }
  };

  const handleTriage = async (id: string, patch: FindingPatch) => {
    const updated = await riffleApi.triageFinding(id, patch);
    await refreshAll();
    return updated;
  };

  const handleBulkTriage = async (payload: { findingIds: string[]; status: FindingStatus; notes?: string; acceptedUntil?: string }) => {
    // A request can only be so large, so a long list goes in parts.
    let updated = 0;
    try {
      for (let start = 0; start < payload.findingIds.length; start += 2_000) {
        const part = await riffleApi.bulkTriageFindings({ ...payload, findingIds: payload.findingIds.slice(start, start + 2_000) });
        updated += part.updatedCount;
      }
    } finally {
      await refreshAll();
      if (updated > 0) setBannerMessage(`${count(updated, "finding")} updated.`);
    }
  };

  const handleCreateSource = async (draft: SourceDraft) => {
    await riffleApi.createSource({ ...draft, enabled: true });
    await refreshAll();
    setBannerMessage(`Added '${draft.name}'. Run a scan to see what it holds.`);
  };

  const handleUpdateSource = async (
    id: string,
    change: { name?: string; enabled?: boolean; settings?: SourceSettings },
  ) => {
    try {
      const saved = await riffleApi.updateSource(id, change);
      await refreshAll();
      setErrorMessage(null);
      setBannerMessage(
        change.enabled === undefined
          ? `Saved '${saved.name}'. The change applies from the next scan.`
          : `'${saved.name}' is turned ${saved.enabled ? "on" : "off"}.`,
      );
    } catch (err) {
      // The form shows its own problems beside the button.
      if (change.settings) throw err;
      setErrorMessage(errorText(err, "The source could not be changed."));
    }
  };

  const handleTestSource = async (id: string) => {
    try {
      const res = await riffleApi.testSource(id);
      await refreshAll();
      setBannerMessage(res.ok ? res.message : null);
      setErrorMessage(res.ok ? null : res.message);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Connection test failed.");
      await refreshAll();
    }
  };

  const handleDeleteSource = async (id: string) => {
    try {
      await riffleApi.deleteSource(id);
      await refreshAll();
      setErrorMessage(null);
      setBannerMessage("Data source removed.");
    } catch (err) {
      setErrorMessage(errorText(err, "The source could not be removed."));
    }
  };

  const handleSavePolicy = async (nextPolicy: WorkspaceScanPolicy) => {
    await riffleApi.savePolicy(nextPolicy);
    await refreshAll();
    setBannerMessage("Policy saved.");
  };

  const handleTestWebhook = async () => {
    const result = await riffleApi.testWebhook();
    await refreshAll();
    return result;
  };

  const workspaces = data?.workspaces ?? [];
  const openFindings = data ? data.dashboard.findingsByStatus.open + data.dashboard.findingsByStatus.in_review : 0;
  const sampleSources =
    data?.dashboard.latestScan?.sourceOutcomes?.filter((o) => o.sampleData && o.status !== "never-observed").map((o) => o.sourceName) ?? [];
  const lastScanAt = data?.dashboard.latestScan?.completedAt;

  return (
    <div className="flex min-h-screen">
      <a
        href="#content"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById("content")?.focus();
        }}
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-surface focus:px-3 focus:py-2 focus:text-sm focus:font-medium"
      >
        Skip to content
      </a>
      {menuOpen && (
        <div className="fixed inset-0 z-30 bg-ink/50 lg:hidden" onClick={() => setMenuOpen(false)} aria-hidden="true" />
      )}
      <aside
        id="main-menu"
        ref={menu}
        className={`${menuOpen ? "fixed inset-y-0 left-0 z-40 flex" : "hidden"} w-60 shrink-0 flex-col overflow-y-auto bg-deep text-on-deep lg:sticky lg:top-0 lg:z-auto lg:flex lg:h-screen`}
      >
        <div className="flex h-16 shrink-0 items-center justify-between px-5">
          <Logo onDark className="h-6" />
          <button
            type="button"
            onClick={() => {
              setMenuOpen(false);
              menuButton.current?.focus();
            }}
            aria-label="Close menu"
            className="rounded-md p-1.5 text-on-deep-2 hover:bg-deep-2 lg:hidden"
          >
            <X className="size-5" aria-hidden="true" />
          </button>
        </div>

        <div className="px-3 pb-3">
          <WorkspaceSwitcher
            activeId={workspaceId}
            workspaces={workspaces}
            canDelete={canEdit}
            onOpen={handleSwitchWorkspace}
            onDelete={(id) => void handlePurgeWorkspace(id)}
          />
        </div>

        <nav aria-label="Main" className="flex-1 space-y-5 px-3 py-2">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <ul aria-label={group.label} className="space-y-px">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <li key={item.id}>
                      <a
                        href={`#/${item.id}`}
                        onClick={() => setMenuOpen(false)}
                        aria-current={active ? "page" : undefined}
                        className={`flex items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium transition-colors duration-150 ${
                          active ? "bg-deep-2 text-on-deep" : "text-on-deep-2 hover:bg-deep-2/60 hover:text-on-deep"
                        }`}
                      >
                        <Icon className={`size-4 shrink-0 ${active ? "text-signal" : "text-on-deep-muted"}`} strokeWidth={1.75} aria-hidden="true" />
                        <span className="flex-1">{item.label}</span>
                        {item.id === "findings" && openFindings > 0 && (
                          <span className="text-xs text-on-deep-2 tabular-nums">
                            {openFindings.toLocaleString("en-AU")}
                            <span className="sr-only"> open</span>
                          </span>
                        )}
                      </a>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

      </aside>

      {/* Operational Workspace */}
      <div className="flex min-w-0 flex-1 flex-col" inert={menuOpen}>
        <header className="sticky top-0 z-20 border-b border-rule bg-surface">
          <div className="mx-auto flex h-16 max-w-[100rem] items-center gap-3 px-4 sm:px-6">
            <button
              ref={menuButton}
              type="button"
              onClick={() => setMenuOpen(true)}
              aria-label="Open menu"
              aria-expanded={menuOpen}
              aria-controls="main-menu"
              className="inline-flex size-9 shrink-0 items-center justify-center rounded-md border border-rule-strong text-ink-2 hover:bg-sunken lg:hidden"
            >
              <Menu className="size-4" aria-hidden="true" />
            </button>
            <div className="min-w-0 flex-1">
              <h1 className="truncate text-base font-semibold leading-6 text-ink sm:text-lg">{NAV_ITEMS.find((n) => n.id === activeTab)?.label}</h1>
              {data && (
                <p className="truncate text-xs text-muted">{lastScanAt ? `Last scan ${formatShortDate(lastScanAt)}` : "Not scanned yet"}
                  {data.dashboard.nextScanAt && `. Next ${formatShortDate(data.dashboard.nextScanAt)}`}</p>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {!canEdit && (
                <span className="hidden sm:inline">
                  <Tag>Auditor, view only</Tag>
                </span>
              )}
              <button
                type="button"
                onClick={() => void refreshAll()}
                aria-label="Refresh"
                title="Refresh"
                className="hidden size-9 items-center justify-center rounded-md text-ink-2 transition-colors duration-150 hover:bg-sunken sm:inline-flex"
              >
                <RefreshCw className="size-4" aria-hidden="true" />
              </button>
              {session.signInRequired && (
                <button type="button" onClick={onSignOut} className={SECONDARY_BUTTON}>
                  Sign out
                </button>
              )}
              {canEdit && (data?.sources.length ?? 0) > 0 && (
                <button
                  type="button"
                  onClick={() => void handleRunScan()}
                  disabled={scanning}
                  aria-label={scanning ? "Scanning" : "Run scan"}
                  className={activeTab === "posture" ? PRIMARY_BUTTON : SECONDARY_BUTTON}
                >
                  <Play className="size-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">{scanning ? "Scanning" : "Run scan"}</span>
                </button>
              )}
            </div>
          </div>
        </header>

        <main id="content" tabIndex={-1} className="mx-auto w-full max-w-[100rem] flex-1 space-y-4 p-4 outline-none sm:p-6">
          {bannerMessage && (
            <Notice tone="info" onDismiss={() => setBannerMessage(null)}>
              {bannerMessage}
            </Notice>
          )}
          {errorMessage && (
            <Notice tone="error" onDismiss={() => setErrorMessage(null)}>
              {errorMessage}
            </Notice>
          )}
          {loadProblem && data && (
            <Notice tone="error">The latest results could not be loaded, so this page may be out of date. {loadProblem}</Notice>
          )}

          {sampleSources.length > 0 && activeTab !== "sandbox" && activeTab !== "sources" && (
            <Notice tone="warning">
              <strong className="font-semibold">Includes made-up sample data</strong> from {count(sampleSources.length, "source")}. Remove{" "}
              {sampleSources.length === 1 ? "it" : "them"} before relying on these results.{" "}
              <a href="#/sources" className="font-medium underline">
                Go to sources
              </a>
            </Notice>
          )}

          {progress?.running && <ScanProgressBar progress={progress} onCancel={canEdit ? () => void handleCancelScan() : undefined} />}

          <Suspense
            fallback={<Skeleton />}
          >
            {!data && activeTab !== "sandbox" && (
              loadProblem ? (
                <EmptyState
                  title={`Workspace ${workspaceId} could not be loaded`}
                  actions={
                    <button type="button" onClick={() => void refreshAll()} className={PRIMARY_BUTTON}>
                      Try again
                    </button>
                  }
                >
                  {loadProblem}
                </EmptyState>
              ) : (
                <Skeleton />
              )
            )}

            {data && activeTab === "posture" && (
              <PostureView
                dashboard={data.dashboard}
                analytics={data.analytics}
                graph={data.graph}
                fleet={data.fleet}
                activeWorkspaceId={workspaceId}
                onSelectWorkspace={handleSwitchWorkspace}
                scanDiff={data.scanDiff}
                selectedBaselineScanId={selectedBaselineScanId}
                onSelectBaselineScan={setSelectedBaselineScanId}
                canEdit={canEdit}
                scanning={scanning}
                onRunScan={() => void handleRunScan()}
                onBootstrapDemo={() => void handleBootstrapDemo()}
                onInspectIdentity={(id) => {
                  setSelectedAssetId(null);
                  setSelectedIdentityId(id);
                  setActiveTab("graph");
                }}
              />
            )}

            {data && activeTab === "findings" && (
              <FindingsView
                dashboard={data.dashboard}
                canEdit={canEdit}
                openId={openItem}
                onOpen={(id) => setActiveTab("findings", id)}
                onTriage={handleTriage}
                onBulkTriage={handleBulkTriage}
                onRefresh={refreshAll}
              />
            )}

            {data && activeTab === "inventory" && (
              <InventoryView
                dashboard={data.dashboard}
                openId={openItem}
                onOpen={(id) => setActiveTab("inventory", id)}
                onInspectAssetGraph={(assetId) => {
                  setSelectedIdentityId(null);
                  setSelectedAssetId(assetId);
                  setActiveTab("graph");
                }}
              />
            )}

            {data && activeTab === "graph" && (
              <BlastRadiusView
                graph={data.graph}
                workspaceId={workspaceId}
                selectedIdentityId={selectedIdentityId}
                selectedAssetId={selectedAssetId}
                onSelectIdentity={setSelectedIdentityId}
                onSelectAsset={setSelectedAssetId}
              />
            )}

            {data && activeTab === "sources" && (
              <SourcesView
                sources={data.sources}
                latestScan={data.dashboard.latestScan}
                canEdit={canEdit}
                scanning={scanning}
                onCreateSource={handleCreateSource}
                onUpdateSource={handleUpdateSource}
                onTestSource={handleTestSource}
                onScanSource={(id) => handleRunScan([id])}
                onDeleteSource={handleDeleteSource}
              />
            )}

            {data && activeTab === "compliance" && (
              <ComplianceView
                compliance={data.compliance}
                ndbTriage={data.ndbTriage}
                sources={data.sources}
                workspaceId={workspaceId}
              />
            )}

            {data && activeTab === "governance" && (
              <GovernanceView
                policy={data.policy}
                audit={data.audit}
                diagnostics={data.diagnostics}
                workspaceId={workspaceId}
                canEdit={canEdit}
                policyDraft={policyDraft}
                onSavePolicy={handleSavePolicy}
                onTestWebhook={handleTestWebhook}
                onReload={refreshAll}
              />
            )}

            {activeTab === "sandbox" && <SandboxView />}
          </Suspense>
        </main>
      </div>
    </div>
  );
}
