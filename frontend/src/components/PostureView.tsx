import type {
  BlastRadiusGraph,
  DashboardSummary,
  PostureAnalyticsResponse,
  ScanDiffReport,
} from "../types";
import {
  connectorLabel,
  count,
  dataClassLabel,
  exposureLabel,
  exposureMark,
  principalTypeLabel,
  unobservedSources,
} from "../formatting";
import { AllWorkspaces, type Fleet } from "./AllWorkspaces";
import { PostureSummary } from "./PostureSummary";
import { ScanChanges } from "./ScanChanges";
import { ScanCoveragePanel } from "./ScanCoveragePanel";
import { ScanHistory } from "./ScanHistory";
import { CELL, EmptyState, HEAD, Marking, NUMBER, PRIMARY_BUTTON, SECONDARY_BUTTON, Section } from "./ui";

interface PostureViewProps {
  dashboard: DashboardSummary;
  graph: BlastRadiusGraph;
  analytics: PostureAnalyticsResponse;
  fleet: Fleet | null;
  activeWorkspaceId: string;
  onSelectWorkspace: (workspaceId: string) => void;
  scanDiff: ScanDiffReport | null;
  selectedBaselineScanId: string;
  onSelectBaselineScan: (scanId: string) => void;
  canEdit: boolean;
  scanning: boolean;
  onRunScan: () => void;
  onBootstrapDemo: () => void;
  onInspectIdentity: (identityId: string) => void;
}

export function PostureView({
  dashboard,
  graph,
  analytics,
  fleet,
  activeWorkspaceId,
  onSelectWorkspace,
  scanDiff,
  selectedBaselineScanId,
  onSelectBaselineScan,
  canEdit,
  scanning,
  onRunScan,
  onBootstrapDemo,
  onInspectIdentity,
}: PostureViewProps) {
  const latestScan = dashboard.latestScan;
  const lastAttempt = dashboard.recentScans[0] ?? null;
  const finished = dashboard.recentScans.filter((scan) => scan.status === "completed");
  const workspaces = fleet && <AllWorkspaces fleet={fleet} activeId={activeWorkspaceId} onOpen={onSelectWorkspace} />;

  if (!latestScan) {
    const hasSources = dashboard.sourcesConfigured > 0;
    return (
      <div className="space-y-6">
        <ScanCoveragePanel latestScan={null} lastAttempt={lastAttempt} />
        <EmptyState
          title={hasSources ? "No scan has finished yet" : "Add a data source to begin"}
          actions={
            canEdit &&
            (hasSources ? (
              <button type="button" onClick={onRunScan} disabled={scanning} className={PRIMARY_BUTTON}>
                {scanning ? "Scanning" : "Run scan"}
              </button>
            ) : (
              <>
                <a href="#/sources" className={PRIMARY_BUTTON}>
                  Add a source
                </a>
                <button type="button" onClick={onBootstrapDemo} disabled={scanning} className={SECONDARY_BUTTON}>
                  {scanning ? "Loading sample data" : "Load sample data"}
                </button>
              </>
            ))
          }
        >
          {hasSources
            ? "Results appear here once a scan has read your sources."
            : "Riffle reads your storage without changing it, and shows where sensitive data is and who can reach it. Sample data is made up, so you can look around first."}
        </EmptyState>
        {workspaces}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <ScanCoveragePanel latestScan={latestScan} lastAttempt={lastAttempt} />

      <PostureSummary dashboard={dashboard} latestScan={latestScan} />

      {scanDiff?.previousScanId && (
        <ScanChanges
          diff={scanDiff}
          scans={finished}
          notCompared={unobservedSources(latestScan).length}
          baselineId={selectedBaselineScanId}
          onChooseBaseline={onSelectBaselineScan}
        />
      )}

      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-2">
        <Section title="What was found">
          <Bars
            empty="No sensitive data was found."
            rows={dashboard.dataClassBreakdown.map((item) => ({
              key: item.ruleId,
              label: dataClassLabel(item.ruleId),
              value: item.assetCount,
              detail: count(item.assetCount, "item"),
              href: `#/inventory?sensitive=0&q=${encodeURIComponent(dataClassLabel(item.ruleId))}`,
            }))}
          />
        </Section>

        <div className="space-y-6">
          <Section title="How it is exposed">
            <Bars
              empty="No sensitive item is exposed."
              rows={dashboard.exposureBreakdown.map((item) => ({
                key: item.type,
                label: exposureLabel(item.type),
                mark: exposureMark(item.type),
                value: item.assetCount,
                detail: count(item.assetCount, "item"),
                href: `#/inventory?q=${encodeURIComponent(exposureLabel(item.type))}`,
              }))}
            />
          </Section>
          <Section title="Protective markings">
            <div className="flex flex-wrap gap-2 p-5 text-sm text-muted">
              {dashboard.pspfBreakdown.length === 0 && "No protective markings were found."}
              {dashboard.pspfBreakdown.map((item) => (
                <Marking key={item.level} level={item.level}>, {count(item.assetCount, "item")}</Marking>
              ))}
            </div>
          </Section>
        </div>
      </div>

      <Section title="Who can reach the most">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className={HEAD}>
              <tr>
                <th className={CELL}>Name</th>
                <th className={CELL}>Kind</th>
                <th className={`${CELL} ${NUMBER}`}>Sensitive items</th>
                <th className={`${CELL} ${NUMBER}`}>Critical</th>
                <th className={CELL}>Highest marking</th>
                <th className={CELL}>Data</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {dashboard.topBlastRadiusIdentities.slice(0, 6).map((who) => (
                <tr key={who.identityId} onClick={() => onInspectIdentity(who.identityId)} className="cursor-pointer hover:bg-paper">
                  <td className={CELL}>
                    <button type="button" onClick={() => onInspectIdentity(who.identityId)} className="text-left font-medium text-accent hover:underline">
                      {who.displayName}
                    </button>
                  </td>
                  <td className={CELL}>
                    {who.anonymous ? (
                      <strong className="font-semibold text-danger">Anyone</strong>
                    ) : who.external ? (
                      <strong className="font-semibold text-high">Outside the organisation</strong>
                    ) : who.broadScope ? (
                      "Large group"
                    ) : (
                      principalTypeLabel(who.type)
                    )}
                  </td>
                  <td className={`${CELL} ${NUMBER}`}>{who.reachableSensitiveAssetCount.toLocaleString("en-AU")}</td>
                  <td className={`${CELL} ${NUMBER}`}>{who.criticalAssetCount.toLocaleString("en-AU")}</td>
                  <td className={CELL}>{who.highestPspfLevel ? <Marking level={who.highestPspfLevel} /> : "None"}</td>
                  <td className={`${CELL} text-xs text-ink-2`}>
                    {who.dataClassesReachable.slice(0, 4).map(dataClassLabel).join(", ")}
                    {who.dataClassesReachable.length > 4 && ` and ${who.dataClassesReachable.length - 4} more`}
                  </td>
                </tr>
              ))}
              {dashboard.topBlastRadiusIdentities.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-6 text-center text-sm text-muted">
                    No one was found with access to sensitive data.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Section>

      {analytics.topRiskRepositories.length > 0 && (
        <Section title="Where the risk is">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className={HEAD}>
                <tr>
                  <th className={CELL}>Place</th>
                  <th className={`${CELL} ${NUMBER}`}>Highest risk</th>
                  <th className={`${CELL} ${NUMBER}`}>Items</th>
                  <th className={`${CELL} ${NUMBER}`}>Sensitive</th>
                  <th className={`${CELL} ${NUMBER}`}>Exposed</th>
                  <th className={`${CELL} ${NUMBER}`}>Open findings</th>
                  <th className={CELL}>Highest marking</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {analytics.topRiskRepositories.slice(0, 6).map((place) => (
                  <tr key={place.repositoryId} onClick={() => (window.location.hash = `#/inventory?q=${encodeURIComponent(place.repositoryName)}`)} className="cursor-pointer hover:bg-paper">
                    <td className={CELL}>
                      <a href={`#/inventory?q=${encodeURIComponent(place.repositoryName)}`} className="font-medium text-accent [overflow-wrap:anywhere] hover:underline">
                        {place.repositoryName}
                      </a>
                      <span className="block text-xs text-muted">
                        {connectorLabel(place.connectorType)}
                        {place.offshoreFlagged && <strong className="font-semibold text-danger">, outside the approved regions</strong>}
                      </span>
                    </td>
                    {[place.peakRiskScore, place.totalAssets, place.sensitiveAssets, place.exposedAssets, place.openFindings].map((value, index) => (
                      <td key={index} className={`${CELL} ${NUMBER}`}>
                        {value.toLocaleString("en-AU")}
                      </td>
                    ))}
                    <td className={CELL}>{place.highestPspfLevel ? <Marking level={place.highestPspfLevel} /> : "None"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      <ScanHistory scans={dashboard.recentScans} />
      {workspaces}
    </div>
  );
}

function Bars({ rows, empty }: { rows: Array<{ key: string; label: string; value: number; detail: string; href: string; mark?: string }>; empty: string }) {
  const most = Math.max(1, ...rows.map((row) => row.value));
  if (rows.length === 0) return <p className="p-5 text-sm text-muted">{empty}</p>;
  return (
    <ul className="divide-y divide-rule text-sm">
      {rows.map((row) => (
        <li key={row.key}>
          <a
            href={row.href}
            className="group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 px-5 py-2 transition-colors duration-150 hover:bg-sunken focus-visible:-outline-offset-2 sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_5rem]"
          >
            <span className="text-ink group-hover:underline">{row.label}</span>
            <span className="order-last col-span-2 h-1.5 bg-rule/60 sm:order-none sm:col-span-1" aria-hidden="true">
              <span className={`block h-full ${row.mark ?? "bg-accent"}`} style={{ width: `${(row.value / most) * 100}%` }} />
            </span>
            <span className="text-right text-sm text-ink-2 tabular-nums">{row.detail}</span>
          </a>
        </li>
      ))}
    </ul>
  );
}
