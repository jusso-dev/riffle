import { useMemo, useRef } from "react";
import { riffleApi, type AssetQuery } from "../api";
import { connectorLabel, contentUnknown, count, exposureLabel, formatShortDate, inspectionNote, sentence, shadowSignalLabel } from "../formatting";
import type { AssetsListResponse, CopiesListResponse, DashboardSummary, DuplicateClusterCopy, DuplicateClusterSummary, Severity } from "../types";
import { ChevronRight } from "lucide-react";
import { useFilter, useFlag } from "../navigation";
import { useServerList, useSettled } from "../serverList";
import { AssetDetail } from "./AssetDetail";
import { ConnectorFilter, EmptyState, FilterBar, Kinds, LoadProblem, SELECT, Segments, SeverityTag, ShowMore, Skeleton, Toggle } from "./ui";

interface InventoryViewProps {
  /** Replaced after every change, which is when the lists are loaded again. */
  dashboard: DashboardSummary;
  openId: string | null;
  onOpen: (id: string | null) => void;
  onInspectAssetGraph: (assetId: string) => void;
}

type SortKey = "risk" | "modified" | "size";
const SORT_FIELD: Record<SortKey, string> = { risk: "riskScore", modified: "lastModifiedAt", size: "sizeBytes" };

const itemsOf = (page: AssetsListResponse) => page.assets;
const copiesOf = (page: CopiesListResponse) => page.clusters.map((cluster) => ({ ...cluster, id: cluster.clusterFingerprint }));

// Rows become stacked cards on narrow screens, where a wide table would hide most of its columns.
const ROW = "block px-5 py-3 md:table-row md:p-0";
const CELL = "mt-2 block md:mt-0 md:table-cell md:px-5 md:py-3 md:align-top";
const HEAD = "hidden border-b border-rule bg-sunken text-xs text-muted md:table-header-group [&_th]:py-2 [&_th]:font-medium";

export function InventoryView({ dashboard, openId, onOpen, onInspectAssetGraph }: InventoryViewProps) {
  const [mode, setMode] = useFilter<"items" | "copies">("view", "items");
  const [search, setSearch] = useFilter<string>("q", "");
  const [sensitiveOnly, setSensitiveOnly] = useFlag("sensitive", true);
  const [shadowOnly, setShadowOnly] = useFlag("shadow");
  const [exposedOnly, setExposedOnly] = useFlag("exposed");
  const [connector, setConnector] = useFilter<string>("from", "all");
  const [sortBy, setSortBy] = useFilter<SortKey>("sort", "risk");
  const opener = useRef<HTMLElement | null>(null);
  const words = useSettled(search.trim());
  const scanned = dashboard.latestScan !== null;

  const query = useMemo<AssetQuery>(() => {
    const both = { search: words, connectorType: connector === "all" ? undefined : connector, exposedOnly };
    // An unread file might be sensitive, so it is not hidden with the clean ones.
    return mode === "copies" ? both : { ...both, sensitiveOnly, orUnread: sensitiveOnly, shadowOnly, sortBy: SORT_FIELD[sortBy] };
  }, [mode, words, connector, exposedOnly, sensitiveOnly, shadowOnly, sortBy]);
  const items = useServerList(riffleApi.listAssets, scanned && mode === "items" ? query : null, itemsOf, dashboard);
  const copies = useServerList(riffleApi.listCopies, scanned && mode === "copies" ? query : null, copiesOf, dashboard);
  const list = mode === "items" ? items : copies;

  if (!scanned) return <EmptyState title="Nothing has been scanned yet">Items appear here after the first scan.</EmptyState>;

  const setOpenId = (id: string, from: HTMLElement | null) => {
    opener.current = from;
    onOpen(id);
  };

  return (
    <div className="space-y-4">
      <Segments
        label="View"
        value={mode}
        onChange={setMode}
        options={[
          ["items", `All items (${dashboard.assetsScanned.toLocaleString("en-AU")})`],
          ["copies", `Copies of sensitive files (${dashboard.duplicateSensitiveClusters.toLocaleString("en-AU")})`],
        ]}
      />

      <FilterBar
        label="Search items"
        placeholder="Search items"
        search={search}
        onSearch={setSearch}
        sort={
          mode === "items" && (
            <select value={sortBy} onChange={(event) => setSortBy(event.target.value as SortKey)} aria-label="Sort items" className={SELECT}>
              <option value="risk">Highest risk first</option>
              <option value="modified">Changed most recently</option>
              <option value="size">Largest first</option>
            </select>
          )
        }
      >
        <ConnectorFilter types={list.latest?.connectorTypes ?? []} value={connector} onChange={setConnector} />
        {mode === "items" && <Toggle label="Sensitive" checked={sensitiveOnly} onChange={setSensitiveOnly} />}
        {mode === "items" && <Toggle label="Shadow data" checked={shadowOnly} onChange={setShadowOnly} />}
        <Toggle label="Exposed" checked={exposedOnly} onChange={setExposedOnly} />
      </FilterBar>

      {list.problem && <LoadProblem problem={list.problem} onRetry={list.retry} />}
      {!list.latest && !list.problem && <Skeleton />}

      {mode === "items" && items.latest && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <section aria-label="Items" aria-busy={items.loading} className={`rounded-xl border border-rule bg-surface ${openId ? "xl:col-span-7" : "xl:col-span-12"}`}>
            <h2 aria-live="polite" className="border-b border-rule px-5 py-3.5 text-[0.9375rem] font-semibold text-ink">
              {items.latest.total === items.latest.all ? count(items.latest.all, "item") : `${items.latest.total.toLocaleString("en-AU")} of ${count(items.latest.all, "item")}`}
            </h2>
            <table className="block w-full text-left text-sm md:table">
              <thead className={HEAD}>
                <tr>
                  <th className="px-5">Risk</th>
                  <th className="w-full px-5">Item</th>
                  {!openId && <th className="px-5">Data</th>}
                  {!openId && <th className="px-5">Access</th>}
                  <th className="w-10">
                    <span className="sr-only">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody className="block divide-y divide-rule md:table-row-group">
                {items.rows.map((asset) => (
                  <tr
                    key={asset.id}
                    onClick={(event) => {
                      if ((event.target as Element).closest("button, a")) return;
                      setOpenId(asset.id, event.currentTarget.querySelector("button"));
                    }}
                    className={`relative cursor-pointer ${ROW} ${openId === asset.id ? "bg-accent-soft" : "hover:bg-paper"}`}
                  >
                    <td className={CELL}>
                      <Risk score={asset.riskScore} severity={asset.riskSeverity} />
                    </td>
                    <td className="mt-1 block pr-6 md:mt-0 md:table-cell md:w-full md:max-w-0 md:px-5 md:py-3 md:align-top">
                      <button
                        type="button"
                        aria-expanded={openId === asset.id}
                        onClick={(event) => setOpenId(asset.id, event.currentTarget)}
                        className="text-left font-medium text-accent [overflow-wrap:anywhere] hover:underline"
                      >
                        {asset.name}
                      </button>
                      <div className="text-xs text-muted [overflow-wrap:anywhere] md:truncate" title={`${asset.repositoryName}, ${asset.path}`}>
                        {asset.repositoryName}
                        {asset.shadowSignals.length > 0 && `. ${sentence(asset.shadowSignals.map((signal) => shadowSignalLabel(signal.type)))}`}
                      </div>
                      {inspectionNote(asset) && <div className="mt-1 text-xs font-medium text-warn">{inspectionNote(asset)}</div>}
                    </td>
                    <td className={`mt-1 block text-ink-2 md:mt-0 md:min-w-64 md:px-5 md:py-3 md:align-top ${openId ? "md:hidden" : "md:table-cell"}`}>
                      {asset.classification.uniqueRuleIds.length > 0 ? (
                        <Kinds marking={asset.classification.pspf.highestLevel} ids={asset.classification.uniqueRuleIds} />
                      ) : contentUnknown(asset) ? (
                        "Not known"
                      ) : (
                        "Nothing sensitive"
                      )}
                    </td>
                    <td className={`mt-1 block md:mt-0 md:min-w-44 md:px-5 md:py-3 md:align-top ${openId ? "md:hidden" : "md:table-cell"}`}>
                      {asset.isSensitive && (
                        <button type="button" onClick={() => onInspectAssetGraph(asset.id)} className="text-left text-accent hover:underline">
                          {asset.reachablePrincipalCount.toLocaleString("en-AU")} with access
                          {asset.anonymousReachable ? ", and anyone" : asset.externalReachable ? ", some outside" : ""}
                        </button>
                      )}
                    </td>
                    <td className="absolute bottom-3 right-4 text-muted md:static md:table-cell md:pr-4 md:align-middle">
                      <ChevronRight className="size-4" aria-hidden="true" />
                    </td>
                  </tr>
                ))}
                {items.latest.total === 0 && (
                  <tr className="block md:table-row">
                    <td colSpan={5} className="block px-5 py-8 text-center text-sm text-muted md:table-cell">
                      No items match these filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            <ShowMore shown={items.rows.length} total={items.latest.total} loading={items.loading} onMore={items.more} />
          </section>
          {openId && (
            <AssetDetail
              assetId={openId}
              onClose={() => {
                onOpen(null);
                opener.current?.focus();
              }}
              onOpenGraph={onInspectAssetGraph}
            />
          )}
        </div>
      )}

      {mode === "copies" && copies.latest && (
        <div className="space-y-4" aria-busy={copies.loading}>
          {copies.rows.map((cluster) => (
            <Cluster key={cluster.id} cluster={cluster} onInspectAssetGraph={onInspectAssetGraph} />
          ))}
          {copies.latest.total === 0 && (
            <EmptyState title={copies.latest.all === 0 ? "No copies were found" : "No copies match these filters"}>
              Riffle compares the full content of sensitive files across every source.
            </EmptyState>
          )}
          <ShowMore shown={copies.rows.length} total={copies.latest.total} loading={copies.loading} onMore={copies.more} />
        </div>
      )}
    </div>
  );
}

function Risk({ score, severity }: { score: number; severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-xs text-ink-2">
      <SeverityTag severity={severity} />
      {score}
    </span>
  );
}

function Cluster({ cluster, onInspectAssetGraph }: { cluster: DuplicateClusterSummary; onInspectAssetGraph: (assetId: string) => void }) {
  return (
    <section aria-label={`Copies of ${cluster.primaryAssetName}`} className="rounded-xl border border-rule bg-surface">
      <div className="border-b border-rule px-5 py-3.5">
        <h2 className="text-[0.9375rem] font-semibold text-ink [overflow-wrap:anywhere]">
          {cluster.primaryAssetName}, in {cluster.copyCount.toLocaleString("en-AU")} places
        </h2>
        <p className="mt-0.5 text-sm text-ink-2">
          <Kinds marking={cluster.highestPspfLevel} ids={cluster.dataClasses} />
        </p>
      </div>
      <table className="block w-full text-left text-sm md:table">
        <thead className={HEAD}>
          <tr>
            {["Where", "Risk", "Exposure", "Changed"].map((heading) => (
              <th key={heading} className="px-5">
                {heading}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="block divide-y divide-rule md:table-row-group">
          {cluster.copies.map((copy: DuplicateClusterCopy) => (
            <tr key={copy.assetId} className={ROW}>
              <td className="block md:table-cell md:px-5 md:py-3 md:align-top">
                <button type="button" onClick={() => onInspectAssetGraph(copy.assetId)} className="text-left font-medium text-accent [overflow-wrap:anywhere] hover:underline">
                  {copy.path}
                </button>
                <div className="text-xs text-muted [overflow-wrap:anywhere]">
                  {connectorLabel(copy.connectorType)}, {copy.repositoryName}
                </div>
              </td>
              <td className={CELL}>
                <Risk score={copy.riskScore} severity={copy.riskSeverity} />
              </td>
              <td className={CELL}>
                {copy.exposures.length > 0 ? sentence(copy.exposures.map((exposure) => exposureLabel(exposure))) : "None found"}
              </td>
              <td className="hidden text-xs text-muted md:table-cell md:px-5 md:py-3 md:align-top">{copy.lastModifiedAt ? formatShortDate(copy.lastModifiedAt) : "Not known"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {cluster.copies.length < cluster.copyCount && (
        <p className="border-t border-rule px-5 py-3 text-sm text-muted">These {cluster.copies.length} copies have the highest risk. Search for the file under All items to see the rest.</p>
      )}
    </section>
  );
}
