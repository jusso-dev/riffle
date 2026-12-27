import { useEffect, useMemo, useState } from "react";
import { ArrowRight, Download } from "lucide-react";
import { riffleApi } from "../api";
import { assetIdOf } from "../accessGraph";
import { buildEntitlementExportUrl, connectorLabel, count, mechanismLabel, principalTypeLabel } from "../formatting";
import type { AccessSearchResponse, BlastRadiusGraph, BlastRadiusNode, BlastRadiusPath, IdentityDetailResponse } from "../types";
import { useFilter } from "../navigation";
import { AccessGraph } from "./AccessGraph";
import { EmptyState, FilterBar, Kinds, SECONDARY_BUTTON, Scroller, Segments, SeverityTag } from "./ui";

type Scope = "all" | "anonymous" | "external" | "broad";

const SCOPES: Array<[Scope, string]> = [
  ["all", "Everyone"],
  ["anonymous", "Anyone"],
  ["external", "Outsiders"],
  ["broad", "Large groups"],
];
const PAGE = 100;
/** The most the server lists for one search. */
const MOST = 1_000;

interface BlastRadiusViewProps {
  graph: BlastRadiusGraph;
  workspaceId: string;
  selectedIdentityId: string | null;
  selectedAssetId: string | null;
  onSelectIdentity: (id: string | null) => void;
  onSelectAsset: (id: string | null) => void;
}

type Detail = { for: string; paths: BlastRadiusPath[]; total: number; title: string; identity: IdentityDetailResponse | null };

export function BlastRadiusView({
  graph,
  workspaceId,
  selectedIdentityId,
  selectedAssetId,
  onSelectIdentity,
  onSelectAsset,
}: BlastRadiusViewProps) {
  const [query, setQuery] = useFilter<string>("q", "");
  const [scope, setScope] = useFilter<Scope>("show", "all");
  const [detail, setDetail] = useState<Detail | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const selection = selectedIdentityId ?? selectedAssetId;

  // The graph holds only the riskiest paths, so ask for the rest once something is chosen.
  useEffect(() => {
    setDetail(null);
    setProblem(null);
    setLimit(PAGE);
    if (!selection) return;
    let current = true;
    const load = async (): Promise<Detail> => {
      if (selectedIdentityId) {
        const identity = await riffleApi.getIdentityDetail(selectedIdentityId, MOST);
        return { for: selection, paths: identity.paths, total: identity.totalReachablePaths, title: identity.identity.displayName, identity };
      }
      const { asset, accessPaths, accessPathCount } = await riffleApi.getAssetDetail(assetIdOf(selection), MOST);
      return { for: selection, paths: accessPaths, total: accessPathCount, title: asset.name, identity: null };
    };
    load()
      .then((loaded) => current && setDetail(loaded))
      .catch(() => current && setProblem("Its access paths could not be loaded. Choose it again to retry."));
    return () => {
      current = false;
    };
  }, [selection, selectedIdentityId, workspaceId]);

  const broadIds = useMemo(() => new Set(graph.topIdentities.filter((id) => id.broadScope).map((id) => id.identityId)), [graph]);
  const text = query.trim();

  // The graph data holds only the riskiest part, so the lists come from a search of everyone's access.
  const [found, setFound] = useState<AccessSearchResponse | null>(null);
  const [searchFailed, setSearchFailed] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  useEffect(() => {
    let current = true;
    const timer = window.setTimeout(
      () =>
        riffleApi
          .searchAccess(text, scope, limit)
          .then((loaded) => {
            if (!current) return;
            setFound(loaded);
            setSearchFailed(false);
          })
          .catch(() => current && setSearchFailed(true)),
      text ? 250 : 0,
    );
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [graph, text, scope, limit]);

  const identities = found?.identities ?? [];
  const paths = selection ? (detail?.paths ?? []).slice(0, limit) : (found?.paths ?? []);
  const totalPaths = selection ? (detail?.total ?? 0) : (found?.totalPaths ?? 0);

  const focus = useMemo(
    () => ({
      identityId: selectedIdentityId,
      assetId: selectedAssetId,
      query,
      includes:
        scope === "all"
          ? undefined
          : (node: BlastRadiusNode) => (scope === "broad" ? broadIds.has(node.id) : node.kind === scope),
    }),
    [selectedIdentityId, selectedAssetId, query, scope, broadIds],
  );

  if (graph.nodes.length === 0) {
    return graph.scanId ? (
      <EmptyState title="No access to sensitive data was found">
        The last scan found no sensitive item with a permission Riffle could read. The overview lists any source that could not be
        read.
      </EmptyState>
    ) : (
      <EmptyState title="Nothing has been scanned yet">Run a scan to see who can reach sensitive data.</EmptyState>
    );
  }

  const selectIdentity = (id: string) => {
    onSelectAsset(null);
    onSelectIdentity(id);
  };
  const selectAsset = (id: string) => {
    onSelectIdentity(null);
    onSelectAsset(id);
  };
  const clear = () => {
    onSelectIdentity(null);
    onSelectAsset(null);
    setQuery("");
    setScope("all");
  };
  const filtered = Boolean(selection || text || scope !== "all");

  return (
    <div className="space-y-4">
      <FilterBar
        label="Search people, groups and items"
        placeholder="Search people, groups and items"
        search={query}
        disabled={Boolean(selection)}
        onSearch={(text) => {
          setQuery(text);
          setLimit(PAGE);
        }}
        sort={(["csv", "json"] as const).map((format) => (
          <a key={format} href={buildEntitlementExportUrl(format, workspaceId, scope)} className={SECONDARY_BUTTON}>
            Download {format.toUpperCase()}
          </a>
        ))}
      >
        <Segments
          label="Who to show"
          options={SCOPES}
          value={scope}
          disabled={Boolean(selection)}
          onChange={(next) => {
            setScope(next);
            setLimit(PAGE);
          }}
        />
        {filtered && (
          <button type="button" onClick={clear} className={SECONDARY_BUTTON}>
            Show everyone
          </button>
        )}
      </FilterBar>

      {/* A map this wide cannot be read on a phone. The lists below say the same thing. */}
      <div className="hidden md:block">
        <AccessGraph graph={graph} focus={focus} onSelectIdentity={selectIdentity} onSelectAsset={selectAsset} />
      </div>

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-12">
        <section aria-label="Who has access" className="rounded-xl border border-rule bg-surface lg:col-span-5">
          <h2 className="border-b border-rule px-5 py-3.5 text-[0.9375rem] font-semibold text-ink">
            Who has access
            <span className="ml-1 font-normal text-muted">
              {found && shownOf(identities.length, found.totalIdentities)}
            </span>
          </h2>
          <Scroller label="People and groups with access" className="max-h-[32rem] overflow-y-auto">
            <ul className="divide-y divide-rule">
              {identities.map((id) => (
                <li key={id.identityId}>
                  <button
                    type="button"
                    aria-pressed={selectedIdentityId === id.identityId}
                    onClick={() => selectIdentity(id.identityId)}
                    className={`flex w-full items-center justify-between gap-3 px-5 py-3 text-left hover:bg-paper ${
                      selectedIdentityId === id.identityId ? "bg-accent-soft" : ""
                    }`}
                  >
                    <span className="min-w-0">
                      <span className="block text-sm font-medium text-ink [overflow-wrap:anywhere]">{id.displayName}</span>
                      <span className="block text-xs text-muted">
                        {id.anonymous ? "Anyone" : id.external ? "Outside the organisation" : principalTypeLabel(id.type)},{" "}
                        {count(id.reachableSensitiveAssetCount, "sensitive item")}
                      </span>
                    </span>
                    <span className="shrink-0 whitespace-nowrap text-xs font-medium text-ink-2">Risk {id.highestRiskScore}</span>
                  </button>
                </li>
              ))}
              {identities.length === 0 && (
                <li role={searchFailed ? "alert" : "status"} className="p-5 text-sm text-muted">
                  {searchFailed ? "This list could not be loaded. Refresh to try again." : found ? "No one matches these filters." : "Loading"}
                </li>
              )}
              {found && identities.length < found.totalIdentities && limit < MOST && <ShowMore onClick={() => setLimit((current) => current + PAGE)} />}
            </ul>
          </Scroller>
        </section>

        <section aria-label="Access paths" className="rounded-xl border border-rule bg-surface lg:col-span-7">
          <div className="border-b border-rule px-5 py-3.5">
            <h2 className="text-[0.9375rem] font-semibold text-ink [overflow-wrap:anywhere]">
              {detail ? (selectedIdentityId ? `What ${detail.title} can reach` : `Who can reach ${detail.title}`) : "How they get in"}
              {(selection ? detail : found) && <span className="ml-1 font-normal text-muted">{shownOf(paths.length, totalPaths)}</span>}
            </h2>
            {detail?.identity && (
              <p className="mt-1 text-xs text-muted">
                {Object.entries(detail.identity.byConnector)
                  .map(([type, count]) => `${count.toLocaleString("en-AU")} in ${connectorLabel(type as Parameters<typeof connectorLabel>[0])}`)
                  .join(", ")}
                . {count(detail.identity.linkedFindingCount, "linked finding")}.
              </p>
            )}
          </div>
          {selection && !detail && (
            <p role={problem ? "alert" : "status"} className="p-5 text-sm text-muted">
              {problem ?? "Loading"}
            </p>
          )}
          <Scroller label="Ways in" className="max-h-[32rem] overflow-y-auto">
            <ul className="divide-y divide-rule">
              {paths.map((path, index) => (
                <Path key={`${path.identityId}-${path.assetId}-${index}`} path={path} />
              ))}
              {!selection && found && paths.length === 0 && <li className="p-5 text-sm text-muted">No access paths match these filters.</li>}
              {detail && paths.length === 0 && <li className="p-5 text-sm text-muted">No path to sensitive data was found.</li>}
              {paths.length < totalPaths && limit < MOST && <ShowMore onClick={() => setLimit((current) => current + PAGE)} />}
              {paths.length < totalPaths && limit >= MOST && (
                <li className="p-3 text-center text-sm text-muted">Choose someone, or download the CSV, to see the rest.</li>
              )}
            </ul>
          </Scroller>
        </section>
      </div>
    </div>
  );
}

const shownOf = (shown: number, total: number) =>
  shown < total ? `(${shown.toLocaleString("en-AU")} of ${total.toLocaleString("en-AU")})` : `(${total.toLocaleString("en-AU")})`;

function ShowMore({ onClick }: { onClick: () => void }) {
  return (
    <li className="p-3 text-center">
      <button type="button" onClick={onClick} className="text-sm font-medium text-accent hover:underline">
        Show more
      </button>
    </li>
  );
}

function Path({ path }: { path: BlastRadiusPath }) {
  // The second-last step names the permission by its internal code.
  const steps = path.hops.map((hop) => (hop.startsWith(`${path.accessMechanism} (`) ? hop.replace(path.accessMechanism, mechanismLabel(path.accessMechanism)) : hop));
  return (
    <li className="space-y-2 px-5 py-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityTag severity={path.severity} />
        <span className="text-ink-2">
          <Kinds marking={path.pspfLevel} ids={path.dataClasses} />
        </span>
      </div>
      <ol className="flex flex-wrap items-center gap-1.5 text-ink">
        {steps.map((step, index) => (
          <li key={index} className="inline-flex max-w-full items-center gap-1.5">
            <span className="[overflow-wrap:anywhere]">{step}</span>
            {index < steps.length - 1 && <ArrowRight className="h-3 w-3 shrink-0 text-muted" aria-hidden="true" />}
          </li>
        ))}
      </ol>
      <p className="text-xs text-muted">In {path.repositoryName}</p>
    </li>
  );
}
