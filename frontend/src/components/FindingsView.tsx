import { useEffect, useMemo, useRef, useState } from "react";
import { riffleApi, type FindingQuery } from "../api";
import type { DashboardSummary, FindingDetailResponse, FindingRecord, FindingStatus, FindingsListResponse, Severity } from "../types";
import {
  count,
  dayFromNow,
  dueDate,
  endOfDay,
  findingStatusLabel,
  formatDay,
  sentence,
  shadowSignalLabel,
  shortTitle,
  statusClasses,
  unconfirmedNote,
} from "../formatting";
import { ChevronRight } from "lucide-react";
import { useFilter, useFlag } from "../navigation";
import { useServerList, useSettled } from "../serverList";
import { DueDate } from "./DueFindings";
import { FindingDetail } from "./FindingDetail";
import { CHOSEN_STATUSES, type FindingPatch } from "./FindingUpdate";
import { ConnectorFilter, EmptyState, FilterBar, Kinds, LoadProblem, PRIMARY_BUTTON, SELECT, SeverityTag, ShowMore, Skeleton, Tag, Toggle } from "./ui";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
type SortKey = "riskScore" | "severity" | "lastSeenAt" | "assetName";

/** A finding, and whether the latest scan saw its item. */
type FindingRow = FindingDetailResponse & { id: string };

const toRow = (detail: FindingDetailResponse): FindingRow => ({ ...detail, id: detail.finding.id });

function toRows({ findings, unconfirmed }: FindingsListResponse): FindingRow[] {
  const notSeen = new Map(unconfirmed.map((item) => [item.assetId, item]));
  return findings.map((finding) => toRow({ finding, unconfirmed: notSeen.get(finding.assetId) ?? null }));
}

interface FindingsViewProps {
  /** Replaced after every change, which is when the list is loaded again. */
  dashboard: DashboardSummary;
  canEdit: boolean;
  openId: string | null;
  onOpen: (id: string | null) => void;
  onTriage: (id: string, patch: FindingPatch) => Promise<FindingRecord>;
  onBulkTriage: (payload: { findingIds: string[]; status: FindingStatus; notes?: string; acceptedUntil?: string }) => Promise<void>;
  onRefresh: () => Promise<unknown>;
}

export function FindingsView({ dashboard, canEdit, openId, onOpen, onTriage, onBulkTriage, onRefresh }: FindingsViewProps) {
  const [search, setSearch] = useFilter<string>("q", "");
  const [severityFilter, setSeverityFilter] = useFilter<string>("severity", "all");
  const [statusFilter, setStatusFilter] = useFilter<string>("status", "active");
  const [connectorFilter, setConnectorFilter] = useFilter<string>("from", "all");
  const [shadowOnly, setShadowOnly] = useFlag("shadow");
  const [sortBy, setSortBy] = useFilter<SortKey>("sort", "riskScore");
  const [dueOnly, setDueOnly] = useFlag("due");
  const [checkedIds, setCheckedIds] = useState<ReadonlySet<string>>(new Set());
  const [kept, setKept] = useState<FindingRow | null>(null);
  const opener = useRef<HTMLElement | null>(null);
  const words = useSettled(search.trim());
  const sla = dashboard.slaSummary?.policy;

  const query = useMemo<FindingQuery>(
    () => ({
      search: words,
      severity: severityFilter === "all" ? undefined : severityFilter,
      status: statusFilter === "all" ? undefined : statusFilter,
      connectorType: connectorFilter === "all" ? undefined : connectorFilter,
      shadowOnly,
      dueOnly,
      sortBy,
      sortDir: sortBy === "assetName" ? "asc" : "desc",
    }),
    [words, severityFilter, statusFilter, connectorFilter, shadowOnly, dueOnly, sortBy],
  );
  const { rows, latest, loading, problem, more, retry } = useServerList(riffleApi.listFindings, query, toRows, dashboard);
  const pageChecked = rows.length > 0 && rows.every((row) => checkedIds.has(row.id));

  // An update changes every finding that is ticked, so nothing stays ticked once it is out of sight.
  useEffect(() => setCheckedIds((ticked) => (ticked.size > 0 ? new Set() : ticked)), [query]);
  useEffect(() => {
    if (checkedIds.size === 0) return;
    let current = true;
    riffleApi.listFindingIds(query).then(
      ({ ids }) => current && setCheckedIds((ticked) => new Set(ids.filter((id) => ticked.has(id)))),
      () => current && setCheckedIds(new Set()),
    );
    return () => {
      current = false;
    };
    // Only when the results have changed.
  }, [dashboard]);

  // The open finding stays open when a change or a filter takes it off the list.
  const listed = rows.find((row) => row.id === openId) ?? null;
  const offList = openId !== null && latest !== null && listed === null;
  useEffect(() => {
    if (listed) setKept(listed);
  }, [listed]);
  useEffect(() => {
    if (!openId || !offList) return;
    let current = true;
    riffleApi.getFinding(openId).then(
      (detail) => current && setKept(toRow(detail)),
      () => current && setKept(null),
    );
    return () => {
      current = false;
    };
  }, [openId, offList, dashboard]);
  const selected = openId !== null && kept?.id === openId ? kept : listed;

  const triage = async (id: string, patch: FindingPatch) => {
    const finding = await onTriage(id, patch);
    setKept((before) => (before?.id === id ? { ...before, finding } : before));
  };

  const toggleChecked = (id: string) => {
    setCheckedIds((current) => {
      const next = new Set(current);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  };

  const open = (id: string, from: HTMLElement) => {
    opener.current = from;
    onOpen(id);
  };

  const close = () => {
    onOpen(null);
    opener.current?.focus();
  };

  if (!latest) return problem ? <LoadProblem problem={problem} onRetry={retry} /> : <Skeleton />;

  if (latest.all === 0) {
    return dashboard.latestScan ? (
      <EmptyState title="No findings">
        The last scan raised none. The overview lists any source that could not be read.
      </EmptyState>
    ) : (
      <EmptyState title="Nothing has been scanned yet">Findings appear here after the first scan.</EmptyState>
    );
  }

  return (
    <div className="space-y-4">
      <FilterBar
        label="Search findings"
        placeholder="Search findings"
        search={search}
        onSearch={setSearch}
        sort={
          <select value={sortBy} onChange={(e) => setSortBy(e.target.value as SortKey)} aria-label="Sort findings" className={SELECT}>
            <option value="riskScore">Highest risk first</option>
            <option value="severity">Most severe first</option>
            <option value="lastSeenAt">Most recent first</option>
            <option value="assetName">File name, A to Z</option>
          </select>
        }
      >
        <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} aria-label="Severity" className={SELECT}>
          <option value="all">All severities</option>
          {SEVERITIES.map((sev) => (
            <option key={sev} value={sev}>
              {sev.charAt(0).toUpperCase() + sev.slice(1)}
            </option>
          ))}
        </select>
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Status" className={SELECT}>
          <option value="active">Open and in review</option>
          <option value="all">All statuses</option>
          {[...CHOSEN_STATUSES, "ignored" as const].map((status) => (
            <option key={status} value={status}>
              {findingStatusLabel(status)}
            </option>
          ))}
        </select>
        <ConnectorFilter types={latest.connectorTypes} value={connectorFilter} onChange={setConnectorFilter} />
        <Toggle label="Due or overdue" checked={dueOnly} onChange={setDueOnly} />
        <Toggle label="Shadow data" checked={shadowOnly} onChange={setShadowOnly} />
      </FilterBar>

      {problem && <LoadProblem problem={problem} onRetry={retry} />}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className={`rounded-xl border border-rule bg-surface ${selected ? "xl:col-span-7" : "xl:col-span-12"}`}>
          <div className="space-y-3 border-b border-rule px-5 py-3.5">
            <h2 aria-live="polite" className="text-[0.9375rem] font-semibold text-ink">
              {latest.total === latest.all ? count(latest.all, "finding") : `${latest.total.toLocaleString("en-AU")} of ${count(latest.all, "finding")}`}
            </h2>
            {checkedIds.size > 0 && (
              <BulkUpdate
                checked={checkedIds.size}
                matching={latest.total}
                onSelectAll={async () => setCheckedIds(new Set((await riffleApi.listFindingIds(query)).ids))}
                onClear={() => setCheckedIds(new Set())}
                onApply={async (change) => {
                  await onBulkTriage({ ...change, findingIds: [...checkedIds] });
                  setCheckedIds(new Set());
                }}
              />
            )}
          </div>
          <div className="overflow-x-auto" aria-busy={loading}>
            <table className="w-full text-left text-sm">
              <thead className="hidden border-b border-rule bg-sunken text-xs text-muted [&_th]:font-medium md:table-header-group">
                <tr>
                  {canEdit && (
                  <th className="w-8 py-2 pl-5 pr-0">
                    <input
                      type="checkbox"
                      aria-label={`Select the ${count(rows.length, "finding")} shown`}
                      checked={pageChecked}
                      onChange={() => setCheckedIds(new Set(pageChecked ? [] : rows.map((row) => row.id)))}
                    />
                  </th>
                  )}
                  <th className="px-5 py-2">Severity</th>
                  <th className="w-full px-5 py-2">Finding</th>
                  {!selected && <th className="px-5 py-2">Data</th>}
                  {!selected && <th className="px-5 py-2">Fix by</th>}
                  <th className="w-10">
                    <span className="sr-only">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {rows.map(({ finding: f, unconfirmed }) => (
                  <tr
                    key={f.id}
                    onClick={(event) => {
                      if ((event.target as Element).closest("button, input, a, label")) return;
                      const title = event.currentTarget.querySelector<HTMLElement>("button");
                      if (title) open(f.id, title);
                    }}
                    className={`relative block cursor-pointer px-5 py-3 md:table-row md:px-0 md:py-0 ${
                      selected?.id === f.id ? "bg-accent-soft" : "hover:bg-paper"
                    }`}
                  >
                    {canEdit && (
                      <td className="absolute right-4 top-3 align-top md:static md:table-cell md:pl-5 md:pr-0 md:py-3">
                        <input
                          type="checkbox"
                          aria-label={`Select finding ${f.title}`}
                          checked={checkedIds.has(f.id)}
                          onChange={() => toggleChecked(f.id)}
                        />
                      </td>
                    )}
                    <td className="flex items-center gap-2 md:table-cell md:px-5 md:py-3 md:align-top">
                      <SeverityTag severity={f.severity} />
                      <div className="text-xs text-muted md:mt-1">Risk {f.riskScore}</div>
                    </td>
                    <td className="mt-2 block pr-6 md:mt-0 md:table-cell md:w-full md:max-w-0 md:px-5 md:py-3 md:align-top">
                      <button
                        type="button"
                        onClick={(e) => open(f.id, e.currentTarget)}
                        aria-expanded={selected?.id === f.id}
                        className="text-left font-medium text-accent hover:underline"
                      >
                        {shortTitle(f)}
                      </button>
                      <div className="text-sm text-ink [overflow-wrap:anywhere]">{f.assetName}</div>
                      <div className="text-xs text-muted [overflow-wrap:anywhere] md:truncate" title={`${f.repositoryName}, ${f.assetPath}`}>
                        {f.repositoryName}
                        {f.shadowSignals.length > 0 && `. ${sentence(f.shadowSignals.map(shadowSignalLabel))}`}
                      </div>
                      {unconfirmed && <div className="mt-1 text-xs font-medium text-warn">{unconfirmedNote(unconfirmed)}</div>}
                    </td>
                    <td className={`mt-2 block text-sm text-ink-2 md:mt-0 md:min-w-64 md:px-5 md:py-3 md:align-top ${selected ? "md:hidden" : "md:table-cell"}`}>
                      <Kinds marking={f.pspfLevel} ids={f.dataClasses} />
                    </td>
                    <td className={`mt-2 block text-sm md:mt-0 md:whitespace-nowrap md:px-5 md:py-3 md:align-top ${selected ? "md:hidden" : "md:table-cell"}`}>
                      {statusClasses(f.status) && (
                        <div className="mb-1">
                          <Tag className={statusClasses(f.status)!}>
                            {findingStatusLabel(f.status)}
                            {f.status === "accepted_risk" && f.acceptedUntil && ` until ${formatDay(f.acceptedUntil)}`}
                          </Tag>
                        </div>
                      )}
                      <DueDate due={dueDate(f, sla)} />
                      {f.assignee && <div className="text-xs text-muted">{f.assignee}</div>}
                    </td>
                    <td className="absolute bottom-3 right-4 text-muted md:static md:table-cell md:pr-4 md:align-middle">
                      <ChevronRight className="size-4" aria-hidden="true" />
                    </td>
                  </tr>
                ))}
                {latest.total === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-sm text-muted">
                      {statusFilter === "active" && latest.active === 0 ? "Nothing is open. Choose All statuses to see findings that have been dealt with." : "No findings match these filters."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <ShowMore shown={rows.length} total={latest.total} loading={loading} onMore={more} />
        </div>

        {selected && (
          <FindingDetail
            key={selected.id}
            finding={selected.finding}
            unconfirmed={unconfirmedNote(selected.unconfirmed)}
            canEdit={canEdit}
            onTriage={triage}
            onRefresh={onRefresh}
            onClose={close}
          />
        )}
      </div>
    </div>
  );
}

interface BulkUpdateProps {
  checked: number;
  matching: number;
  onSelectAll: () => Promise<void>;
  onClear: () => void;
  onApply: (change: { status: FindingStatus; notes?: string; acceptedUntil?: string }) => Promise<void>;
}

function BulkUpdate({ checked, matching, onSelectAll, onClear, onApply }: BulkUpdateProps) {
  const [status, setStatus] = useState<FindingStatus>("in_review");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(() => dayFromNow(90));
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const accepting = status === "accepted_risk";

  const apply = async () => {
    if (accepting && (!until || !reason.trim())) {
      setProblem("To accept these risks, give a reason and the date to look at them again.");
      return;
    }
    setSaving(true);
    setProblem(null);
    try {
      await onApply({ status, ...(accepting && { acceptedUntil: endOfDay(until), notes: reason.trim() }) });
    } catch (err) {
      setProblem(err instanceof Error && err.message ? err.message : "The findings were not updated.");
      setSaving(false);
    }
  };

  return (
    <form
      aria-label="Update the selected findings"
      className="space-y-2 text-sm"
      onSubmit={(event) => {
        event.preventDefault();
        void apply();
      }}
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="font-medium text-accent">{checked.toLocaleString("en-AU")} selected</span>
        {checked < matching && (
          <button type="button" onClick={() => void onSelectAll().catch(() => setProblem("The other findings could not be selected. Try again."))} className="font-medium text-accent hover:underline">
            Select all {matching.toLocaleString("en-AU")}
          </button>
        )}
        <button type="button" onClick={onClear} className="font-medium text-accent hover:underline">
          Clear selection
        </button>
      </div>
      <div className="flex flex-wrap items-end gap-2 text-xs font-medium text-ink-2">
        <label className="space-y-1">
          <span className="block">New status</span>
          <select
            value={status}
            onChange={(event) => {
              setStatus(event.target.value as FindingStatus);
              setProblem(null);
            }}
            className={SELECT}
          >
            {CHOSEN_STATUSES.map((option) => (
              <option key={option} value={option}>
                {findingStatusLabel(option)}
              </option>
            ))}
          </select>
        </label>
        {accepting && (
          <>
            <label className="min-w-[200px] flex-1 space-y-1">
              <span className="block">Reason for accepting</span>
              <input type="text" value={reason} onChange={(event) => setReason(event.target.value)} className={`${SELECT} w-full`} />
            </label>
            <label className="space-y-1">
              <span className="block">Accept until</span>
              <input type="date" min={dayFromNow(0)} value={until} onChange={(event) => setUntil(event.target.value)} className={SELECT} />
            </label>
          </>
        )}
        <button type="submit" disabled={saving} className={PRIMARY_BUTTON}>
          {saving ? "Saving" : `Update ${count(checked, "finding")}`}
        </button>
      </div>
      {problem && (
        <p role="alert" className="text-xs font-medium text-danger">
          {problem}
        </p>
      )}
    </form>
  );
}
