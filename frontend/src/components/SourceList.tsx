import { useState } from "react";
import { AlertTriangle, CheckCircle2, Pencil, Plus, Power, Trash2, XCircle } from "lucide-react";
import { count, connectorLabel, coverageLabel, describeCoverageGap, formatShortDate } from "../formatting";
import type { DataSourceConfig, ScanRecord, ScanSourceOutcome } from "../types";
import { EmptyState, PRIMARY_BUTTON, SMALL_BUTTON, Tag } from "./ui";

interface SourceListProps {
  sources: DataSourceConfig[];
  latestScan: ScanRecord | null;
  canEdit: boolean;
  scanning: boolean;
  /** True while the form beside the list is open. */
  adding: boolean;
  onAdd: () => void;
  onEdit: (id: string) => void;
  onToggle: (source: DataSourceConfig) => Promise<void>;
  onTestSource: (id: string) => Promise<void>;
  onScanSource: (id: string) => Promise<void>;
  onDeleteSource: (id: string) => Promise<void>;
}

const ICON_BUTTON = "inline-flex size-7 items-center justify-center rounded-md transition-colors duration-150 disabled:opacity-50";

/** Every configured source, with what the last scan could and could not see of it. */
export function SourceList({ sources, latestScan, canEdit, scanning, adding, onAdd, onEdit, onToggle, onTestSource, onScanSource, onDeleteSource }: SourceListProps) {
  const [busyId, setBusyId] = useState<string | null>(null);

  const run = async (id: string, action: (id: string) => Promise<void>) => {
    setBusyId(id);
    try {
      await action(id);
    } finally {
      setBusyId(null);
    }
  };

  const remove = (source: DataSourceConfig) => {
    if (
      window.confirm(
        `Remove '${source.name}'? Riffle stops scanning it and leaves it out of the next scan. Findings already raised for it stay in the queue. Nothing in the source itself changes.`,
      )
    ) {
      void run(source.id, onDeleteSource);
    }
  };

  if (sources.length === 0) {
    return (
      <EmptyState title="No sources yet">
        {canEdit ? "Add the first one to see what sensitive data it holds and who can reach it." : "Someone with edit access needs to add one."}
      </EmptyState>
    );
  }

  return (
    <section aria-label="Configured sources" className="rounded-xl border border-rule bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-5 py-3.5">
        <h2 className="text-[0.9375rem] font-semibold text-ink">{count(sources.length, "source")}</h2>
        {canEdit && !adding && (
          <button type="button" onClick={onAdd} className={PRIMARY_BUTTON}>
            <Plus className="size-4" aria-hidden="true" />
            Add source
          </button>
        )}
      </div>
      <ul className="divide-y divide-rule">
        {sources.map((source) => (
          <li key={source.id} className="flex flex-wrap items-start justify-between gap-4 px-5 py-4">
            <div className="min-w-0 flex-1 basis-64 space-y-0.5">
              <h3 className="flex flex-wrap items-center gap-2 font-medium text-ink [overflow-wrap:anywhere]">
                {source.name}
                {(source.settings.mode === "fixture" || source.settings.fixtureScenario) && <Tag className="bg-warn-soft text-warn">Sample data</Tag>}
                {!source.enabled && <Tag>Turned off</Tag>}
              </h3>
              <Coverage
                connector={connectorLabel(source.connectorType)}
                outcome={latestScan?.sourceOutcomes?.find((o) => o.sourceId === source.id) ?? null}
                scannedAt={latestScan?.completedAt ?? null}
              />
              {source.lastTestMessage && (
                <p className="flex items-start gap-1.5 text-xs text-ink-2">
                  {source.lastTestStatus === "ok" ? (
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ok" aria-hidden="true" />
                  ) : (
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger" aria-hidden="true" />
                  )}
                  <span className="[overflow-wrap:anywhere]">
                    Connection test {formatShortDate(source.lastTestedAt)}: {source.lastTestMessage}
                  </span>
                </p>
              )}
            </div>

            {canEdit && (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busyId === source.id}
                  onClick={() => void run(source.id, onTestSource)}
                  aria-label={`Test the connection to ${source.name}`}
                  className={SMALL_BUTTON}
                >
                  Test
                </button>
                <button
                  type="button"
                  disabled={busyId === source.id || scanning || !source.enabled}
                  onClick={() => void run(source.id, onScanSource)}
                  aria-label={`Scan ${source.name}`}
                  className={SMALL_BUTTON}
                >
                  Scan
                </button>
                <button
                  type="button"
                  disabled={busyId === source.id}
                  onClick={() => onEdit(source.id)}
                  aria-label={`Change ${source.name}`}
                  title="Change"
                  className={`${ICON_BUTTON} text-ink-2 hover:bg-sunken`}
                >
                  <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  disabled={busyId === source.id}
                  onClick={() => void run(source.id, () => onToggle(source))}
                  aria-label={`Turn ${source.enabled ? "off" : "on"} ${source.name}`}
                  title={source.enabled ? "Turn off" : "Turn on"}
                  className={`${ICON_BUTTON} text-ink-2 hover:bg-sunken`}
                >
                  <Power className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  disabled={busyId === source.id}
                  onClick={() => remove(source)}
                  aria-label={`Remove ${source.name}`}
                  title="Remove"
                  className={`${ICON_BUTTON} ml-2 text-danger hover:bg-danger-soft`}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Coverage({ connector, outcome, scannedAt }: { connector: string; outcome: ScanSourceOutcome | null; scannedAt: string | null }) {
  if (!outcome || outcome.status === "never-observed") {
    return <p className="text-sm text-muted">{connector}, not scanned yet</p>;
  }

  const attemptedAt = formatShortDate(outcome.attemptedAt ?? scannedAt);
  if (outcome.status === "complete" || outcome.status === "not-targeted") {
    const items = outcome.assetsObserved + outcome.assetsCarriedForward;
    return (
      <p className="text-sm text-muted">
        {connector}, {count(items, "item")}, checked {attemptedAt}
      </p>
    );
  }

  return (
    <div className="rounded-md border border-warn-rule bg-warn-soft px-3 py-2 text-xs text-ink-2">
      <p className="flex items-center gap-1.5 font-semibold text-warn">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {coverageLabel(outcome.status)} in the scan of {attemptedAt}
      </p>
      <ul className="mt-1 space-y-0.5 [overflow-wrap:anywhere]">
        {outcome.errorMessage && <li>{outcome.errorMessage}</li>}
        {outcome.gaps.map((gap, index) => (
          <li key={index}>{describeCoverageGap(gap)}</li>
        ))}
        {outcome.assetsCarriedForward > 0 && (
          <li>
            Showing {count(outcome.assetsCarriedForward, "item")} as last seen on {formatShortDate(outcome.snapshotCollectedAt)}.
          </li>
        )}
      </ul>
    </div>
  );
}
