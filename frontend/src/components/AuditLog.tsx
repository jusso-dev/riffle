import { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { riffleApi } from "../api";
import { auditActionLabel, buildWorkspaceExportUrl, count, formatExactTime } from "../formatting";
import type { AuditLogResponse } from "../types";
import { SECONDARY_BUTTON, Section, Segments } from "./ui";

const PAGE = 100;

const FILTERS: Array<[prefix: string, label: string]> = [
  ["", "Everything"],
  ["scan", "Scans"],
  ["source", "Sources"],
  ["finding", "Findings"],
  ["policy", "Policy"],
  ["report", "Reports"],
  ["webhook", "Alerts"],
];

export function AuditLog({ audit, workspaceId }: { audit: AuditLogResponse; workspaceId: string }) {
  const [filter, setFilter] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const [shown, setShown] = useState(audit);
  const [problem, setProblem] = useState<string | null>(null);

  // The page already holds the newest entries. Anything else is asked for, so a filter searches the
  // whole log and not only what happened to be loaded.
  useEffect(() => {
    if (!filter && limit === PAGE) {
      setShown(audit);
      setProblem(null);
      return;
    }
    let current = true;
    riffleApi
      .getAuditLog(limit, filter || undefined)
      .then((loaded) => {
        if (!current) return;
        setShown(loaded);
        setProblem(null);
      })
      .catch((err: unknown) => current && setProblem(err instanceof Error ? err.message : "The entries could not be loaded."));
    return () => {
      current = false;
    };
  }, [audit, filter, limit]);

  const total = shown.matchingEvents ?? shown.totalEvents;
  const canShowMore = shown.events.length < total && limit < 500;

  return (
    <Section
      title="Audit log"
      info="Each entry carries a hash of the one before it, so a change to any entry shows."
      description={
        audit.chainVerified ? `All ${count(audit.totalEvents, "entry")} intact.` : <strong className="text-danger">An entry has been changed or removed. Keep a copy of the database and find out who had access to it.</strong>
      }
      actions={(["csv", "json"] as const).map((format) => (
        <a
          key={format}
          href={buildWorkspaceExportUrl(`/api/v1/audit/export?format=${format}`, workspaceId)}
          aria-label={`Download ${format.toUpperCase()} of the audit log`}
          className={SECONDARY_BUTTON}
        >
          Download {format.toUpperCase()}
        </a>
      ))}
    >
      <div className="px-5 py-3">
        <Segments
          label="Show"
          options={FILTERS}
          value={filter}
          onChange={(next) => {
            setFilter(next);
            setLimit(PAGE);
          }}
        />
      </div>
      {problem && (
        <p role="alert" className="border-t border-rule px-5 py-3 text-sm font-medium text-danger">
          {problem}
        </p>
      )}
      <ul className="divide-y divide-rule border-t border-rule">
        {shown.events.map((event) => (
          <li key={event.id} className="grid gap-x-4 gap-y-0.5 px-5 py-3 text-sm md:grid-cols-[13rem_1fr]">
            <time dateTime={event.timestamp} className="text-xs text-muted md:pt-0.5">
              {formatExactTime(event.timestamp)}
            </time>
            <div className="min-w-0" title={`Hash ${event.entryHash}`}>
              <span className="font-medium text-ink">{auditActionLabel(event.action)}</span>
              <span className="text-xs text-muted"> by {event.actor}</span>
              <p className="text-xs text-ink-2 [overflow-wrap:anywhere]">{event.summary}</p>
            </div>
          </li>
        ))}
        {shown.events.length === 0 && <li className="px-5 py-8 text-center text-sm text-muted">No entries of this kind.</li>}
      </ul>
      {shown.events.length < total && (
        <div className="flex flex-wrap items-center justify-center gap-3 border-t border-rule p-4 text-sm text-muted">
          Latest {shown.events.length.toLocaleString("en-AU")} of {total.toLocaleString("en-AU")}.
          {canShowMore ? (
            <button type="button" onClick={() => setLimit((now) => Math.min(500, now + PAGE))} className="font-medium text-accent hover:underline">
              Show more
            </button>
          ) : (
            " Download the log to see them all."
          )}
        </div>
      )}
    </Section>
  );
}
