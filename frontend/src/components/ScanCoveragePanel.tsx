import { AlertTriangle, XCircle } from "lucide-react";
import { count, coverageLabel, describeCoverageGap, formatShortDate, unobservedSources } from "../formatting";
import type { ScanRecord } from "../types";

interface ScanCoveragePanelProps {
  latestScan: ScanRecord | null;
  lastAttempt: ScanRecord | null;
}

/** States what the latest scan could not see, so a quiet result is never mistaken for a clean one. */
export function ScanCoveragePanel({ latestScan, lastAttempt }: ScanCoveragePanelProps) {
  const attemptFailed =
    lastAttempt !== null &&
    lastAttempt.id !== latestScan?.id &&
    (lastAttempt.status === "failed" || lastAttempt.status === "cancelled");
  const unobserved = unobservedSources(latestScan);

  const uninspected = <UninspectedNote scan={latestScan} />;

  if (!attemptFailed && unobserved.length === 0) {
    // The summary panel says that every source was checked.
    return uninspected;
  }

  return (
    <section
      aria-label="Scan coverage"
      className="rounded-xl border border-warn-rule bg-warn-soft p-5 text-sm text-ink"
    >
      {attemptFailed && (
        <div className="flex items-start gap-2">
          <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" aria-hidden="true" />
          <p>
            <strong>
              The scan started {formatShortDate(lastAttempt.startedAt)}{" "}
              {lastAttempt.status === "cancelled" ? "was cancelled" : "failed"}.
            </strong>{" "}
            {lastAttempt.errorMessage} Results below are from the last completed scan.
          </p>
        </div>
      )}
      {unobserved.length > 0 && (
        <div className={attemptFailed ? "mt-4" : undefined}>
          <h3 className="flex items-center gap-2 text-base font-semibold">
            <AlertTriangle className="h-4 w-4 text-warn" aria-hidden="true" />
            {unobserved.length === 1
              ? "1 source was not fully checked"
              : `${unobserved.length} sources were not fully checked`}
          </h3>
          <p className="mt-1 text-ink-2">
            Findings for data that could not be checked stay open, and the figures below may be out of date for{" "}
            {unobserved.length === 1 ? "this source" : "these sources"}.{" "}
            <a href="#/sources" className="font-medium text-accent underline">
              Go to sources
            </a>
          </p>
          <ul className="mt-3 divide-y divide-warn-rule border-t border-warn-rule">
            {unobserved.map((outcome) => (
              <li key={outcome.sourceId} className="py-2.5">
                <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                  <span className="font-semibold">{outcome.sourceName}</span>
                  <span className="text-xs text-ink-2">
                    {coverageLabel(outcome.status)}
                    {outcome.assetsCarriedForward > 0 &&
                      `, showing ${count(outcome.assetsCarriedForward, "item")} last seen ${formatShortDate(outcome.snapshotCollectedAt)}`}
                  </span>
                </div>
                <ul className="mt-1 space-y-0.5 text-xs text-ink-2">
                  {outcome.status === "never-observed" && <li>Run a scan to find out what it holds.</li>}
                  {outcome.errorMessage && <li className="break-words">{outcome.errorMessage}</li>}
                  {outcome.gaps.map((gap, index) => (
                    <li key={index} className="break-words">
                      {describeCoverageGap(gap)}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="mt-3 empty:hidden">{uninspected}</div>
    </section>
  );
}

/** Items that were listed but not fully examined, so they are not mistaken for clean ones. */
function UninspectedNote({ scan }: { scan: ScanRecord | null }) {
  const none = scan?.assetsNotInspected ?? 0;
  const part = scan?.assetsPartlyInspected ?? 0;
  if (none + part === 0) return null;
  return (
    <p className="text-xs text-ink-2">
      {none > 0 &&
        `Not inspected: ${count(none, "item")}. These are images, scans without text, files that need a password, or formats Riffle does not read. `}
      {part > 0 && `Checked in part: ${count(part, "item")}. These are long, or hold something that could not be read.`}
    </p>
  );
}
