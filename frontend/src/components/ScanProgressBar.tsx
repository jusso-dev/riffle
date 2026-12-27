import { describeScanProgress } from "../formatting";
import type { ScanProgress } from "../types";

/** Follows the current scan. It keeps running on the server if this page is closed. */
export function ScanProgressBar({ progress, onCancel }: { progress: ScanProgress; onCancel?: () => void }) {
  const known = progress.phase === "inspecting" && progress.itemsTotal > 0;
  const percent = known ? Math.round((progress.itemsInspected / progress.itemsTotal) * 100) : undefined;
  return (
    <section aria-label="Scan progress" className="rounded-xl border border-accent-rule bg-accent-soft px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p role="status" className="text-sm font-medium text-accent-strong">
          {describeScanProgress(progress)}
        </p>
        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            disabled={progress.phase === "cancelling"}
            className="rounded-md border border-accent-rule bg-surface px-3 py-1.5 text-xs font-medium text-accent-strong hover:bg-paper disabled:opacity-50"
          >
            Cancel scan
          </button>
        )}
      </div>
      <div
        role="progressbar"
        aria-label="Items inspected"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        className="mt-3 h-1.5 overflow-hidden rounded-sm bg-accent-rule"
      >
        <div
          className={`h-full rounded-sm bg-accent ${known ? "" : "w-1/4 motion-safe:animate-pulse"}`}
          style={known ? { width: `${percent}%` } : undefined}
        />
      </div>
    </section>
  );
}
