import type { ReactNode } from "react";
import { count, exposureLabel, formatShortDate, signed } from "../formatting";
import type { ExposureType, ScanDiffReport, ScanRecord } from "../types";
import { Section } from "./ui";

const SHOWN = 6;

interface ScanChangesProps {
  diff: ScanDiffReport;
  /** Finished scans, newest first. */
  scans: ScanRecord[];
  /** Sources the last scan could not check, so nothing can be said about them. */
  notCompared: number;
  baselineId: string;
  onChooseBaseline: (scanId: string) => void;
}

/** What is different since an earlier scan. */
export function ScanChanges({ diff, scans, notCompared, baselineId, onChooseBaseline }: ScanChangesProps) {
  const earlier = scans.filter((scan) => scan.id !== diff.currentScanId);
  const { newSensitiveAssets: added, removedSensitiveAssets: removed, exposureChanges: changed } = diff;
  const nothing = diff.newSensitiveCount + diff.removedSensitiveCount + diff.exposureChangeCount === 0;

  return (
    <Section
      title="What changed"
      description={`Compared with the scan of ${formatShortDate(scans.find((scan) => scan.id === diff.previousScanId)?.completedAt)}.${
        notCompared > 0 ? ` ${count(notCompared, "source")} could not be compared.` : ""
      } ${diff.postureScoreDelta === 0 ? "The score is unchanged." : `The score changed by ${signed(diff.postureScoreDelta)}.`}`}
      actions={
        earlier.length > 1 && (
          <select
            value={baselineId}
            onChange={(event) => onChooseBaseline(event.target.value)}
            aria-label="Scan to compare with"
            className="h-9 max-w-full rounded-md border border-rule-strong bg-surface px-2 text-sm text-ink-2"
          >
            <option value="">The scan before</option>
            {earlier.map((scan) => (
              <option key={scan.id} value={scan.id}>
                {formatShortDate(scan.completedAt)}
              </option>
            ))}
          </select>
        )
      }
    >
      {nothing ? (
        <p className="p-5 text-sm text-muted">
          {notCompared > 0 ? "Nothing changed in the sources that were scanned." : "No sensitive items were added or removed, and no exposure changed."}
        </p>
      ) : (
        <div className="grid divide-y divide-rule lg:grid-cols-3 lg:divide-x lg:divide-y-0">
          <Changes title="Exposure changed" total={diff.exposureChangeCount} empty="No exposure changed.">
            {changed.slice(0, SHOWN).map((item) => (
              <li key={item.assetId}>
                <Item name={item.name} place={item.repositoryName} />
                {item.addedExposures.length > 0 && <span className="block font-medium text-danger">Now: {labels(item.addedExposures)}</span>}
                {item.removedExposures.length > 0 && <span className="block font-medium text-ok">No longer: {labels(item.removedExposures)}</span>}
              </li>
            ))}
          </Changes>
          <Changes title="New sensitive items" total={diff.newSensitiveCount} empty="None are new.">
            {added.slice(0, SHOWN).map((item) => (
              <li key={item.assetId}>
                <Item name={item.name} place={item.repositoryName} />
                <span className="block text-muted">Risk {item.riskScore}</span>
              </li>
            ))}
          </Changes>
          <Changes title="No longer present" total={diff.removedSensitiveCount} empty="None were removed.">
            {removed.slice(0, SHOWN).map((item) => (
              <li key={item.assetId}>
                <Item name={item.name} place={item.repositoryName} />
              </li>
            ))}
          </Changes>
        </div>
      )}
    </Section>
  );
}

const labels = (types: string[]) => types.map((type) => exposureLabel(type as ExposureType)).join(", ");

function Item({ name, place }: { name: string; place: string }) {
  return (
    <>
      <span className="block font-medium text-ink">{name}</span>
      <span className="block text-muted">{place}</span>
    </>
  );
}

function Changes({ title, total, empty, children }: { title: string; total: number; empty: string; children: ReactNode }) {
  return (
    <div className="p-5 text-xs">
      <h3 className="text-sm font-semibold text-ink">
        {title} <span className="font-normal text-muted">({total.toLocaleString("en-AU")})</span>
      </h3>
      {total === 0 ? <p className="mt-2 text-muted">{empty}</p> : <ul className="mt-2 space-y-2.5 [overflow-wrap:anywhere]">{children}</ul>}
      {total > SHOWN && <p className="mt-2.5 text-muted">And {(total - SHOWN).toLocaleString("en-AU")} more.</p>}
    </div>
  );
}
