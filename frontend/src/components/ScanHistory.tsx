import { count, formatShortDate, unobservedSources } from "../formatting";
import type { ScanRecord } from "../types";
import { CELL, HEAD, NUMBER, Scroller, Section } from "./ui";

/** Recent scans, saying which were cut short or missed something, so scores are not compared blindly. */
export function ScanHistory({ scans }: { scans: ScanRecord[] }) {
  return (
    <Section title="Recent scans" info="A scan that missed a source can give a different score without anything having changed.">
      <Scroller label="Table of recent scans" className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className={HEAD}>
            <tr>
              <th className={CELL}>Started</th>
              <th className={CELL}>Result</th>
              <th className={`${CELL} ${NUMBER}`}>Score</th>
              <th className={`${CELL} ${NUMBER}`}>Items</th>
              <th className={`${CELL} ${NUMBER}`}>Exposed</th>
              <th className={`${CELL} ${NUMBER}`}>Critical</th>
              <th className={`${CELL} ${NUMBER}`}>High</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-rule">
            {scans.slice(0, 8).map((scan) => {
              const finished = scan.status === "completed";
              const missed = unobservedSources(scan).length;
              return (
                <tr key={scan.id}>
                  <td className={`${CELL} whitespace-nowrap`}>{formatShortDate(scan.startedAt)}</td>
                  <td className={CELL}>
                    {!finished ? (
                      <span className="font-medium text-danger">{scan.status === "cancelled" ? "Cancelled" : scan.status === "failed" ? "Failed" : "Running"}</span>
                    ) : missed > 0 ? (
                      <span className="font-medium text-warn">{count(missed, "source")} not fully checked</span>
                    ) : (
                      "Everything checked"
                    )}
                  </td>
                  {[scan.postureScore, scan.assetsScanned + (scan.assetsCarriedForward ?? 0), scan.exposedAssetsFound, scan.findingsCritical, scan.findingsHigh].map((value, index) => (
                    <td key={index} className={`${CELL} ${NUMBER}`}>
                      {finished && value.toLocaleString("en-AU")}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </Scroller>
    </Section>
  );
}
