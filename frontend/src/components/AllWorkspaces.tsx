import { ndbRiskTierLabel } from "../formatting";
import type { FleetExecutiveSummaryResponse, FleetIrapSummaryResponse, FleetResidencySummaryResponse } from "../types";
import { CELL, HEAD, NUMBER, SECONDARY_BUTTON, Section } from "./ui";

export interface Fleet {
  summary: FleetExecutiveSummaryResponse;
  irap: FleetIrapSummaryResponse;
  residency: FleetResidencySummaryResponse;
}

interface AllWorkspacesProps {
  fleet: Fleet;
  activeId: string;
  onOpen: (workspaceId: string) => void;
}

const DOWNLOADS = [
  ["/api/v1/fleet/summary?format=csv", "Summary CSV"],
  ["/api/v1/fleet/irap-summary?format=csv", "IRAP CSV"],
  ["/api/v1/fleet/residency-summary?format=csv", "Data location CSV"],
] as const;

/** One row for each workspace on this server, for whoever looks after more than one. */
export function AllWorkspaces({ fleet: { summary, irap, residency }, activeId, onOpen }: AllWorkspacesProps) {
  return (
    <Section
      title="All workspaces"
      actions={DOWNLOADS.map(([href, label]) => (
        <a key={href} href={href} className={SECONDARY_BUTTON}>
          {label}
        </a>
      ))}
    >
      <div className="max-h-96 overflow-auto">
        <table className="w-full text-left text-sm">
          <thead className={HEAD}>
            <tr>
              <th className={CELL}>Workspace</th>
              <th className={`${CELL} ${NUMBER}`}>Score</th>
              <th className={`${CELL} ${NUMBER}`}>Critical</th>
              <th className={`${CELL} ${NUMBER}`}>Overdue</th>
              <th className={`${CELL} ${NUMBER}`}>Outside approved regions</th>
              <th className={`${CELL} ${NUMBER}`}>IRAP readiness</th>
              <th className={CELL}>Data breach check</th>
              <th className={CELL}>Audit log</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-rule">
            {summary.workspaces.map((row) => {
              const scanned = Boolean(row.latestScanAt);
              const place = residency.workspaces.find((other) => other.workspaceId === row.workspaceId);
              const gates = irap.workspaces.find((other) => other.workspaceId === row.workspaceId);
              return (
                <tr key={row.workspaceId} className={row.workspaceId === activeId ? "bg-accent-soft" : ""}>
                  <td className={CELL}>
                    <button type="button" onClick={() => onOpen(row.workspaceId)} className="font-medium text-accent hover:underline">
                      {row.workspaceId}
                    </button>
                    {!scanned && <span className="block text-xs text-muted">Not scanned yet</span>}
                  </td>
                  <td className={`${CELL} ${NUMBER}`}>{scanned && row.postureScore}</td>
                  <td className={`${CELL} ${NUMBER}`}>{scanned && row.criticalFindings}</td>
                  <td className={`${CELL} ${NUMBER}`}>{scanned && row.breachedSlaFindings}</td>
                  <td className={`${CELL} ${NUMBER}`}>{scanned && place?.offshoreSensitiveAssets}</td>
                  <td className={`${CELL} ${NUMBER}`}>{scanned && gates && gates.readinessBand !== "not-assessed" && `${gates.irapScore}%`}</td>
                  <td className={CELL}>{scanned && ndbRiskTierLabel(row.ndbRiskTier)}</td>
                  <td className={CELL}>{row.auditChainVerified ? "Intact" : <strong className="text-danger">Changed</strong>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Section>
  );
}
