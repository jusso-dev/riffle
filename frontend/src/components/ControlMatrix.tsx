import { Fragment, useEffect, useMemo, useState } from "react";
import { riffleApi } from "../api";
import {
  count,
  assuranceMark,
  assuranceLabel,
  connectorLabel,
  dataClassLabel,
  findingStatusLabel,
  frameworkShortLabel,
} from "../formatting";
import type { AssuranceStatus, ComplianceControlDrilldownResponse, ComplianceFramework, ComplianceSummary } from "../types";
import { RemediationStep } from "./RemediationStep";
import { Mark, Section, SeverityTag } from "./ui";

const SEGMENTS: Array<[AssuranceStatus, string]> = [
  ["non-compliant", "bg-danger-solid"],
  ["attention", "bg-warn-solid"],
  ["compliant", "bg-ok-solid"],
  ["unverified", "bg-idle"],
  ["not-assessed", "bg-rule"],
];

/** Every framework at a glance, then its controls and the findings behind each one. */
export function ControlMatrix({ compliance }: { compliance: ComplianceSummary }) {
  const [framework, setFramework] = useState<ComplianceFramework | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const frameworks = Object.keys(compliance.byFramework) as ComplianceFramework[];
  const controls = compliance.controls.filter((control) => !framework || control.framework === framework);
  const counts = useMemo(() => {
    const byFramework = new Map<ComplianceFramework, Map<AssuranceStatus, number>>();
    for (const control of compliance.controls) {
      const own = byFramework.get(control.framework) ?? new Map<AssuranceStatus, number>();
      own.set(control.status, (own.get(control.status) ?? 0) + 1);
      byFramework.set(control.framework, own);
    }
    return byFramework;
  }, [compliance]);

  return (
    <Section title="Controls" info="Findings matched to Australian obligations. They support a compliance decision, and do not make one.">
      <div role="group" aria-label="Framework" className="grid grid-cols-1 gap-px bg-rule sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
        {frameworks.map((id) => {
          const own = counts.get(id) ?? new Map<AssuranceStatus, number>();
          const total = compliance.byFramework[id].totalControls;
          const issues = own.get("non-compliant") ?? 0;
          const checks = own.get("attention") ?? 0;
          const unassessed = own.get("not-assessed") ?? 0;
          const unverified = own.get("unverified") ?? 0;
          return (
            <button
              key={id}
              type="button"
              aria-pressed={framework === id}
              onClick={() => setFramework(framework === id ? null : id)}
              className={`px-5 py-4 text-left transition-colors duration-150 focus-visible:-outline-offset-2 ${framework === id ? "bg-accent-soft" : "bg-surface hover:bg-sunken"}`}
            >
              <span className="block text-sm font-semibold text-ink">{frameworkShortLabel(id)}</span>
              <span className="mt-0.5 block text-xs text-muted">
                {unassessed === total
                  ? "Not assessed"
                  : issues + checks + unverified === 0
                    ? `No issues found in ${count(total, "control")}`
                    : `Of ${total}: ${[
                        issues > 0 && `${issues} with issues`,
                        checks > 0 && `${checks} to check`,
                        unverified > 0 && `${unverified} not verified`,
                      ]
                        .filter(Boolean)
                        .join(", ")}`}
              </span>
              <span className="mt-3 flex h-1.5 gap-px overflow-hidden rounded-sm" aria-hidden="true">
                {SEGMENTS.map(([status, colour]) =>
                  own.get(status) ? <span key={status} className={colour} style={{ flexGrow: own.get(status) }} /> : null,
                )}
              </span>
            </button>
          );
        })}
      </div>

      <div className="border-t border-rule">
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-sm">
          <h3 className="font-semibold text-ink">
            {framework ? `${compliance.byFramework[framework].label} (${controls.length})` : `All controls (${controls.length})`}
          </h3>
          {framework && compliance.byFramework[framework].source && (
            <a
              href={compliance.byFramework[framework].source}
              target="_blank"
              rel="noreferrer"
              className="mr-auto text-muted underline"
            >
              {compliance.byFramework[framework].edition}
            </a>
          )}
          {framework && (
            <button type="button" onClick={() => setFramework(null)} className="font-medium text-accent hover:underline">
              Show all controls
            </button>
          )}
        </div>
        <table className="block w-full text-left text-sm md:table">
          <thead className="hidden border-y border-rule bg-sunken text-xs text-muted [&_th]:py-2 [&_th]:font-medium md:table-header-group">
            <tr>
              <th className="px-5 py-2.5">Control</th>
              <th className="px-4 py-2.5">What it asks for</th>
              <th className="px-4 py-2.5">Result</th>
              <th className="px-4 py-2.5 text-right">Findings</th>
            </tr>
          </thead>
          <tbody className="block divide-y divide-rule border-t border-rule md:table-row-group md:border-t-0">
            {controls.map((control) => {
              const key = `${control.framework}:${control.controlId}`;
              const open = openId === key;
              return (
                <Fragment key={key}>
                  <tr className="block px-5 py-3 md:table-row md:p-0">
                    <td className="block md:table-cell md:px-5 md:py-3 md:align-top">
                      <span className="block whitespace-nowrap font-semibold text-ink">{control.controlId}</span>
                      <span className="block text-xs text-muted">{control.section}</span>
                    </td>
                    <td className="mt-1 block md:mt-0 md:table-cell md:px-4 md:py-3 md:align-top">
                      <span className="block font-medium text-ink">{control.title}</span>
                      <span className="block text-xs text-muted">{control.obligation}</span>
                    </td>
                    <td className="mt-2 inline-block md:mt-0 md:table-cell md:px-4 md:py-3 md:align-top">
                      <Mark colour={assuranceMark(control.status)}>{assuranceLabel(control.status)}</Mark>
                    </td>
                    <td className="ml-3 inline-block md:ml-0 md:table-cell md:px-4 md:py-3 md:text-right md:align-top">
                      {control.findingCount > 0 ? (
                        <button
                          type="button"
                          aria-expanded={open}
                          aria-label={open ? `Hide findings for ${control.controlId}` : `Show ${control.findingCount} findings for ${control.controlId}`}
                          onClick={() => setOpenId(open ? null : key)}
                          className="whitespace-nowrap font-medium text-accent hover:underline"
                        >
                          {open ? "Hide" : `Show ${control.findingCount}`}
                        </button>
                      ) : (
                        <span className="text-muted">None</span>
                      )}
                    </td>
                  </tr>
                  {open && (
                    <tr className="block bg-paper md:table-row">
                      <td colSpan={4} className="block p-5 md:table-cell">
                        <ControlEvidence controlId={control.controlId} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

function ControlEvidence({ controlId }: { controlId: string }) {
  const [evidence, setEvidence] = useState<ComplianceControlDrilldownResponse | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    riffleApi
      .getComplianceControlDrilldown(controlId)
      .then((loaded) => current && setEvidence(loaded))
      .catch((err: unknown) => current && setProblem(err instanceof Error ? err.message : "The findings could not be loaded."));
    return () => {
      current = false;
    };
  }, [controlId]);

  if (problem) {
    return (
      <p role="alert" className="text-sm text-danger">
        {problem}
      </p>
    );
  }
  if (!evidence) {
    return (
      <p role="status" className="text-sm text-muted">
        Loading
      </p>
    );
  }

  const shown = evidence.findings.slice(0, 20);
  const total = evidence.openFindingCount + evidence.remediatedFindingCount + evidence.acceptedOrSuppressedCount;
  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-2">
        {evidence.openFindingCount.toLocaleString("en-AU")} open, {evidence.remediatedFindingCount.toLocaleString("en-AU")} remediated, and {evidence.acceptedOrSuppressedCount.toLocaleString("en-AU")} accepted or marked as a
        false positive.
      </p>
      <ul className="divide-y divide-rule rounded-lg border border-rule bg-surface">
        {shown.map((item) => (
          <li key={item.findingId} className="flex flex-wrap items-start justify-between gap-2 px-4 py-2.5 text-xs">
            <div className="min-w-0">
              <span className="block text-sm font-medium text-ink [overflow-wrap:anywhere]">{item.assetName}</span>
              <span className="block text-muted [overflow-wrap:anywhere]">
                {connectorLabel(item.connectorType)}, {item.repositoryName}
              </span>
              <span className="block text-muted">{item.dataClasses.map(dataClassLabel).join(", ")}</span>
            </div>
            <span className="flex items-center gap-2 text-ink-2">
              <SeverityTag severity={item.severity} />
              {findingStatusLabel(item.status)}
            </span>
          </li>
        ))}
      </ul>
      {total > shown.length && (
        <p className="text-xs text-muted">And {(total - shown.length).toLocaleString("en-AU")} more in the findings queue.</p>
      )}
      {evidence.priorityRemediationCommands.length > 0 && (
        <div className="space-y-2">
          <h4 className="text-sm font-semibold text-ink">How to fix them</h4>
          <div className="grid gap-2 lg:grid-cols-2">
            {evidence.priorityRemediationCommands.slice(0, 6).map((command, index) => (
              <RemediationStep key={index} step={command} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
