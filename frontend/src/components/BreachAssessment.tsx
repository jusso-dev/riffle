import { count, checklistStatusMark, checklistStatusLabel, ndbRiskTierLabel, ndbRiskTierMark } from "../formatting";
import type { NdbTriageReport } from "../types";
import { Info, Mark, Section } from "./ui";

/** What the findings mean under the Notifiable Data Breaches scheme. */
export function BreachAssessment({ report }: { report: NdbTriageReport }) {
  return (
    <Section title="Could this be a notifiable data breach?">
      <div className="border-b border-rule px-5 py-4">
        <p className="flex items-start gap-2 text-base font-semibold text-ink">
          <span className={`mt-2 size-2 shrink-0 rounded-[1px] ${ndbRiskTierMark(report.riskTier)}`} aria-hidden="true" />
          {ndbRiskTierLabel(report.riskTier)}
        </p>
        <p className="mt-1 text-sm text-ink">{report.assessmentSummary}</p>
      </div>
      <dl className="grid grid-cols-1 divide-y divide-rule border-b border-rule sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <Figure label="Items with exposed personal information" value={report.exposedPersonalInfoAssets} />
        <Figure
          label="Records, estimated"
          value={report.estimatedAffectedRecords}
          info="Counts the most frequent identifier in each file, and identical copies once."
        />
        <Figure label="Days to finish an assessment" value={report.statutoryAssessmentWindowDays} note="Privacy Act s.26WH" />
      </dl>
      <div className="grid grid-cols-1 gap-6 p-5 lg:grid-cols-2">
        <div>
          <h3 className="text-sm font-semibold text-ink">What is exposed</h3>
          {report.exposedIdentifiers.length === 0 ? (
            <p className="mt-2 text-sm text-muted">
              {report.scanId ? "No personal identifiers were found in an exposed item." : "Nothing has been scanned yet."}
            </p>
          ) : (
            <ul className="mt-2 divide-y divide-rule">
              {report.exposedIdentifiers.map((identifier) => (
                <li key={identifier.ruleId} className="py-2.5 text-sm">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                    <span className="font-medium text-ink">{identifier.category}</span>
                    <span className="text-xs text-muted">
                      {count(identifier.totalMatchHits, "match")} in {count(identifier.exposedAssetCount, "item")}
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-muted">{identifier.seriousHarmRationale}</p>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h3 className="text-sm font-semibold text-ink">What to do</h3>
          <ol className="mt-2 divide-y divide-rule">
            {report.statutoryChecklist.map((step) => (
              <li key={step.stepId} className="flex items-start justify-between gap-3 py-2.5 text-sm">
                <div>
                  <span className="font-medium text-ink">{step.statutoryReference}</span>
                  <p className="mt-0.5 text-xs text-muted">{step.action}</p>
                </div>
                <Mark colour={checklistStatusMark(step.status)}>{checklistStatusLabel(step.status)}</Mark>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Section>
  );
}

function Figure({ label, value, note, info }: { label: string; value: number; note?: string; info?: string }) {
  return (
    <div className="px-5 py-4">
      <dt className="flex items-center gap-1 text-sm text-muted">
        {label}
        {info && <Info about={label}>{info}</Info>}
      </dt>
      <dd className="mt-0.5 text-xl font-semibold text-ink tabular-nums">{value.toLocaleString("en-AU")}</dd>
      {note && <dd className="mt-0.5 text-xs text-muted">{note}</dd>}
    </div>
  );
}
