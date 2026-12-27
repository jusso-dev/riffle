import { Download } from "lucide-react";
import { count, assuranceMark, assuranceLabel, buildFilteredReportUrl, connectorLabel, labelAlignmentText, placeLabel } from "../formatting";
import type { DataResidencyAuditResponse, IrapReadinessReport, LabellingAuditResponse } from "../types";
import { Command, Mark, SECONDARY_BUTTON, Section } from "./ui";

const SHOWN = 10;

function CsvLink({ href, label }: { href: string; label: string }) {
  return (
    <a href={href} aria-label={`Download full list. ${label}`} className={SECONDARY_BUTTON}>
      Download full list
    </a>
  );
}

export function ResidencyAudit({ audit, workspaceId }: { audit: DataResidencyAuditResponse; workspaceId: string }) {
  const known = audit.sensitiveAssets > 0;
  return (
    <Section
      title="Where sensitive data is held"
      description={
        known ? (
          <>
            Of {count(audit.sensitiveAssets, "sensitive item")}: {audit.sovereignSensitiveAssets.toLocaleString("en-AU")} confirmed in Australia, {audit.offshoreSensitiveAssets.toLocaleString("en-AU")}{" "}
            overseas, and {audit.unknownLocationSensitiveAssets.toLocaleString("en-AU")} in a place Riffle could not confirm.
            {audit.unknownLocationSensitiveAssets > 0 && (
              <>
                {" "}
                <a href="#/sources" className="font-medium text-accent underline">
                  Say where each source is hosted
                </a>{" "}
                to settle those.
              </>
            )}
          </>
        ) : (
          "No sensitive item has been found, so there is nothing to locate."
        )
      }
      actions={
        <>
          <span className="text-sm">
            <Mark colour={assuranceMark(audit.complianceStatus)}>{assuranceLabel(audit.complianceStatus)}</Mark>
          </span>
          <CsvLink href={buildFilteredReportUrl("residency-csv", workspaceId)} label="Every sensitive item held overseas, as CSV" />
        </>
      }
    >
      {audit.regions.length > 0 && (
        <ul className="divide-y divide-rule text-sm">
          {audit.regions.map((region) => (
            <li key={region.region} className="flex flex-wrap items-center justify-between gap-x-4 px-5 py-2">
              <Mark colour={region.isSovereignAllowed ? "bg-ok-solid" : region.region === "unknown" ? "bg-idle" : "bg-danger-solid"}>
                {placeLabel(region.region)}
              </Mark>
              <span className="text-ink-2">{count(region.sensitiveAssets, "sensitive item")}</span>
            </li>
          ))}
        </ul>
      )}
      {audit.offshoreAssets.length > 0 && (
        <ul className="divide-y divide-rule border-t border-rule">
          {audit.offshoreAssets.slice(0, SHOWN).map((item) => (
            <li key={item.assetId} className="px-5 py-3 text-sm">
              <span className="block font-medium text-ink [overflow-wrap:anywhere]">{item.assetName}</span>
              <span className="block text-xs text-muted [overflow-wrap:anywhere]">
                {connectorLabel(item.connectorType)}, {item.repositoryName}, in <strong className="text-danger">{placeLabel(item.region)}</strong>
              </span>
              <span className="mt-1 block text-xs text-ink-2">{item.migrationGuidance}</span>
            </li>
          ))}
        </ul>
      )}
      <More total={audit.offshoreSensitiveAssets} />
    </Section>
  );
}

export function LabellingAudit({ audit, workspaceId }: { audit: LabellingAuditResponse; workspaceId: string }) {
  const checked = audit.totalAssets - audit.notInspectedCount;
  return (
    <Section
      title="Whether labels match the content"
      description={
        checked === 0
          ? "No item has been read, so labels have not been checked."
          : `Of ${count(checked, "item")} read: ${audit.unlabelledCount.toLocaleString("en-AU")} with no label but needing one, and ${audit.underLabelledCount.toLocaleString("en-AU")} with a label that is too low.${
              audit.notInspectedCount > 0 ? ` ${audit.notInspectedCount.toLocaleString("en-AU")} more could not be read.` : ""
            }`
      }
      actions={
        <>
          <span className="text-sm font-medium text-ink">{checked === 0 ? "Not assessed" : `${audit.alignmentText} match`}</span>
          <CsvLink href={buildFilteredReportUrl("labelling-csv", workspaceId)} label="Every item that needs a label, as CSV" />
        </>
      }
    >
      {audit.mismatchedAssets.length > 0 && (
        <ul className="divide-y divide-rule">
          {audit.mismatchedAssets.slice(0, SHOWN).map((item) => (
            <li key={item.assetId} className="px-5 py-3 text-sm">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <span className="block font-medium text-ink [overflow-wrap:anywhere]">{item.assetName}</span>
                  <span className="block text-xs text-muted [overflow-wrap:anywhere]">{item.repositoryName}</span>
                </div>
                <div className="text-xs sm:text-right">
                  <span className="block font-semibold text-ink">{item.recommendedPurviewLabel}</span>
                  <span className="block text-muted">
                    {item.currentDeclaredLabel ? `Now ${item.currentDeclaredLabel}. ` : ""}
                    {labelAlignmentText(item.alignmentStatus)}
                  </span>
                </div>
              </div>
              <details className="mt-1">
                <summary className="cursor-pointer text-xs font-medium text-accent">How to label it</summary>
                <div className="mt-2">
                  <Command label="Review, then run it yourself" command={item.remediationCommand} />
                </div>
              </details>
            </li>
          ))}
        </ul>
      )}
      <More total={audit.actionRequiredCount} />
    </Section>
  );
}

const CHECK_RESULT: Record<string, [label: string, mark: string]> = {
  pass: ["Passed", "bg-ok-solid"],
  warning: ["To check", "bg-warn-solid"],
  fail: ["Failed", "bg-danger-solid"],
};

export function IrapReadiness({ report, workspaceId }: { report: IrapReadinessReport; workspaceId: string }) {
  const notAssessed = report.readinessBand === "not-assessed";
  return (
    <Section
      title="Preparing for an IRAP assessment"
      info="These help you prepare. Only an IRAP assessor can assess a system."
      actions={
        <>
          <span className="text-sm font-medium text-ink">{notAssessed ? "Not assessed" : `${report.overallScore} of 100`}</span>
          <a href={buildFilteredReportUrl("irap-json", workspaceId)} className={SECONDARY_BUTTON}>
            Download JSON
          </a>
        </>
      }
    >
      <ul className="grid gap-x-6 px-5 md:grid-cols-2">
        {report.checks.map((check) => {
          const [label, mark] = CHECK_RESULT[check.status] ?? [check.status, "bg-idle"];
          return (
            <li key={check.checkId} className="border-b border-rule py-3 text-sm last:border-b-0 md:[&:nth-child(odd):nth-last-child(2)]:border-b-0">
              <div className="flex items-start justify-between gap-3">
                <span className="font-medium text-ink">{check.title}</span>
                <Mark colour={mark}>{label}</Mark>
              </div>
              <p className="mt-0.5 text-sm text-muted [overflow-wrap:anywhere]" title={check.controlReference}>
                {check.evidence}
              </p>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

function More({ total }: { total: number }) {
  if (total <= SHOWN) return null;
  return <p className="border-t border-rule px-5 py-3 text-xs text-muted">And {(total - SHOWN).toLocaleString("en-AU")} more in the full list.</p>;
}
