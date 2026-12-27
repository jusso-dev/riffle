import { useEffect, useMemo, useState } from "react";
import { riffleApi } from "../api";
import { buildWorkspaceExportUrl } from "../formatting";
import type {
  ComplianceSummary,
  ConnectorType,
  DataResidencyAuditResponse,
  DataSourceConfig,
  IrapReadinessReport,
  LabellingAuditResponse,
  NdbTriageReport,
} from "../types";
import { BreachAssessment } from "./BreachAssessment";
import { IrapReadiness, LabellingAudit, ResidencyAudit } from "./ComplianceAudits";
import { ControlMatrix } from "./ControlMatrix";
import { PackVerifier } from "./PackVerifier";
import { ReportExports } from "./ReportExports";
import { Command, Notice, Section } from "./ui";

interface ComplianceViewProps {
  compliance: ComplianceSummary;
  ndbTriage: NdbTriageReport;
  sources: DataSourceConfig[];
  workspaceId: string;
}

interface Audits {
  labelling: LabellingAuditResponse;
  residency: DataResidencyAuditResponse;
  irap: IrapReadinessReport;
}

const AUTOMATION = [
  ["/api/v1/metrics", "Prometheus metrics"],
  ["/api/v1/alignr/snapshot", "Snapshot for a compliance platform"],
  ["/api/v1/openapi.json", "OpenAPI description"],
] as const;

export function ComplianceView({ compliance, ndbTriage, sources, workspaceId }: ComplianceViewProps) {
  const [audits, setAudits] = useState<Audits | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const connectors = useMemo(() => [...new Set(sources.map((source): ConnectorType => source.connectorType))].sort(), [sources]);

  useEffect(() => {
    let current = true;
    setProblem(null);
    Promise.all([riffleApi.getLabellingAudit(), riffleApi.getDataResidencyAudit(), riffleApi.getIrapReadiness()])
      .then(([labelling, residency, irap]) => current && setAudits({ labelling, residency, irap }))
      .catch((err: unknown) => {
        if (!current) return;
        setAudits(null);
        setProblem(err instanceof Error ? err.message : "The request failed.");
      });
    return () => {
      current = false;
    };
  }, [workspaceId, compliance]);

  return (
    <div className="space-y-6">
      {compliance.limitation && (
        <Notice tone="warning">
          <strong>Read this first.</strong> {compliance.limitation}{" "}
          <a href="#/sources" className="font-medium underline">
            Go to sources
          </a>
        </Notice>
      )}
      <BreachAssessment report={ndbTriage} />
      <ReportExports workspaceId={workspaceId} connectors={connectors} />
      <ControlMatrix compliance={compliance} />
      {problem && <Notice tone="error">The location, labelling and IRAP checks could not be loaded. {problem}</Notice>}
      {audits && (
        <>
          <ResidencyAudit audit={audits.residency} workspaceId={workspaceId} />
          <LabellingAudit audit={audits.labelling} workspaceId={workspaceId} />
          <IrapReadiness report={audits.irap} workspaceId={workspaceId} />
        </>
      )}
      <PackVerifier />
      <Section
        title="Automate it"
        info="The same program runs these checks from a pipeline or an offline machine. A failed check exits with code 3."
        actions={AUTOMATION.map(([path, label]) => (
          <a
            key={path}
            href={buildWorkspaceExportUrl(path, workspaceId)}
            target="_blank"
            rel="noreferrer"
            className="text-sm font-medium text-accent hover:underline"
          >
            {label}
          </a>
        ))}
      >
        <div className="grid gap-3 p-5 lg:grid-cols-3">
          <Command label="Fail a build on high findings" command="./Riffle.Server scan --path ./repo --format sarif --fail-on high --out riffle.sarif" />
          <Command label="Check an assessor pack" command={`./Riffle.Server pack-verify --zip ./riffle-assessor-pack-${workspaceId}.zip`} />
          <Command label="Check the audit log" command={`./Riffle.Server audit-verify --db ./data/riffle.db --workspace ${workspaceId}`} />
        </div>
      </Section>
    </div>
  );
}
