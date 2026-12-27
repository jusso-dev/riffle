import { useState } from "react";
import { buildFilteredReportUrl, buildWorkspaceExportUrl, connectorLabel } from "../formatting";
import type { ConnectorType, Severity } from "../types";
import { SELECT, Section } from "./ui";

type Format = Parameters<typeof buildFilteredReportUrl>[0];

/** What each file is, and who it is for. Those with a format can be limited to one connector or severity. */
const EXPORTS: Array<{ name: string; use: string; kind: string; format?: Format }> = [
  { name: "Executive report", use: "For executives and assessors. Opens in the browser and prints.", kind: "HTML", format: "html" },
  { name: "Findings", use: "Every finding with its status, owner and controls.", kind: "CSV", format: "csv" },
  { name: "Fix list", use: "What to do, in order, for the people who will do it.", kind: "Markdown", format: "remediation-md" },
  { name: "Asset register", use: "Every item, its marking, its location and its risk.", kind: "CSV", format: "inventory-csv" },
  { name: "Evidence", use: "Signed results, which show if anyone changes them.", kind: "JSON", format: "json" },
  { name: "Code scanning results", use: "For GitHub, Azure DevOps and other build tools.", kind: "SARIF", format: "sarif" },
  { name: "Security events", use: "One line for each finding, for a SIEM.", kind: "NDJSON", format: "ndjson" },
];

const WHOLE: Array<{ name: string; use: string; kind: string; format?: Format }> = [
  { name: "Assessor pack", use: "Every report in one signed file.", kind: "ZIP" },
  { name: "Board brief", use: "One page in plain language.", kind: "Markdown", format: "board-brief-md" },
  { name: "Controls", use: "Each obligation with its result.", kind: "CSV", format: "compliance-csv" },
  { name: "Breach assessment", use: "The assessment on this page.", kind: "JSON", format: "ndb-json" },
];

export function ReportExports({ workspaceId, connectors }: { workspaceId: string; connectors: ConnectorType[] }) {
  const [connector, setConnector] = useState("all");
  const [severity, setSeverity] = useState<"all" | Severity>("all");
  const limited = connector !== "all" || severity !== "all";

  return (
    <Section
      title="Reports and exports"
      info="Made on this server. Secrets and personal identifiers are masked."
      actions={
        <>
          <select value={connector} onChange={(event) => setConnector(event.target.value)} aria-label="Connector to include" className={SELECT}>
            <option value="all">All connectors</option>
            {connectors.map((type) => (
              <option key={type} value={type}>
                {connectorLabel(type)}
              </option>
            ))}
          </select>
          <select value={severity} onChange={(event) => setSeverity(event.target.value as "all" | Severity)} aria-label="Severity to include" className={SELECT}>
            <option value="all">All severities</option>
            <option value="critical">Critical only</option>
            <option value="high">High only</option>
            <option value="medium">Medium only</option>
            <option value="low">Low only</option>
          </select>
        </>
      }
    >
      <ul className="grid grid-cols-1 gap-px bg-rule lg:grid-cols-2">
        {EXPORTS.map((item) => (
          <Export key={item.name} {...item} href={buildFilteredReportUrl(item.format!, workspaceId, { connectorType: connector, severity, inline: item.format === "html" })} opens={item.format === "html"} />
        ))}
        {WHOLE.map((item) => (
          <Export
            key={item.name}
            {...item}
            note={limited ? "whole workspace" : undefined}
            href={item.format ? buildFilteredReportUrl(item.format, workspaceId) : buildWorkspaceExportUrl("/api/v1/alignr/assessor-pack", workspaceId)}
          />
        ))}
        <li className="hidden bg-surface lg:block" aria-hidden="true" />
      </ul>
    </Section>
  );
}

function Export({ name, use, kind, href, note, opens }: { name: string; use: string; kind: string; href: string; note?: string; opens?: boolean }) {
  return (
    <li className="bg-surface">
      <a
        href={href}
        title={use}
        {...(opens && { target: "_blank", rel: "noreferrer" })}
        className="flex h-full items-center gap-3 px-5 py-2.5 text-sm transition-colors duration-150 hover:bg-sunken focus-visible:-outline-offset-2"
      >
        <span className="font-medium text-accent">{name}</span>
        {note && <span className="text-xs text-muted">{note}</span>}
        <span className="ml-auto text-muted">{kind}</span>
      </a>
    </li>
  );
}
