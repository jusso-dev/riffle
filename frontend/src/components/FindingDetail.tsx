import { useEffect, useRef, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { riffleApi } from "../api";
import {
  auditActionLabel,
  connectorLabel,
  count,
  exposureLabel,
  exposureMark,
  findingStatusLabel,
  formatDay,
  formatShortDate,
  principalTypeLabel,
  sentence,
  shadowSignalLabel,
  shortTitle,
  statusClasses,
  viaLabel,
} from "../formatting";
import type { ExposureType, FindingHistoryResponse, FindingRecord, RemediationPlaybook } from "../types";
import { CopyTicket } from "./CopyTicket";
import { FindingUpdate, type FindingPatch } from "./FindingUpdate";
import { FoundIn } from "./FoundIn";
import { IgnoreFinding } from "./IgnoreFinding";
import { MaskedValues } from "./MaskedValues";
import { RemediationStep } from "./RemediationStep";
import { Kinds, Scroller, SeverityTag, Tag } from "./ui";

interface FindingDetailProps {
  finding: FindingRecord;
  /** Set when the last scan could not confirm the item, with the reason. */
  unconfirmed: string | null;
  canEdit: boolean;
  onTriage: (id: string, patch: FindingPatch) => Promise<void>;
  onRefresh: () => Promise<unknown>;
  onClose: () => void;
}

/** Everything about one finding. Mount it with the finding's id as its key. */
export function FindingDetail({ finding, unconfirmed, canEdit, onTriage, onRefresh, onClose }: FindingDetailProps) {
  const [playbook, setPlaybook] = useState<RemediationPlaybook | null>(null);
  const [history, setHistory] = useState<FindingHistoryResponse | null>(null);
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    // On narrow screens the detail opens below the list, so take the reader to it.
    panel.current?.focus();
    let current = true;
    riffleApi.getRemediationPlaybook(finding.id).then((loaded) => current && setPlaybook(loaded), () => undefined);
    return () => {
      current = false;
    };
  }, [finding.id]);

  useEffect(() => {
    let current = true;
    riffleApi.getFindingHistory(finding.id).then((loaded) => current && setHistory(loaded), () => undefined);
    return () => {
      current = false;
    };
  }, [finding]);

  const facts: Array<[string, ReactNode]> = [
    ["Where", `${connectorLabel(finding.connectorType)}, ${finding.repositoryName}, ${finding.assetPath}`],
    ["Exposure", finding.exposures.length > 0 ? <Exposures types={finding.exposures} /> : "None found"],
    ["Data", <Kinds marking={finding.pspfLevel} ids={finding.dataClasses} counts={finding.dataCounts} />],
  ];

  if (finding.foundIn?.length === 1) facts.push(["Where in the file", finding.foundIn[0]!.name]);
  if (finding.shadowSignals.length > 0) facts.push(["Shadow data", sentence(finding.shadowSignals.map(shadowSignalLabel))]);
  if (unconfirmed) facts.push(["Last scan", <b className="text-warn">{unconfirmed}</b>]);
  facts.push(["First seen", formatDay(finding.firstSeenAt)]);
  if (!canEdit) {
    if (finding.acceptedUntil) facts.push(["Accepted until", formatDay(finding.acceptedUntil)]);
    facts.push(["Assigned to", finding.assignee ?? "Nobody"]);
    if (finding.notes) facts.push(["Notes", <span className="whitespace-pre-line">{finding.notes}</span>]);
  }

  return (
    <div
      ref={panel}
      tabIndex={-1}
      role="region"
      aria-label="Finding details"
      className="scroll-mt-20 rounded-xl border border-rule bg-surface p-5 outline-none xl:sticky xl:top-20 xl:col-span-5 xl:max-h-[calc(100vh-6rem)] xl:self-start xl:overflow-y-auto"
    >
      <div className="flex items-start justify-between gap-2 border-b border-rule pb-3">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
            <SeverityTag severity={finding.severity} />
            <span className="text-muted">Risk {finding.riskScore}</span>
            {statusClasses(finding.status) && <Tag className={statusClasses(finding.status)!}>{findingStatusLabel(finding.status)}</Tag>}
          </p>
          <h3 className="mt-1.5 text-base font-semibold leading-snug text-ink">{shortTitle(finding)}</h3>
          <p className="text-sm text-ink-2 [overflow-wrap:anywhere]">{finding.assetName}</p>
        </div>
        <button type="button" onClick={onClose} className="rounded p-1 text-muted hover:bg-sunken" aria-label="Close details">
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="mt-4 space-y-5 text-sm">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 text-sm text-ink">
          {facts.map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-muted">{label}</dt>
              <dd className="[overflow-wrap:anywhere]">{value}</dd>
            </div>
          ))}
        </dl>

        {canEdit && (
          <>
            <FindingUpdate finding={finding} onSave={(patch) => onTriage(finding.id, patch)} />
            {finding.status !== "ignored" && <IgnoreFinding finding={finding} onIgnored={onRefresh} />}
          </>
        )}

        {finding.foundIn && finding.foundIn.length > 1 && (
          <Part title="Where in the file">
            <FoundIn parts={finding.foundIn} total={finding.foundInCount ?? finding.foundIn.length} />
          </Part>
        )}

        {finding.reachablePrincipals.length > 0 && (
          <Part title="Who can reach it">
            <ul className="divide-y divide-rule border-y border-rule">
              {finding.reachablePrincipals.slice(0, 6).map((who) => (
                <li key={who.principalId} className="py-2 text-sm [overflow-wrap:anywhere]">
                  <span className="font-medium text-ink">{who.displayName}</span>{" "}
                  <span className="text-muted">({principalTypeLabel(who.type)})</span>
                  <span className="block text-xs text-muted">{viaLabel(who.viaPath, who.displayName)}</span>
                </li>
              ))}
            </ul>
            {finding.reachablePrincipals.length > 6 && (
              <p className="mt-1.5 text-xs text-muted">And {finding.reachablePrincipals.length - 6} more. Who can reach it lists them all.</p>
            )}
          </Part>
        )}

        {playbook && playbook.commands.length > 0 && (
          <Part title="How to fix it" aside={<CopyTicket findingId={finding.id} />}>
            <div className="divide-y divide-rule border-y border-rule">
              {playbook.commands.map((step, index) => (
                <RemediationStep key={index} step={step} />
              ))}
            </div>
          </Part>
        )}

        {finding.maskedSamples.length > 0 && (
          <Part title="Examples, with most characters hidden">
            <MaskedValues values={finding.maskedSamples} counts={finding.dataCounts} />
          </Part>
        )}

        {finding.complianceControls.length > 0 && (
          <Part title="Related controls">
            <ul className="space-y-1 text-xs text-ink-2">
              {finding.complianceControls.map((control) => (
                <li key={`${control.framework}:${control.controlId}`}>
                  <b className="font-semibold text-ink">{control.controlId}</b> {control.title}
                </li>
              ))}
            </ul>
          </Part>
        )}

        {history && history.events.length > 0 && (
          <Part title={`History, ${count(history.totalEvents, "change")}`}>
            <Scroller label="History of this finding" className="max-h-60 overflow-y-auto border-y border-rule text-xs">
              <ul className="divide-y divide-rule">
                {history.events.map((event) => (
                  <li key={event.id} className="py-2">
                    <span className="block text-ink [overflow-wrap:anywhere]">{event.summary}</span>
                    <span className="text-muted">
                      {auditActionLabel(event.action)} by {event.actor}, {formatShortDate(event.timestamp)}
                    </span>
                  </li>
                ))}
              </ul>
            </Scroller>
          </Part>
        )}
      </div>
    </div>
  );
}

/** Red is anyone and orange is outsiders, as on the map. The words say which. */
function Exposures({ types }: { types: ExposureType[] }) {
  return (
    <ul>
      {types.map((type) => (
        <li key={type} className="flex items-start gap-1.5">
          <span className={`mt-1.5 size-2 shrink-0 rounded-[1px] ${exposureMark(type)}`} aria-hidden="true" />
          {exposureLabel(type)}
        </li>
      ))}
    </ul>
  );
}

function Part({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section aria-label={title}>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-sm font-semibold text-ink">{title}</h4>
        {aside}
      </div>
      {children}
    </section>
  );
}
