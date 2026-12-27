import { useState } from "react";
import { dayFromNow, dayOf, endOfDay, findingStatusLabel } from "../formatting";
import type { FindingRecord, FindingStatus } from "../types";
import { PRIMARY_BUTTON } from "./ui";

/** The statuses a person can choose. "Ignored" is set by Riffle when the policy hides a finding. */
export const CHOSEN_STATUSES: FindingStatus[] = ["open", "in_review", "accepted_risk", "remediated", "false_positive"];

export interface FindingPatch {
  status?: FindingStatus;
  assignee?: string;
  notes?: string;
  acceptedUntil?: string;
}

interface FindingUpdateProps {
  finding: FindingRecord;
  onSave: (patch: FindingPatch) => Promise<void>;
}

const FIELD = "w-full rounded-md border border-rule-strong bg-surface px-2.5 text-sm text-ink";

/** Only what was edited is sent, so two people can change different parts of a finding. */
export function FindingUpdate({ finding, onSave }: FindingUpdateProps) {
  const [edits, setEdits] = useState<FindingPatch & { reason?: string }>({});
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const edit = (change: typeof edits) => {
    setEdits((current) => ({ ...current, ...change }));
    setSaved(false);
    setProblem(null);
  };

  const status = edits.status ?? finding.status;
  const accepting = status === "accepted_risk";
  const newlyAccepted = accepting && finding.status !== "accepted_risk";
  const until = edits.acceptedUntil ?? (newlyAccepted ? dayFromNow(90) : dayOf(finding.acceptedUntil));

  const save = async () => {
    const reason = edits.reason?.trim();
    if (accepting && (!until || (newlyAccepted && !reason))) {
      setProblem("To accept this risk, give a reason and the date to look at it again.");
      return;
    }
    const { reason: _, acceptedUntil, ...patch }: typeof edits = edits;
    if (newlyAccepted && reason) patch.notes = [edits.notes ?? finding.notes, reason].filter(Boolean).join("\n");
    setSaving(true);
    try {
      await onSave({ ...patch, ...(accepting && (newlyAccepted || acceptedUntil) && { acceptedUntil: endOfDay(until) }) });
      setEdits({});
      setSaved(true);
    } catch (err) {
      setProblem(err instanceof Error && err.message ? err.message : "The change was not saved.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <form
      className="space-y-3 border-t border-rule pt-4 text-xs font-medium text-ink-2"
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
    >
      <h4 className="text-sm font-semibold text-ink">Update this finding</h4>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="space-y-1">
          <span>Status</span>
          <select value={status} onChange={(event) => edit({ status: event.target.value as FindingStatus })} className={`${FIELD} h-9`}>
            {status === "ignored" && <option value="ignored">{findingStatusLabel("ignored")}</option>}
            {CHOSEN_STATUSES.map((option) => (
              <option key={option} value={option}>
                {findingStatusLabel(option)}
              </option>
            ))}
          </select>
        </label>
        <label className="space-y-1">
          <span>Assigned to</span>
          <input type="text" value={edits.assignee ?? finding.assignee ?? ""} onChange={(event) => edit({ assignee: event.target.value })} className={`${FIELD} h-9`} />
        </label>
      </div>
      {accepting && (
        <div className="grid gap-3 rounded-md border border-warn-rule bg-warn-soft p-3 sm:grid-cols-2">
          {newlyAccepted && (
            <label className="space-y-1">
              <span>Reason for accepting</span>
              <input type="text" value={edits.reason ?? ""} onChange={(event) => edit({ reason: event.target.value })} className={`${FIELD} h-9`} />
            </label>
          )}
          <label className="space-y-1">
            <span>Accept until</span>
            <input type="date" min={dayFromNow(0)} value={until} onChange={(event) => edit({ acceptedUntil: event.target.value })} className={`${FIELD} h-9`} />
          </label>
          <p className="font-normal text-warn sm:col-span-2">It reopens at the first scan after this date, or sooner if more people can reach the item.</p>
        </div>
      )}
      <label className="block space-y-1">
        <span>Notes</span>
        <textarea rows={3} value={edits.notes ?? finding.notes ?? ""} onChange={(event) => edit({ notes: event.target.value })} className={`${FIELD} py-2`} />
      </label>
      <div className="flex items-center justify-between gap-3">
        <p role={problem ? "alert" : "status"} className={problem ? "text-danger" : "text-ok"}>
          {problem ?? (saved ? "Saved" : "")}
        </p>
        <button type="submit" disabled={saving || Object.keys(edits).length === 0} className={PRIMARY_BUTTON}>
          {saving ? "Saving" : "Save changes"}
        </button>
      </div>
    </form>
  );
}
