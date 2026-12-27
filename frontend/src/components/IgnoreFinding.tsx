import { useState } from "react";
import { riffleApi } from "../api";
import { dataClassLabel, dayFromNow, endOfDay } from "../formatting";
import type { FindingRecord } from "../types";
import { SECONDARY_BUTTON } from "./ui";

const FIELD = "h-9 w-full rounded-md border border-rule-strong bg-surface px-2.5 text-sm text-ink";

/** Adds a rule that hides one approved item until a date. */
export function IgnoreFinding({ finding, onIgnored }: { finding: FindingRecord; onIgnored: () => Promise<unknown> }) {
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(() => dayFromNow(90));
  const [data, setData] = useState("");
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const add = async () => {
    setSaving(true);
    setMessage(null);
    try {
      await riffleApi.suppressFinding(finding.id, { reason: reason.trim(), expiresAt: endOfDay(until), ruleId: data || null });
      setReason("");
      setMessage({ ok: true, text: "Rule added. It is listed in Policy and audit." });
      await onIgnored();
    } catch (err) {
      setMessage({ ok: false, text: err instanceof Error && err.message ? err.message : "The rule was not added." });
    } finally {
      setSaving(false);
    }
  };

  return (
    <details className="text-xs text-ink-2">
      <summary className="cursor-pointer font-medium text-accent">Stop reporting this item</summary>
      <form
        className="mt-2 grid gap-3 rounded-lg border border-rule bg-sunken p-3 font-medium sm:grid-cols-2"
        onSubmit={(event) => {
          event.preventDefault();
          void add();
        }}
      >
        <p className="font-normal [overflow-wrap:anywhere] sm:col-span-2">
          For data you have approved, such as made-up training records. It hides {finding.assetPath} in {finding.repositoryName} until the date below. Copies elsewhere are still reported.
        </p>
        <label className="space-y-1">
          <span>Reason</span>
          <input type="text" required value={reason} onChange={(event) => setReason(event.target.value)} className={FIELD} />
        </label>
        <label className="space-y-1">
          <span>Until</span>
          <input type="date" required min={dayFromNow(0)} value={until} onChange={(event) => setUntil(event.target.value)} className={FIELD} />
        </label>
        <label className="space-y-1">
          <span>Data to ignore</span>
          <select value={data} onChange={(event) => setData(event.target.value)} className={FIELD}>
            <option value="">All data</option>
            {finding.dataClasses.map((id) => (
              <option key={id} value={id}>
                Only {dataClassLabel(id)}
              </option>
            ))}
          </select>
        </label>
        <div className="flex items-end">
          <button type="submit" disabled={saving || !reason.trim() || !until} className={SECONDARY_BUTTON}>
            {saving ? "Saving" : "Stop reporting"}
          </button>
        </div>
        <p role={message?.ok === false ? "alert" : "status"} className={`sm:col-span-2 ${message?.ok === false ? "text-danger" : "text-ok"}`}>
          {message?.text}
        </p>
      </form>
    </details>
  );
}
