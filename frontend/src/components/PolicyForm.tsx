import { createContext, useContext, useEffect, useId, useMemo, useRef, useState, type FormEvent, type InputHTMLAttributes, type Ref, type ReactNode, type RefObject, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { Trash2 } from "lucide-react";
import { riffleApi } from "../api";
import { DATA_CLASS_IDS, FRAMEWORK_IDS, count, dataClassLabel, dayFromNow, endOfDay, formatDay, formatShortDate, frameworkShortLabel } from "../formatting";
import type {
  ClassifierRuleId,
  CustomClassifierRule,
  PolicyDryRunResult,
  PolicyPresetDefinition,
  PspfLevel,
  ScanSchedule,
  Severity,
  WebhookDispatchResult,
  Weekday,
  WorkspaceScanPolicy,
} from "../types";
import { Info, Notice, PRIMARY_BUTTON, SECONDARY_BUTTON, Section } from "./ui";

const INPUT = "h-9 w-full rounded-md border border-rule-strong bg-surface px-3 text-sm text-ink disabled:bg-sunken";
const LEVELS: PspfLevel[] = ["OFFICIAL", "OFFICIAL: Sensitive", "PROTECTED", "SECRET", "TOP SECRET"];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

/** Changes that have not been saved, kept while another view is open. */
export interface PolicyDraft {
  workspaceId: string;
  baseline: WorkspaceScanPolicy;
  draft: WorkspaceScanPolicy;
}

interface PolicyFormProps {
  policy: WorkspaceScanPolicy;
  workspaceId: string;
  kept: RefObject<PolicyDraft | null>;
  canEdit: boolean;
  /** Rejects when the policy is refused, so the form can say why and keep the changes. */
  onSave: (policy: WorkspaceScanPolicy) => Promise<void>;
  onReload: () => Promise<unknown>;
  onTestWebhook: () => Promise<WebhookDispatchResult>;
}

/** The parts of a policy that a person sets, in one comparable form. */
function editable({ updatedAt: _, ...policy }: WorkspaceScanPolicy): WorkspaceScanPolicy {
  return {
    ...policy,
    retainLastNScans: policy.retainLastNScans ?? 50,
    slaPolicy: policy.slaPolicy ?? { criticalDays: 7, highDays: 30, mediumDays: 90, lowDays: 180 },
    suppressions: policy.suppressions ?? [],
    allowedRegions: policy.allowedRegions ?? null,
    frameworks: policy.frameworks ?? null,
    schedule: policy.schedule ? { ...policy.schedule, days: policy.schedule.days ?? null } : null,
    purviewLabelPspfMap: policy.purviewLabelPspfMap ?? null,
    alertWebhookUrl: policy.alertWebhookUrl ?? null,
    alertSecretEnvVar: policy.alertSecretEnvVar ?? null,
    alertFormat: policy.alertFormat ?? null,
    alertMinSeverity: policy.alertMinSeverity ?? "high",
    alertOnExposureDrift: policy.alertOnExposureDrift ?? true,
  };
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

export function PolicyForm({ policy, workspaceId, kept, canEdit, onSave, onReload, onTestWebhook }: PolicyFormProps) {
  const saved = useMemo(() => editable(policy), [policy]);
  const [restored] = useState(() => (canEdit && kept.current?.workspaceId === workspaceId ? kept.current : null));
  const [baseline, setBaseline] = useState(restored?.baseline ?? saved);
  const [draft, setDraft] = useState(restored?.draft ?? saved);
  const form = useRef<HTMLFormElement>(null);
  const [busy, setBusy] = useState<"save" | "preview" | "preset" | "webhook" | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [preview, setPreview] = useState<PolicyDryRunResult | null>(null);
  const [webhook, setWebhook] = useState<WebhookDispatchResult | null>(null);
  const changed = !same(draft, baseline);
  const replaced = changed && !same(saved, baseline);

  // A refresh brings in the saved policy, but never over changes that are still being made.
  useEffect(() => {
    if (!same(draft, baseline)) return;
    setBaseline(saved);
    setDraft(saved);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [saved]);

  useEffect(() => {
    if (changed) kept.current = { workspaceId, baseline, draft };
    else if (kept.current?.workspaceId === workspaceId) kept.current = null;
  }, [kept, workspaceId, changed, baseline, draft]);

  useEffect(() => {
    if (!changed) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [changed]);

  const set = <K extends keyof WorkspaceScanPolicy>(key: K, value: WorkspaceScanPolicy[K]) => {
    setDraft((current) => ({ ...current, [key]: value }));
    setPreview(null);
  };

  const run = async (kind: NonNullable<typeof busy>, action: () => Promise<void>, fallback: string) => {
    setBusy(kind);
    setProblem(null);
    try {
      await action();
    } catch (err) {
      setProblem(err instanceof Error && err.message ? err.message : fallback);
    } finally {
      setBusy(null);
    }
  };

  const save = (event: FormEvent) => {
    event.preventDefault();
    void run(
      "save",
      async () => {
        await onSave(draft);
        setBaseline(draft);
        setPreview(null);
      },
      "The policy was not saved.",
    );
  };

  const sla = draft.slaPolicy!;
  return (
    <form ref={form} onSubmit={save} className="space-y-6">
      {replaced && (
        <Notice tone="warning">Someone saved a different policy while you were editing. Saving now replaces theirs.</Notice>
      )}
      <fieldset disabled={!canEdit} className="space-y-6">
        <Presets
          busy={busy === "preset"}
          onApply={(preset) =>
            void run(
              "preset",
              async () => {
                const applied = await riffleApi.applyPolicyPreset(preset);
                const next = editable(applied.policy);
                setBaseline(next);
                setDraft(next);
                await onReload();
              },
              "The preset was not applied.",
            )
          }
        />

        <Section title="Obligations that apply to you" info="Only these appear in results and reports. A change applies at once, without a new scan.">
          <CheckList
            options={FRAMEWORK_IDS.map((id) => [id, frameworkShortLabel(id)])}
            chosen={draft.frameworks ?? FRAMEWORK_IDS}
            needsOne
            onChange={(chosen) => set("frameworks", chosen.length === FRAMEWORK_IDS.length ? null : chosen)}
          />
        </Section>

        <Section title="When to scan" info="A scan only reads what has changed since the last one. If Riffle is not running at the time, it scans when it next starts within an hour, and otherwise waits for the next time.">
          <Schedule schedule={draft.schedule ?? null} onChange={(schedule) => set("schedule", schedule)} />
        </Section>

        <Section title="What counts as a finding">
          <div className="grid gap-4 p-5 sm:grid-cols-3">
            <NumberField
              label="Data is old after (days)"
              value={draft.staleThresholdDays}
              min={14}
              max={3650}
              onChange={(value) => set("staleThresholdDays", value)}
            />
            <NumberField
              label="Lowest risk to report (0 to 100)"
              value={draft.minFindingRiskScore}
              min={0}
              max={100}
              onChange={(value) => set("minFindingRiskScore", value)}
            />
            <NumberField
              label="Scans to keep"
              value={draft.retainLastNScans ?? 50}
              min={5}
              max={500}
              onChange={(value) => set("retainLastNScans", value)}
            />
          </div>
          <details className="border-t border-rule">
            <summary className="cursor-pointer px-5 py-3 text-sm font-medium text-accent">
              Kinds of data to look for
              {draft.disabledRuleIds.length > 0 && ` (${draft.disabledRuleIds.length} turned off)`}
            </summary>
            <CheckList
              options={DATA_CLASS_IDS.map((id) => [id, dataClassLabel(id)])}
              chosen={DATA_CLASS_IDS.filter((id) => !draft.disabledRuleIds.includes(id))}
              onChange={(chosen) => set("disabledRuleIds", DATA_CLASS_IDS.filter((id) => !chosen.includes(id)))}
            />
          </details>
        </Section>

        <Section title="Days to fix a finding">
          <div className="grid grid-cols-2 gap-4 p-5 sm:grid-cols-4">
            <NumberField label="Critical" value={sla.criticalDays} min={1} max={365} onChange={(value) => set("slaPolicy", { ...sla, criticalDays: value })} />
            <NumberField label="High" value={sla.highDays} min={1} max={365} onChange={(value) => set("slaPolicy", { ...sla, highDays: value })} />
            <NumberField label="Medium" value={sla.mediumDays} min={1} max={730} onChange={(value) => set("slaPolicy", { ...sla, mediumDays: value })} />
            <NumberField label="Low" value={sla.lowDays} min={1} max={1095} onChange={(value) => set("slaPolicy", { ...sla, lowDays: value })} />
          </div>
        </Section>

        <Section title="Where data may be held">
          <div className="p-5">
            <LinesField
              label="Approved regions, one on each line"
              hint="Leave empty to approve every Australian region. Sensitive data held anywhere else is reported."
              placeholder={"ap-southeast-2\naustraliaeast"}
              value={draft.allowedRegions ?? []}
              onChange={(lines) => set("allowedRegions", lines.length > 0 ? lines : null)}
            />
          </div>
        </Section>

        <Section title="What to leave out">
          <div className="p-5">
            <LinesField
              label="Paths to skip, one on each line"
              hint="Skipped files are never read. Use * for any part of a path."
              placeholder={"*/node_modules/*\n*.bak"}
              value={draft.excludePathPatterns}
              onChange={(lines) => set("excludePathPatterns", lines)}
            />
          </div>
          <Suppressions policy={draft} onChange={(suppressions) => set("suppressions", suppressions)} />
        </Section>

        <Section title="Your own rules">
          <CustomRules rules={draft.customRules} onChange={(rules) => set("customRules", rules)} />
          <LabelMap map={draft.purviewLabelPspfMap ?? {}} onChange={(map) => set("purviewLabelPspfMap", Object.keys(map).length > 0 ? map : null)} />
        </Section>

        <Section title="Alerts" info="Riffle can tell Slack, Microsoft Teams or another system about new and worse findings, a scan that fails, and a source it can no longer read. Matches are always masked.">
          <div className="grid gap-4 p-5 sm:grid-cols-2">
            <TextField
              label="Send to"
              hint="The name of an environment variable that holds the address, or an https address. Anyone with a Slack or Teams address can post to it, so those have to be in a variable. Leave empty for no alerts."
              placeholder="RIFFLE_ALERT_URL"
              value={draft.alertWebhookUrl ?? ""}
              onChange={(value) => set("alertWebhookUrl", value || null)}
            />
            <SelectField
              label="Send as"
              value={draft.alertFormat ?? "riffle"}
              options={[
                ["riffle", "JSON, for a SIEM or script"],
                ["slack", "Slack message"],
                ["teams", "Microsoft Teams message"],
              ]}
              onChange={(value) => set("alertFormat", value === "slack" || value === "teams" ? value : null)}
            />
            <TextField
              label="Signing secret variable"
              hint="Optional. The name of an environment variable, not the secret."
              placeholder="RIFFLE_WEBHOOK_SECRET"
              value={draft.alertSecretEnvVar ?? ""}
              onChange={(value) => set("alertSecretEnvVar", value || null)}
            />
            <SelectField
              label="Lowest severity to send"
              value={draft.alertMinSeverity ?? "high"}
              options={SEVERITIES.map((severity) => [severity, severity.charAt(0).toUpperCase() + severity.slice(1)])}
              onChange={(value) => set("alertMinSeverity", value as Severity)}
            />
            <label className="flex items-center gap-2 self-end pb-2 text-sm text-ink-2">
              <input type="checkbox" checked={draft.alertOnExposureDrift ?? true} onChange={(event) => set("alertOnExposureDrift", event.target.checked)} />
              Also send changes in exposure
            </label>
          </div>
          {baseline.alertWebhookUrl && (
            <div className="flex flex-wrap items-center gap-3 border-t border-rule px-5 py-4 text-sm">
              <button
                type="button"
                disabled={busy !== null || changed}
                onClick={() => void run("webhook", async () => setWebhook(await onTestWebhook()), "The test was not sent.")}
                className={SECONDARY_BUTTON}
              >
                {busy === "webhook" ? "Sending" : "Send a test"}
              </button>
              {changed ? (
                <span className="text-muted">Save first. The test uses the saved policy.</span>
              ) : (
                webhook && (
                  <span role="status" className={webhook.delivered ? "text-ok" : "text-danger"}>
                    {webhook.message}
                  </span>
                )
              )}
            </div>
          )}
        </Section>
      </fieldset>

      {preview && <Preview result={preview} />}
      {problem && <Notice tone="error">{problem}</Notice>}

      {canEdit && (
        <div className="sticky bottom-0 z-10 flex flex-wrap items-center gap-2 rounded-xl border border-rule bg-surface px-5 py-3 shadow-sm">
          <span role="status" className="mr-auto text-sm text-ink-2">
            {changed ? "You have unsaved changes." : policy.updatedAt ? `Saved ${formatShortDate(policy.updatedAt)}` : "Using the default policy"}
          </span>
          {changed && (
            <button
              type="button"
              onClick={() => {
                setBaseline(saved);
                setDraft(saved);
                setPreview(null);
                setProblem(null);
              }}
              className={SECONDARY_BUTTON}
            >
              Discard
            </button>
          )}
          <button
            type="button"
            disabled={!changed || busy !== null}
            onClick={() => {
              if (!form.current?.reportValidity()) return;
              void run("preview", async () => setPreview(await riffleApi.dryRunPolicy(draft)), "The effect could not be worked out.");
            }}
            className={SECONDARY_BUTTON}
          >
            {busy === "preview" ? "Working it out" : "See the effect"}
          </button>
          <button type="submit" disabled={!changed || busy !== null} className={PRIMARY_BUTTON}>
            {busy === "save" ? "Saving" : "Save policy"}
          </button>
        </div>
      )}
    </form>
  );
}

function Presets({ busy, onApply }: { busy: boolean; onApply: (id: string) => void }) {
  const [presets, setPresets] = useState<PolicyPresetDefinition[]>([]);
  const [chosen, setChosen] = useState("");
  useEffect(() => {
    let current = true;
    riffleApi
      .getPolicyPresets()
      .then((loaded) => current && setPresets(loaded.presets))
      .catch(() => undefined); // Presets are a shortcut. Everything they set can be set by hand below.
    return () => {
      current = false;
    };
  }, []);
  if (presets.length === 0) return null;
  const preset = presets.find((candidate) => candidate.id === chosen);

  return (
    <Section title="Start from a sector preset" info="Sets the obligations, fix times and ages below. Your own rules, ignored files and alerts stay.">
      <div className="space-y-2 p-5">
        <div className="flex flex-wrap gap-2">
          <select value={chosen} onChange={(event) => setChosen(event.target.value)} aria-label="Sector preset" className={`${INPUT} max-w-md flex-1`}>
            <option value="">Choose a sector</option>
            {presets.map((candidate) => (
              <option key={candidate.id} value={candidate.id}>
                {candidate.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!preset || busy}
            onClick={() => {
              if (window.confirm(`Apply '${preset!.name}'? It replaces the saved policy at once, and any unsaved changes are lost.`)) onApply(chosen);
            }}
            className={SECONDARY_BUTTON}
          >
            {busy ? "Applying" : "Apply preset"}
          </button>
        </div>
        {preset && <p className="text-sm text-muted">{preset.description}</p>}
      </div>
    </Section>
  );
}

function Preview({ result }: { result: PolicyDryRunResult }) {
  const reasons: Array<[number, string]> = [
    [result.suppressedByPathExclusions, "in skipped paths"],
    [result.suppressedByTimeBoundRules, "in ignored files"],
    [result.suppressedByDisabledRules, "of a kind that is turned off"],
    [result.filteredByMinRiskScore, "below the lowest risk"],
  ];
  const removed = reasons.filter(([number]) => number > 0);
  return (
    <Section
      title={`Open findings would go from ${result.currentOpenFindings} to ${result.projectedOpenFindings}`}
      description={[
        "Nothing has been saved.",
        removed.length > 0 && `No longer reported: ${removed.map(([number, reason]) => `${number} ${reason}`).join(", ")}.`,
        result.newFindings > 0 && `${count(result.newFindings, "finding")} would be added.`,
        `${result.projectedSlaBreaches} would be overdue, and ${result.projectedOffshoreRegionFindings} would be outside the approved regions.`,
        result.needsScan && "Your changes also look for things the last scan did not. Only a new scan can count those.",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      {result.sampleImpactedFindings.length > 0 && (
        <ul className="divide-y divide-rule">
          {result.sampleImpactedFindings.slice(0, 5).map((item) => (
            <li key={item.findingId} className="px-5 py-2.5 text-sm">
              <span className="font-medium text-ink [overflow-wrap:anywhere]">{item.assetName}</span>
              <span className="block text-xs text-muted">
                Risk {item.riskScore}. {item.impactReason}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function Suppressions({ policy, onChange }: { policy: WorkspaceScanPolicy; onChange: (rules: NonNullable<WorkspaceScanPolicy["suppressions"]>) => void }) {
  const rules = policy.suppressions ?? [];
  const [path, setPath] = useState("");
  const [rule, setRule] = useState("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(() => dayFromNow(90));
  return (
    <div className="space-y-4 border-t border-rule p-5">
      <h3 className="flex items-center gap-1 text-sm font-semibold text-ink">
        Files to ignore until a date
        <Info about="files to ignore until a date">For data you have approved. A path here applies to every source. To ignore one item, use its finding instead. Every rule is listed in reports.</Info>
      </h3>
      <Rows
        items={rules.map((item) => {
          const expired = Boolean(item.expiresAt && Date.parse(item.expiresAt) <= Date.now());
          return {
            key: item.id,
            title: item.pathPattern,
            detail: `${item.assetId ? "This one item. " : "Every source. "}${item.ruleId ? `Only ${dataClassLabel(item.ruleId)}` : "All data"}, ${
              item.expiresAt ? `${expired ? "ended" : "until"} ${formatDay(item.expiresAt)}` : "no end date"
            }. ${item.reason}`,
            warn: expired,
          };
        })}
        onRemove={(id) => onChange(rules.filter((item) => item.id !== id))}
      />
      <AddRow
        what="ignored path"
        ready={Boolean(path && reason && until)}
        onAdd={() => {
          onChange([
            ...rules,
            {
              id: `sup-${Date.now().toString(36)}`,
              pathPattern: path,
              ruleId: (rule || null) as ClassifierRuleId | null,
              reason,
              createdBy: "operator",
              expiresAt: endOfDay(until),
            },
          ]);
          setPath("");
          setReason("");
        }}
      >
        <TextField label="Path" placeholder="*hr-vault/*" value={path} onChange={setPath} />
        <SelectField
          label="Data"
          value={rule}
          options={[["", "All data"], ...DATA_CLASS_IDS.map((id): [string, string] => [id, dataClassLabel(id)])]}
          onChange={setRule}
        />
        <TextField label="Reason" value={reason} onChange={setReason} />
        <TextField label="Until" type="date" value={until} onChange={setUntil} />
      </AddRow>
    </div>
  );
}

function CustomRules({ rules, onChange }: { rules: CustomClassifierRule[]; onChange: (rules: CustomClassifierRule[]) => void }) {
  const [name, setName] = useState("");
  const [pattern, setPattern] = useState("");
  const [severity, setSeverity] = useState<Severity>("high");
  return (
    <div className="space-y-4 p-5">
      <h3 className="flex items-center gap-1 text-sm font-semibold text-ink">
        Extra things to look for
        <Info about="extra things to look for">For example project names or your own reference numbers, written as a regular expression.</Info>
      </h3>
      <Rows
        items={rules.map((item) => ({ key: item.id, title: item.name, detail: `${item.pattern}, ${item.severity}` }))}
        onRemove={(id) => onChange(rules.filter((item) => item.id !== id))}
      />
      <AddRow
        what="rule"
        ready={Boolean(name && pattern)}
        onAdd={() => {
          onChange([...rules, { id: `CUSTOM-${Date.now().toString(36).toUpperCase()}`, name, pattern, severity, caseInsensitive: true }]);
          setName("");
          setPattern("");
        }}
      >
        <TextField label="Name" placeholder="Project code" value={name} onChange={setName} />
        <TextField label="Pattern" placeholder="PROJECT-AU-\d{4}" value={pattern} onChange={setPattern} />
        <SelectField
          label="Severity"
          value={severity}
          options={SEVERITIES.map((option) => [option, option.charAt(0).toUpperCase() + option.slice(1)])}
          onChange={(value) => setSeverity(value as Severity)}
        />
      </AddRow>
    </div>
  );
}

function LabelMap({ map, onChange }: { map: Record<string, PspfLevel>; onChange: (map: Record<string, PspfLevel>) => void }) {
  const [label, setLabel] = useState("");
  const [level, setLevel] = useState<PspfLevel>("PROTECTED");
  return (
    <div className="space-y-4 border-t border-rule p-5">
      <h3 className="flex items-center gap-1 text-sm font-semibold text-ink">
        What your sensitivity labels mean
        <Info about="what your sensitivity labels mean">Match a Microsoft Purview label, by its ID or name, to a PSPF classification.</Info>
      </h3>
      <Rows
        items={Object.entries(map).map(([key, value]) => ({ key, title: key, detail: value }))}
        onRemove={(key) => onChange(Object.fromEntries(Object.entries(map).filter(([known]) => known !== key)))}
      />
      <AddRow
        what="label"
        ready={Boolean(label)}
        onAdd={() => {
          onChange({ ...map, [label]: level });
          setLabel("");
        }}
      >
        <TextField label="Label ID or name" value={label} onChange={setLabel} />
        <SelectField label="Classification" value={level} options={LEVELS.map((option) => [option, option])} onChange={(value) => setLevel(value as PspfLevel)} />
      </AddRow>
    </div>
  );
}

/** Fields for one new entry. Enter adds it to the list, rather than saving the whole policy. */
function AddRow({ ready, what, onAdd, children }: { ready: boolean; what: string; onAdd: () => void; children: ReactNode }) {
  return (
    <div
      className="space-y-3"
      onKeyDown={(event) => {
        if (event.key !== "Enter" || !(event.target instanceof HTMLInputElement)) return;
        event.preventDefault();
        if (ready) onAdd();
      }}
    >
      <div className="grid gap-3 sm:grid-cols-2">{children}</div>
      <button type="button" disabled={!ready} onClick={onAdd} title="Takes effect when you save the policy" className={SECONDARY_BUTTON}>
        Add {what}
      </button>
    </div>
  );
}

function Rows({ items, onRemove }: { items: Array<{ key: string; title: string; detail: string; warn?: boolean }>; onRemove: (key: string) => void }) {
  if (items.length === 0) return null;
  return (
    <ul className="divide-y divide-rule rounded-md border border-rule">
      {items.map((item) => (
        <li key={item.key} className="flex items-start justify-between gap-3 px-3 py-2">
          <div className="min-w-0 text-sm [overflow-wrap:anywhere]">
            <span className="font-medium text-ink">{item.title}</span>
            <span className={`block text-xs ${item.warn ? "font-medium text-danger" : "text-muted"}`}>{item.detail}</span>
          </div>
          <button type="button" onClick={() => onRemove(item.key)} aria-label={`Remove ${item.title}`} className="rounded p-1.5 text-danger hover:bg-danger-soft">
            <Trash2 className="h-4 w-4" aria-hidden="true" />
          </button>
        </li>
      ))}
    </ul>
  );
}

const DAYS: Array<[Weekday, string]> = [
  ["mon", "Monday"],
  ["tue", "Tuesday"],
  ["wed", "Wednesday"],
  ["thu", "Thursday"],
  ["fri", "Friday"],
  ["sat", "Saturday"],
  ["sun", "Sunday"],
];

const TIME_ZONES: Array<[string, string]> = [
  ["Australia/Sydney", "Sydney, Melbourne, Canberra and Hobart"],
  ["Australia/Brisbane", "Brisbane"],
  ["Australia/Adelaide", "Adelaide"],
  ["Australia/Darwin", "Darwin"],
  ["Australia/Perth", "Perth"],
  ["UTC", "UTC"],
];

/** The zone of whoever sets the first schedule. Cities that share a clock are listed as one. */
function localTimeZone(): string {
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return ["Australia/Melbourne", "Australia/Canberra", "Australia/Hobart"].includes(here) ? "Australia/Sydney" : here || "Australia/Sydney";
}

function Schedule({ schedule, onChange }: { schedule: ScanSchedule | null; onChange: (schedule: ScanSchedule | null) => void }) {
  const zones = schedule && !TIME_ZONES.some(([id]) => id === schedule.timeZone) ? [...TIME_ZONES, [schedule.timeZone, schedule.timeZone.replace(/_/g, " ")] as [string, string]] : TIME_ZONES;
  return (
    <>
      <div className="grid gap-4 p-5 sm:grid-cols-3">
        <SelectField
          label="Scan automatically"
          value={!schedule ? "off" : schedule.days ? "some" : "daily"}
          options={[
            ["off", "No"],
            ["daily", "Every day"],
            ["some", "On chosen days"],
          ]}
          onChange={(when) =>
            onChange(when === "off" ? null : { time: schedule?.time ?? "02:00", timeZone: schedule?.timeZone ?? localTimeZone(), days: when === "some" ? ["sun"] : null })
          }
        />
        {schedule && (
          <>
            <TextField label="At" type="time" required value={schedule.time} onChange={(time) => onChange({ ...schedule, time })} />
            <SelectField label="Time in" value={schedule.timeZone} options={zones} onChange={(timeZone) => onChange({ ...schedule, timeZone })} />
          </>
        )}
      </div>
      {schedule?.days && (
        <div className="border-t border-rule">
          <CheckList options={DAYS} chosen={schedule.days} needsOne onChange={(days) => onChange({ ...schedule, days })} />
        </div>
      )}
    </>
  );
}

interface CheckListProps<T extends string> {
  options: Array<[T, string]>;
  chosen: readonly T[];
  /** Keeps the last choice ticked. */
  needsOne?: boolean;
  onChange: (chosen: T[]) => void;
}

function CheckList<T extends string>({ options, chosen, needsOne = false, onChange }: CheckListProps<T>) {
  return (
    <div className="grid gap-x-4 gap-y-2 p-5 sm:grid-cols-2 lg:grid-cols-3">
      {options.map(([id, label]) => (
        <label key={id} className="flex items-center gap-2 text-sm text-ink-2">
          <input
            type="checkbox"
            checked={chosen.includes(id)}
            disabled={needsOne && chosen.length === 1 && chosen[0] === id}
            onChange={(event) =>
              onChange(options.map(([option]) => option).filter((option) => (option === id ? event.target.checked : chosen.includes(option))))
            }
          />
          {label}
        </label>
      ))}
    </div>
  );
}

const FieldId = createContext<string | undefined>(undefined);

/** The label names the field. A hint waits behind a button, outside the label so that it does not take the click. */
function Labelled({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  const id = useId();
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1">
        <label htmlFor={id} className="text-sm font-medium text-ink-2">
          {label}
        </label>
        {hint && <Info about={label}>{hint}</Info>}
      </div>
      <FieldId.Provider value={id}>{children}</FieldId.Provider>
    </div>
  );
}

const Input = (props: InputHTMLAttributes<HTMLInputElement> & { ref?: Ref<HTMLInputElement> }) => <input id={useContext(FieldId)} {...props} />;
const Select = (props: SelectHTMLAttributes<HTMLSelectElement>) => <select id={useContext(FieldId)} {...props} />;
const Textarea = (props: TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea id={useContext(FieldId)} {...props} />;

function TextField({
  label,
  hint,
  value,
  type = "text",
  required,
  placeholder,
  onChange,
}: {
  label: string;
  hint?: string;
  value: string;
  type?: string;
  required?: boolean;
  placeholder?: string;
  onChange: (value: string) => void;
}) {
  return (
    <Labelled label={label} hint={hint}>
      <Input type={type} required={required} value={value} placeholder={placeholder} onChange={(event) => onChange(event.target.value.trimStart())} className={INPUT} />
    </Labelled>
  );
}

function SelectField({ label, value, options, onChange }: { label: string; value: string; options: Array<[string, string]>; onChange: (value: string) => void }) {
  return (
    <Labelled label={label}>
      <Select value={value} onChange={(event) => onChange(event.target.value)} className={INPUT}>
        {options.map(([option, text]) => (
          <option key={option} value={option}>
            {text}
          </option>
        ))}
      </Select>
    </Labelled>
  );
}

/** Keeps whatever is typed. A number out of range stops the policy from being saved. */
function NumberField({ label, value, min, max, onChange }: { label: string; value: number; min: number; max: number; onChange: (value: number) => void }) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  const number = Number(text);
  const valid = text.trim() !== "" && Number.isInteger(number) && number >= min && number <= max;
  return (
    <Labelled label={label}>
      <Input
        type="text"
        inputMode="numeric"
        value={text}
        ref={(input) => input?.setCustomValidity(valid ? "" : `Enter a whole number from ${min} to ${max}.`)}
        aria-invalid={!valid}
        onChange={(event) => {
          setText(event.target.value);
          const next = Number(event.target.value);
          if (event.target.value.trim() !== "" && Number.isInteger(next) && next >= min && next <= max) onChange(next);
        }}
        className={`${INPUT} ${valid ? "" : "border-danger"}`}
      />
      {!valid && (
        <span className="block text-xs font-medium text-danger">
          From {min} to {max}
        </span>
      )}
    </Labelled>
  );
}

function LinesField({ label, hint, value, placeholder, onChange }: { label: string; hint: string; value: string[]; placeholder: string; onChange: (lines: string[]) => void }) {
  const [text, setText] = useState(value.join("\n"));
  const parse = (raw: string) => raw.split("\n").map((line) => line.trim()).filter(Boolean);
  // Follow a change made elsewhere, such as a preset, without disturbing what is being typed.
  useEffect(() => setText((current) => (same(parse(current), value) ? current : value.join("\n"))), [value]);
  return (
    <Labelled label={label} hint={hint}>
      <Textarea
        rows={3}
        value={text}
        placeholder={placeholder}
        spellCheck={false}
        onChange={(event) => {
          setText(event.target.value);
          onChange(parse(event.target.value));
        }}
        className="w-full rounded-md border border-rule-strong bg-surface p-3 font-mono text-xs text-ink disabled:bg-sunken"
      />
    </Labelled>
  );
}
