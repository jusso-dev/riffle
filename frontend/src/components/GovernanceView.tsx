import { useRef, useState, type RefObject } from "react";
import { riffleApi } from "../api";
import { count, buildWorkspaceExportUrl, formatBytes } from "../formatting";
import type { AuditLogResponse, SystemDiagnosticsResponse, WebhookDispatchResult, WorkspaceConfigBundle, WorkspaceScanPolicy } from "../types";
import { AuditLog } from "./AuditLog";
import { PolicyForm, type PolicyDraft } from "./PolicyForm";
import { SECONDARY_BUTTON, Section } from "./ui";

interface GovernanceViewProps {
  policy: WorkspaceScanPolicy;
  audit: AuditLogResponse;
  diagnostics: SystemDiagnosticsResponse;
  workspaceId: string;
  canEdit: boolean;
  policyDraft: RefObject<PolicyDraft | null>;
  onSavePolicy: (policy: WorkspaceScanPolicy) => Promise<void>;
  onTestWebhook: () => Promise<WebhookDispatchResult>;
  onReload: () => Promise<unknown>;
}

export function GovernanceView({ policy, audit, diagnostics, workspaceId, canEdit, policyDraft, onSavePolicy, onTestWebhook, onReload }: GovernanceViewProps) {
  return (
    <div className="space-y-6">
      <PolicyForm key={workspaceId} policy={policy} workspaceId={workspaceId} kept={policyDraft} canEdit={canEdit} onSave={onSavePolicy} onReload={onReload} onTestWebhook={onTestWebhook} />
      <AuditLog audit={audit} workspaceId={workspaceId} />
      <Settings workspaceId={workspaceId} canEdit={canEdit} onReload={onReload} />
      <Server diagnostics={diagnostics} canEdit={canEdit} onReload={onReload} />
    </div>
  );
}

type Outcome = { ok: boolean; text: string } | null;

function OutcomeText({ outcome }: { outcome: Outcome }) {
  if (!outcome) return null;
  return (
    <p role={outcome.ok ? "status" : "alert"} className={`px-5 py-3 text-sm font-medium ${outcome.ok ? "text-ok" : "text-danger"}`}>
      {outcome.text}
    </p>
  );
}

function Settings({ workspaceId, canEdit, onReload }: { workspaceId: string; canEdit: boolean; onReload: () => Promise<unknown> }) {
  const input = useRef<HTMLInputElement>(null);
  const [outcome, setOutcome] = useState<Outcome>(null);

  const load = async (file: File | undefined) => {
    if (!file) return;
    setOutcome(null);
    let bundle: WorkspaceConfigBundle;
    try {
      bundle = JSON.parse(await file.text()) as WorkspaceConfigBundle;
    } catch {
      setOutcome({ ok: false, text: "That file is not a settings file from Riffle." });
      return;
    }
    try {
      const result = await riffleApi.importConfigBundle(bundle);
      const skipped = result.warnings?.length ? ` ${result.warnings.join(" ")}` : "";
      setOutcome({ ok: true, text: `Policy replaced, ${count(result.sourcesAdded, "source")} added and ${result.sourcesUpdated} changed.${skipped}` });
      await onReload();
    } catch (err) {
      setOutcome({ ok: false, text: err instanceof Error ? err.message : "The settings were not loaded." });
    }
  };

  return (
    <Section
      title="Copy settings to another Riffle"
      info="Holds the policy and sources. Secrets are never included."
      actions={
        <>
          <a href={buildWorkspaceExportUrl("/api/v1/workspace/config-bundle?download=true", workspaceId)} className={SECONDARY_BUTTON}>
            Download settings
          </a>
          {canEdit && (
            <>
              <input
                ref={input}
                type="file"
                accept=".json,application/json"
                aria-label="Settings file"
                className="hidden"
                onChange={(event) => {
                  void load(event.target.files?.[0]);
                  event.target.value = "";
                }}
              />
              <button type="button" onClick={() => input.current?.click()} className={SECONDARY_BUTTON}>
                Load settings
              </button>
            </>
          )}
        </>
      }
    >
      {outcome && <OutcomeText outcome={outcome} />}
    </Section>
  );
}

function Server({ diagnostics, canEdit, onReload }: { diagnostics: SystemDiagnosticsResponse; canEdit: boolean; onReload: () => Promise<unknown> }) {
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome>(null);
  const damaged = diagnostics.sqliteIntegrityOk === false;
  const limit = diagnostics.rateLimitRequestsPerMinute;

  const checkpoint = async () => {
    setBusy(true);
    setOutcome(null);
    try {
      const result = await riffleApi.checkpointWal();
      setOutcome(
        result.ok
          ? { ok: true, text: "The database file is up to date and safe to copy." }
          : { ok: false, text: result.integrityOk ? "The database is in use. Try again in a moment." : "The database is damaged. Restore it from a backup." },
      );
      await onReload();
    } catch (err) {
      setOutcome({ ok: false, text: err instanceof Error ? err.message : "The database could not be prepared." });
    } finally {
      setBusy(false);
    }
  };

  const facts: Array<[string, string]> = [
    ["Version", diagnostics.version],
    ["Running on", `${diagnostics.osArchitecture}, ${diagnostics.workingSetMiB} MB of memory`],
    ["Database", `${diagnostics.databaseSizeBytes != null ? formatBytes(diagnostics.databaseSizeBytes) : "In memory"}${damaged ? ", damaged" : ""}`],
    [
      "Sign-in",
      diagnostics.authEnabled
        ? diagnostics.readOnlyKeyEnabled
          ? "On, with separate keys for changes and for viewing"
          : "On, with no view-only key"
        : "Off",
    ],
    ["Request limits", `${limit > 0 ? `${limit} a minute` : "No limit on rate"}, up to ${formatBytes(diagnostics.maxRequestBodyBytes)} each`],
  ];

  return (
    <Section
      title="This server"
      actions={
        canEdit && (
          <button type="button" disabled={busy} onClick={() => void checkpoint()} className={SECONDARY_BUTTON}>
            {busy ? "Preparing" : "Prepare the database for backup"}
          </button>
        )
      }
    >
      <dl className="grid gap-x-6 gap-y-2 p-5 text-sm sm:grid-cols-[auto_1fr]">
        {facts.map(([name, value]) => (
          <div key={name} className="contents">
            <dt className="font-medium text-muted">{name}</dt>
            <dd className="text-ink">{value}</dd>
          </div>
        ))}
      </dl>
      {!diagnostics.authEnabled && (
        <p className="mx-5 mb-5 rounded-lg border border-warn-rule bg-warn-soft px-4 py-2.5 text-sm text-warn">
          <strong>Sign-in is off.</strong> Anyone who can open this address can read every finding and change every setting. Set RIFFLE_API_KEY and restart Riffle to turn it on.
        </p>
      )}
      <OutcomeText outcome={outcome} />
    </Section>
  );
}
