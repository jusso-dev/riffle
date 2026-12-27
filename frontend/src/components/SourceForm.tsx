import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import {
  CONNECTOR_FORMS,
  CONNECTOR_GROUPS,
  buildSettings,
  initialValues,
  validateSource,
  visibleFields,
  type FormField,
  type FormValues,
} from "../connectorForms";
import { connectorLabel } from "../formatting";
import type { ConnectorType, DataSourceConfig, SourceSettings } from "../types";
import { Info, PRIMARY_BUTTON, SECONDARY_BUTTON } from "./ui";

export interface SourceDraft {
  name: string;
  connectorType: ConnectorType;
  settings: SourceSettings;
}

interface SourceFormProps {
  /** The source being changed. Leave out to add a new one. */
  source?: DataSourceConfig;
  onSave: (draft: SourceDraft) => Promise<void>;
  onCancel?: () => void;
}

const INPUT = "w-full rounded-md border bg-surface px-3 text-sm text-ink placeholder:text-muted";
const BY_GROUP = CONNECTOR_GROUPS.map((group) => ({
  group,
  types: (Object.keys(CONNECTOR_FORMS) as ConnectorType[]).filter((type) => CONNECTOR_FORMS[type].group === group),
}));

export function SourceForm({ source, onSave, onCancel }: SourceFormProps) {
  const [type, setType] = useState<ConnectorType>(source?.connectorType ?? "m365-sharepoint");
  const [name, setName] = useState(source?.name ?? "");
  const [values, setValues] = useState<FormValues>(() => initialValues(type, source?.settings));
  const [sample, setSample] = useState(source?.settings.mode === "fixture");
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [saveProblem, setSaveProblem] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const id = useId();
  const fields = sample ? [] : visibleFields(type, values);

  // The form can be a long way below the list on a narrow screen, so go to it.
  const heading = useRef<HTMLHeadingElement>(null);
  const editing = source !== undefined;
  useEffect(() => {
    if (editing) heading.current?.focus();
  }, [editing]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const found = sample ? {} : validateSource(type, values);
    if (!name.trim()) found.name = "Enter a name.";
    setProblems(found);
    setSaveProblem(null);
    if (Object.keys(found).length > 0) {
      const inOrder = ["name", ...fields.map((field) => field.key as string)];
      const first = inOrder.find((key) => found[key]);
      form.current?.querySelector<HTMLElement>(`[data-field="${first}"]`)?.focus();
      return;
    }

    setSaving(true);
    try {
      const settings: SourceSettings = sample ? { mode: "fixture" } : buildSettings(type, values, source?.settings);
      await onSave({ name: name.trim(), connectorType: type, settings });
      if (!source) {
        setName("");
        setValues(initialValues(type));
      }
    } catch (err) {
      setSaveProblem(err instanceof Error ? err.message : "The source was not saved.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <form ref={form} onSubmit={(event) => void submit(event)} noValidate className="space-y-4 rounded-xl border border-rule bg-surface p-5">
      <h2 ref={heading} tabIndex={-1} className="scroll-mt-24 text-[0.9375rem] font-semibold text-ink outline-none">
        {source ? `Change ${source.name}` : "Add a source"}
      </h2>

      {!source && (
        <div className="space-y-1.5">
          <label htmlFor={`${id}-type`} className="block text-sm font-medium text-ink-2">
            Type
          </label>
          <select
            id={`${id}-type`}
            value={type}
            onChange={(event) => {
              const next = event.target.value as ConnectorType;
              setType(next);
              if (next === "local-fs") setSample(false);
              setValues(initialValues(next));
              setProblems({});
            }}
            className={`${INPUT} h-9 border-rule-strong`}
          >
            {BY_GROUP.map(({ group, types }) => (
              <optgroup key={group} label={group}>
                {types.map((option) => (
                  <option key={option} value={option}>
                    {connectorLabel(option)}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </div>
      )}

      <Row id={`${id}-name`} label="Name" problem={problems.name}>
        {(control) => (
          <input
            {...control}
            data-field="name"
            type="text"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="Finance team files"
            className={`${INPUT} h-9 ${problems.name ? "border-danger" : "border-rule-strong"}`}
          />
        )}
      </Row>

      {fields.map((field) => (
        <Field
          key={`${field.key}-${field.label}`}
          id={`${id}-${field.key}`}
          field={field}
          value={values[field.key]}
          problem={problems[field.key]}
          onChange={(value) => setValues((current) => ({ ...current, [field.key]: value }))}
        />
      ))}

      {type !== "local-fs" && (
        <label className="flex items-start gap-2 text-sm text-ink-2">
          <input type="checkbox" checked={sample} onChange={(event) => setSample(event.target.checked)} className="mt-0.5" />
          <span>
            Use made-up sample data
          </span>
        </label>
      )}

      {saveProblem && (
        <p role="alert" className="rounded-md border border-danger-rule bg-danger-soft px-3 py-2 text-sm text-danger">
          Not saved. {saveProblem}
        </p>
      )}

      <div className="flex flex-wrap gap-2">
        <button type="submit" disabled={saving} className={PRIMARY_BUTTON}>
          {saving ? "Saving" : source ? "Save changes" : "Add source"}
        </button>
        {onCancel && (
          <button type="button" onClick={onCancel} className={SECONDARY_BUTTON}>
            Cancel
          </button>
        )}
      </div>
    </form>
  );
}

interface FieldProps {
  id: string;
  field: FormField;
  value: string | boolean | undefined;
  problem?: string;
  onChange: (value: string | boolean) => void;
}

function Field({ id, field, value, problem, onChange }: FieldProps) {
  if (field.kind === "flag") {
    return (
      <label className="flex items-center gap-2 text-sm text-ink-2">
        <input type="checkbox" checked={value === true} onChange={(event) => onChange(event.target.checked)} />
        {field.label}
      </label>
    );
  }

  const text = typeof value === "string" ? value : "";
  const className = `${INPUT} h-9 ${problem ? "border-danger" : "border-rule-strong"}`;
  return (
    <Row id={id} label={field.label} hint={[field.hint, field.kind === "variable" && "Set the variable on the Riffle server first. Riffle stores its name, never the secret."].filter(Boolean).join(" ")} problem={problem}>
      {(control) =>
        field.kind === "choice" ? (
          <select {...control} data-field={field.key} value={text} onChange={(event) => onChange(event.target.value)} className={className}>
            {field.options!.map(([option, label]) => (
              <option key={option} value={option}>
                {label}
              </option>
            ))}
            {/* A value saved through the API may not be one of the choices above. */}
            {text && !field.options!.some(([option]) => option === text) && <option value={text}>{text}</option>}
          </select>
        ) : (
          <input
            {...control}
            data-field={field.key}
            type="text"
            inputMode={field.kind === "number" ? "numeric" : field.kind === "url" ? "url" : undefined}
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            value={text}
            onChange={(event) => onChange(event.target.value)}
            placeholder={field.placeholder}
            className={`${className} ${field.kind === "variable" ? "font-mono text-xs" : ""}`}
          />
        )
      }
    </Row>
  );
}

interface ControlProps {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
}

interface RowProps {
  id: string;
  label: string;
  hint?: string;
  problem?: string;
  children: (control: ControlProps) => React.ReactNode;
}

function Row({ id, label, hint, problem, children }: RowProps) {
  const described = problem ? `${id}-problem` : undefined;
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1">
        <label htmlFor={id} className="text-sm font-medium text-ink-2">
          {label}
        </label>
        {hint && <Info about={label}>{hint}</Info>}
      </div>
      {children({ id, "aria-describedby": described, "aria-invalid": problem ? true : undefined })}
      {problem && (
        <p id={`${id}-problem`} className="text-xs font-medium text-danger">
          {problem}
        </p>
      )}
    </div>
  );
}
