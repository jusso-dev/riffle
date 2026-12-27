import { useId, useState, type ReactNode } from "react";
import { Check, CircleHelp, Copy, Search, SlidersHorizontal, X } from "lucide-react";
import { connectorLabel, dataClassLabel, pspfClasses, sentence, severityMark } from "../formatting";
import type { ConnectorType, PspfLevel, Severity } from "../types";

const NOTICE_CLASSES = {
  info: "border-accent-rule bg-accent-soft text-accent",
  warning: "border-warn-rule bg-warn-soft text-warn",
  error: "border-danger-rule bg-danger-soft text-danger",
};

interface NoticeProps {
  tone: keyof typeof NOTICE_CLASSES;
  children: ReactNode;
  onDismiss?: () => void;
}

/** A message about something that just happened. Errors are announced at once, the rest politely. */
export function Notice({ tone, children, onDismiss }: NoticeProps) {
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-2.5 text-sm ${NOTICE_CLASSES[tone]}`}
    >
      <div className="min-w-0 break-words">{children}</div>
      {onDismiss && (
        <button type="button" onClick={onDismiss} aria-label="Dismiss message" className="shrink-0 rounded p-0.5 hover:bg-black/5">
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}

/** A protective marking, drawn as the stamp people know from paper. */
export function Marking({ level, label = level, children }: { level: PspfLevel; label?: string; children?: ReactNode }) {
  return (
    <span className={`inline-block whitespace-nowrap rounded-sm px-1.5 py-0.5 text-2xs font-semibold ${pspfClasses(level)}`}>
      {label}
      {children}
    </span>
  );
}

/** What an item holds: its marking, then the kinds of data in words, with how many when there is more than one. */
export function Kinds({ marking, ids, counts }: { marking?: PspfLevel | null; ids: string[]; counts?: Partial<Record<string, number>> | null }) {
  const words = ids
    .filter((id) => id !== "PSPF-MARKING" || !marking)
    .map((id) => {
      const held = id === "PSPF-MARKING" ? 0 : (counts?.[id] ?? 0);
      return held > 1 ? `${dataClassLabel(id)} (${held.toLocaleString("en-AU")})` : dataClassLabel(id);
    });
  return (
    <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
      {marking && <Marking level={marking} />}
      {words.length > 0 && <span>{sentence(words)}</span>}
    </span>
  );
}

/** A result in words, with a square of colour that makes it quick to find in a list. */
export function Mark({ colour, children }: { colour: string; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-medium text-ink">
      <span className={`size-2 shrink-0 rounded-[1px] ${colour}`} aria-hidden="true" />
      {children}
    </span>
  );
}

export function SeverityTag({ severity }: { severity: Severity }) {
  return <Mark colour={severityMark(severity)}>{severity.charAt(0).toUpperCase() + severity.slice(1)}</Mark>;
}

/** Explains something that most people will not need explained. Opens on hover, focus or a tap. */
export function Info({ about, children }: { about: string; children: ReactNode }) {
  const id = useId();
  return (
    <span className="group/info relative inline-flex align-middle">
      <button
        type="button"
        aria-label={`About ${about}`}
        aria-describedby={id}
        onKeyDown={(event) => event.key === "Escape" && event.currentTarget.blur()}
        className="-my-1 inline-flex size-6 items-center justify-center rounded-md text-muted hover:text-ink"
      >
        <CircleHelp className="size-3.5" aria-hidden="true" />
      </button>
      <span
        role="tooltip"
        id={id}
        className="invisible fixed inset-x-4 bottom-4 z-30 rounded-md bg-deep px-3 py-2 text-left text-xs font-normal text-on-deep group-focus-within/info:visible group-hover/info:visible group-hover/info:delay-300 lg:absolute lg:inset-x-auto lg:bottom-auto lg:left-1/2 lg:top-full lg:w-72 lg:-translate-x-1/2"
      >
        {children}
      </span>
    </span>
  );
}

/** Holds the shape of a screen while it loads. It stays hidden for a moment, so a quick load does not flash. */
export function Skeleton() {
  return (
    <div role="status" className="space-y-4 [animation:wait_200ms_step-end]">
      <span className="sr-only">Loading</span>
      <div className="h-9 w-full max-w-md rounded-md bg-rule/60" />
      <div className="rounded-xl border border-rule bg-surface">
        {[72, 56, 64, 48, 68, 52, 60, 44].map((width) => (
          <div key={width} className="border-b border-rule px-5 py-4 last:border-b-0">
            <div className="h-3.5 rounded-sm bg-rule/70" style={{ width: `${width}%` }} />
            <div className="mt-2 h-2.5 rounded-sm bg-rule/50" style={{ width: `${width / 2}%` }} />
          </div>
        ))}
      </div>
    </div>
  );
}

/** Marks something out of the ordinary, such as an accepted risk. What is normal stays plain text. */
export function Tag({ className = "bg-sunken text-ink-2", title, children }: { className?: string; title?: string; children: ReactNode }) {
  return (
    <span title={title} className={`inline-block whitespace-nowrap rounded-sm px-1.5 py-0.5 text-2xs font-medium ${className}`}>
      {children}
    </span>
  );
}

interface FilterBarProps {
  label: string;
  placeholder: string;
  search: string;
  onSearch: (text: string) => void;
  disabled?: boolean;
  sort?: ReactNode;
  children?: ReactNode;
}

/** Search, then filters, then the order, above the table they act on. On a phone the filters fold away. */
export function FilterBar({ label, placeholder, search, onSearch, disabled, sort, children }: FilterBarProps) {
  const [shown, setShown] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="relative min-w-0 flex-1 basis-48">
        <Search className="pointer-events-none absolute left-3 top-2.5 size-4 text-muted" aria-hidden="true" />
        <input
          type="text"
          value={search}
          onChange={(event) => onSearch(event.target.value)}
          disabled={disabled}
          aria-label={label}
          placeholder={placeholder}
          className={`${INPUT} pl-9 pr-3 disabled:bg-sunken`}
        />
      </div>
      <button type="button" onClick={() => setShown((now) => !now)} aria-expanded={shown} className={`${SECONDARY_BUTTON} md:hidden`}>
        <SlidersHorizontal className="size-4" aria-hidden="true" />
        Filters
      </button>
      <div className={`${shown ? "flex" : "hidden"} w-full flex-wrap items-center gap-2 md:contents`}>
        {children}
        {sort}
      </div>
    </div>
  );
}

export function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <label className="inline-flex h-9 cursor-pointer items-center gap-2 px-1.5 text-sm text-ink-2">
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
      {label}
    </label>
  );
}

interface SegmentsProps<K extends string> {
  label: string;
  options: ReadonlyArray<readonly [K, string]>;
  value: K;
  onChange: (value: K) => void;
  disabled?: boolean;
}

/** Chooses one of a few views of the same thing. */
export function Segments<K extends string>({ label, options, value, onChange, disabled }: SegmentsProps<K>) {
  return (
    <div role="group" aria-label={label} className="inline-flex max-w-full flex-wrap rounded-md border border-rule-strong bg-surface p-0.5 text-sm font-medium">
      {options.map(([key, text]) => (
        <button
          key={key}
          type="button"
          aria-pressed={value === key}
          disabled={disabled}
          onClick={() => onChange(key)}
          className={`h-[1.875rem] whitespace-nowrap rounded-sm px-3 transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-50 ${
            value === key ? "bg-accent-soft text-accent-strong" : "text-ink-2 hover:bg-sunken"
          }`}
        >
          {text}
        </button>
      ))}
    </div>
  );
}

interface EmptyStateProps {
  title: string;
  children?: ReactNode;
  actions?: ReactNode;
}

/** Fills a view that has nothing to show, and says why. */
export function EmptyState({ title, children, actions }: EmptyStateProps) {
  return (
    <section className="rounded-xl border border-rule bg-surface px-6 py-12 text-center">
      <h2 className="text-base font-semibold text-ink">{title}</h2>
      {children && <div className="mx-auto mt-1 max-w-xl text-sm text-muted">{children}</div>}
      {actions && <div className="mt-4 flex flex-wrap justify-center gap-2">{actions}</div>}
    </section>
  );
}

interface SectionProps {
  title: string;
  /** What the section says right now. Explanations belong in `info`. */
  description?: ReactNode;
  info?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}

export function Section({ title, description, info, actions, children }: SectionProps) {
  return (
    <section aria-label={title} className="rounded-xl border border-rule bg-surface">
      <div className="flex flex-wrap items-start justify-between gap-3 px-5 py-3.5">
        <div className="min-w-0 flex-1 basis-72">
          <h2 className="flex items-center gap-1 text-[0.9375rem] font-semibold text-ink">
            {title}
            {info && <Info about={title}>{info}</Info>}
          </h2>
          {description && <div className="mt-0.5 text-sm text-muted">{description}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children && <div className="border-t border-rule">{children}</div>}
    </section>
  );
}

/** A command to run elsewhere, with a button to copy it. */
export function Command({ label, command }: { label: string; command: string }) {
  const [copied, setCopied] = useState<"yes" | "no" | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied("yes");
    } catch {
      setCopied("no");
    }
    window.setTimeout(() => setCopied(null), 2_000);
  };
  return (
    <div className="rounded-lg bg-deep p-3 text-xs">
      <div className="flex items-center justify-between gap-2 text-rule">
        <span>{label}</span>
        <button
          type="button"
          onClick={() => void copy()}
          aria-label={`Copy: ${label}`}
          className="inline-flex shrink-0 items-center gap-1 rounded bg-white/10 px-2 py-1 font-medium text-white hover:bg-white/20"
        >
          {copied === "yes" ? <Check className="h-3 w-3" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
          <span role="status">{copied === "yes" ? "Copied" : copied === "no" ? "Select it to copy" : "Copy"}</span>
        </button>
      </div>
      <pre className="mt-2 overflow-x-auto whitespace-pre-wrap font-mono text-2xs text-paper [overflow-wrap:anywhere]">{command}</pre>
    </div>
  );
}

/** Something too long or too wide for its place. It can be reached and scrolled with the keyboard, and says what it holds. */
export function Scroller({ label, className, children }: { label: string; className: string; children: ReactNode }) {
  return (
    <div role="region" aria-label={label} tabIndex={0} className={className}>
      {children}
    </div>
  );
}

/** Tables look the same on every screen. */
export const HEAD = "border-b border-rule bg-sunken text-xs text-muted [&_th]:py-2 [&_th]:font-medium";
export const CELL = "px-5 py-3 align-top";
export const NUMBER = "text-right tabular-nums";

export const PRIMARY_BUTTON =
  "inline-flex items-center justify-center gap-2 whitespace-nowrap h-9 rounded-md bg-accent px-3.5 text-sm font-medium text-surface transition-colors duration-150 hover:bg-accent-strong active:bg-accent-strong disabled:cursor-not-allowed disabled:opacity-50";

export const SECONDARY_BUTTON =
  "inline-flex items-center justify-center gap-2 whitespace-nowrap h-9 rounded-md border border-rule-strong bg-surface px-3.5 text-sm font-medium text-ink transition-colors duration-150 hover:bg-sunken active:bg-rule disabled:cursor-not-allowed disabled:opacity-50";

/** For actions inside a row or beside a small heading. */
export const SMALL_BUTTON =
  "inline-flex h-7 items-center justify-center gap-1.5 whitespace-nowrap rounded-md border border-rule-strong bg-surface px-2.5 text-xs font-medium text-ink transition-colors duration-150 hover:bg-sunken disabled:cursor-not-allowed disabled:opacity-50";

export const INPUT = "h-9 w-full rounded-md border border-rule-strong bg-surface px-3 text-sm text-ink placeholder:text-muted";
export const SELECT = "h-9 max-w-full rounded-md border border-rule-strong bg-surface px-3 text-sm text-ink";

/** Goes under part of a long list. It says how much is shown, so nobody takes the part for the whole. */
export function ShowMore({ shown, total, loading, onMore }: { shown: number; total: number; loading: boolean; onMore: () => void }) {
  if (shown >= total) return null;
  return (
    <div className="flex items-center justify-center gap-3 border-t border-rule p-4 text-sm text-muted">
      Showing {shown.toLocaleString("en-AU")} of {total.toLocaleString("en-AU")}
      <button type="button" disabled={loading} onClick={onMore} className="font-medium text-accent hover:underline disabled:cursor-default disabled:text-muted disabled:no-underline">
        {loading ? "Loading" : "Show more"}
      </button>
    </div>
  );
}

/** Says that a list could not be loaded. What is already on the screen stays there. */
export function LoadProblem({ problem, onRetry }: { problem: string; onRetry: () => void }) {
  return (
    <Notice tone="error">
      This list could not be loaded. {problem}{" "}
      <button type="button" onClick={onRetry} className="font-medium underline">
        Try again
      </button>
    </Notice>
  );
}

/** Chooses one kind of source, from those with results. */
export function ConnectorFilter({ types, value, onChange }: { types: ConnectorType[]; value: string; onChange: (value: string) => void }) {
  // What is chosen is always in the list, even when it has no results.
  const options = [...new Set(value === "all" ? types : [...types, value as ConnectorType])].sort((a, b) => connectorLabel(a).localeCompare(connectorLabel(b)));
  return (
    <select value={value} onChange={(event) => onChange(event.target.value)} aria-label="Connector" className={`${SELECT} md:w-40`}>
      <option value="all">All connectors</option>
      {options.map((type) => (
        <option key={type} value={type}>
          {connectorLabel(type)}
        </option>
      ))}
    </select>
  );
}
