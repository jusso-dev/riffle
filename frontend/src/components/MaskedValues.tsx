import { dataClassLabel } from "../formatting";
import type { ClassifierRuleId } from "../types";

interface MaskedValuesProps {
  values: Array<{ ruleId: ClassifierRuleId; ruleName: string; maskedValue: string }>;
  /** How many different values the item holds in all, by kind. */
  counts?: Partial<Record<string, number>> | null;
  /** How many different values to show for each kind of data. */
  limit?: number;
}

/** What was matched, by kind of data, with most characters hidden. */
export function MaskedValues({ values, counts, limit = 6 }: MaskedValuesProps) {
  const kinds = new Map<string, { found: Set<string>; hidden: boolean; total: number }>();
  for (const { ruleId, ruleName, maskedValue } of values) {
    const label = ruleId === "CUSTOM-RULE" ? ruleName : dataClassLabel(ruleId);
    const kind = kinds.get(label) ?? { found: new Set(), hidden: false, total: ruleId === "CUSTOM-RULE" ? 0 : (counts?.[ruleId] ?? 0) };
    kind.hidden ||= maskedValue.startsWith("[REDACTED");
    if (!maskedValue.startsWith("[REDACTED")) kind.found.add(maskedValue);
    kind.total = Math.max(kind.total, kind.found.size + (kind.hidden ? 1 : 0));
    kinds.set(label, kind);
  }
  return (
    <dl className="divide-y divide-rule border-y border-rule text-sm">
      {[...kinds].map(([label, { found, total }]) => (
        <div key={label} className="flex justify-between gap-4 py-2">
          <dt className="shrink-0">{label}</dt>
          <dd className="text-right font-mono text-xs leading-5 text-ink-2 [overflow-wrap:anywhere]">
            {[...found].slice(0, limit).join(", ")}
            <More than={Math.min(found.size, limit)} total={total} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function More({ than, total }: { than: number; total: number }) {
  if (total <= than) return null;
  const left = (total - than).toLocaleString("en-AU");
  return <span className="font-sans">{than > 0 ? ` and ${left} more` : total === 1 ? "Hidden" : `${left}, all hidden`}</span>;
}
