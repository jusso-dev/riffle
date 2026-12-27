import { AlertTriangle } from "lucide-react";
import type { RemediationCommand } from "../types";
import { Command } from "./ui";

/** One suggested fix: words to follow, or a command with what it would break. */
export function RemediationStep({ step }: { step: RemediationCommand }) {
  return (
    <div className="space-y-2 py-3 text-sm text-ink-2">
      <p className="text-sm font-semibold text-ink">
        {step.title} <span className="text-xs font-normal text-muted">({step.platform})</span>
      </p>
      {step.warning && (
        <p className="flex items-start gap-1.5 rounded-md bg-warn-soft px-2.5 py-2 font-medium text-warn">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          {step.warning}
        </p>
      )}
      {step.language === "text" ? <p className="whitespace-pre-line">{step.command}</p> : <Command label="Check it, then run it yourself" command={step.command} />}
      {step.notes && <p>{step.notes}</p>}
    </div>
  );
}
