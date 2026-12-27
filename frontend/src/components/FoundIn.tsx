import { useState } from "react";
import type { FilePart } from "../types";
import { Kinds } from "./ui";

const FIRST = 5;

/** The sheets, pages, messages or attachments of a file that hold something, most first. */
export function FoundIn({ parts, total }: { parts: FilePart[]; total: number }) {
  const [isOpen, setIsOpen] = useState(false);
  const shown = isOpen ? parts : parts.slice(0, FIRST);
  return (
    <>
      <ul className="divide-y divide-rule border-y border-rule text-sm">
        {shown.map((part) => (
          <li key={part.name} className="py-2">
            <span className="block font-medium text-ink [overflow-wrap:anywhere]">{part.name}</span>
            <span className="block text-xs text-muted">
              <Kinds ids={Object.keys(part.counts)} counts={part.counts} />
            </span>
          </li>
        ))}
      </ul>
      {total > shown.length && (
        <p className="mt-1.5 text-xs text-muted">
          And {(total - shown.length).toLocaleString("en-AU")} more.{" "}
          {!isOpen && parts.length > FIRST && (
            <button type="button" onClick={() => setIsOpen(true)} className="font-medium text-accent hover:underline">
              {parts.length === total ? "Show all" : `Show the first ${parts.length}`}
            </button>
          )}
        </p>
      )}
    </>
  );
}
