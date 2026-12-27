import { useEffect, useRef, useState } from "react";
import { Check, ChevronsUpDown } from "lucide-react";
import type { WorkspaceOverview } from "../types";

interface WorkspaceSwitcherProps {
  activeId: string;
  workspaces: WorkspaceOverview[];
  canDelete: boolean;
  onOpen: (workspaceId: string) => void;
  onDelete: (workspaceId: string) => void;
}

/** Shows which workspace is open, and opens another by choosing it or typing its name. */
export function WorkspaceSwitcher({ activeId, workspaces, canDelete, onOpen, onDelete }: WorkspaceSwitcherProps) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const ids = [...new Set(["default", ...workspaces.map((w) => w.workspaceId), activeId])];

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    window.addEventListener("pointerdown", onPointerDown);
    return () => window.removeEventListener("pointerdown", onPointerDown);
  }, [open]);

  const choose = (id: string) => {
    setOpen(false);
    setName("");
    onOpen(id);
  };

  return (
    <div
      ref={root}
      className="relative"
      onKeyDown={(event) => {
        if (event.key !== "Escape" || !open) return;
        event.stopPropagation();
        setOpen(false);
        button.current?.focus();
      }}
    >
      <button
        ref={button}
        type="button"
        onClick={() => setOpen((shown) => !shown)}
        aria-expanded={open}
        aria-controls="workspace-list"
        className="flex w-full items-center justify-between gap-2 rounded-md border border-deep-rule bg-deep-2 px-3 py-2 text-left transition-colors duration-150 hover:border-on-deep-muted"
      >
        <span className="min-w-0">
          <span className="block text-2xs text-on-deep-muted">Workspace</span>
          <span className="block truncate text-sm font-medium text-on-deep">{activeId}</span>
        </span>
        <ChevronsUpDown className="size-4 shrink-0 text-on-deep-muted" aria-hidden="true" />
      </button>

      {open && (
        <div
          id="workspace-list"
          className="absolute inset-x-0 top-full z-10 mt-1 rounded-md border border-rule bg-surface p-1 text-sm text-ink shadow-[0_8px_24px_-8px_oklch(24%_0.022_215/0.45)]"
        >
          <ul className="max-h-64 overflow-y-auto">
            {ids.map((id) => {
              const findings = workspaces.find((w) => w.workspaceId === id)?.openFindings ?? 0;
              return (
                <li key={id}>
                  <button
                    type="button"
                    onClick={() => choose(id)}
                    aria-current={id === activeId ? "true" : undefined}
                    className="flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-left hover:bg-sunken"
                  >
                    <Check className={`size-3.5 shrink-0 text-accent ${id === activeId ? "" : "invisible"}`} aria-hidden="true" />
                    <span className="min-w-0 flex-1 truncate">{id}</span>
                    {findings > 0 && <span className="shrink-0 text-xs text-muted tabular-nums">{findings} open</span>}
                  </button>
                </li>
              );
            })}
          </ul>
          <form
            className="mt-1 space-y-1.5 border-t border-rule p-1 pt-2"
            onSubmit={(event) => {
              event.preventDefault();
              choose(name);
            }}
          >
            <input
              type="text"
              value={name}
              onChange={(event) => setName(event.target.value)}
              aria-label="Name of another workspace"
              placeholder="Another workspace"
              className="h-8 w-full rounded-md border border-rule-strong bg-surface px-2 text-sm placeholder:text-muted"
            />
            <button
              type="submit"
              disabled={name.trim() === ""}
              className="h-8 w-full rounded-md border border-rule-strong px-2.5 text-sm font-medium hover:bg-sunken disabled:cursor-not-allowed disabled:opacity-50"
            >
              Open workspace
            </button>
          </form>
          {canDelete && activeId !== "default" && workspaces.some((w) => w.workspaceId === activeId) && (
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onDelete(activeId);
              }}
              className="mt-1 w-full rounded-sm border-t border-rule px-3 py-2 text-left text-sm font-medium text-danger hover:bg-danger-soft"
            >
              Delete {activeId}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
