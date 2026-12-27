import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { assetIdOf, layoutAccess, type AccessBox, type AccessColumn, type AccessFocus } from "../accessGraph";
import type { BlastRadiusGraph, BlastRadiusNode } from "../types";

const BOX_HEIGHT = 60;
const ROW = 70;
const TOP = 34;

const HEADINGS: Record<AccessColumn["role"], string> = {
  members: "Members",
  granted: "Given access",
  items: "Sensitive items",
};

const KIND_LABELS: Record<BlastRadiusNode["kind"], string> = {
  identity: "Person or account",
  group: "Group",
  role: "Role",
  external: "Outside the organisation",
  anonymous: "Anyone, without signing in",
  repository: "Repository",
  asset: "Item",
  "data-class": "Data",
};

function boxColours(node: BlastRadiusNode): string {
  if (node.kind === "anonymous") return "border-danger-solid bg-danger-soft";
  if (node.kind === "external") return "border-high-solid bg-high-soft";
  if (node.kind === "group" || node.kind === "role") return "border-idle bg-sunken";
  return "border-rule bg-surface";
}

/** Splits "Entra Group: Payroll" so that the box has room for the name itself. */
function naming({ node, repository }: AccessBox): { name: string; detail: string } {
  if (node.kind === "asset") return { name: node.label, detail: repository ?? KIND_LABELS.asset };
  const parts = /^([\w -]{2,24}): (.+)$/.exec(node.label);
  if (node.kind === "anonymous" || node.kind === "external" || !parts) return { name: node.label, detail: KIND_LABELS[node.kind] };
  return { name: parts[2]!, detail: parts[1]! };
}

interface AccessGraphProps {
  graph: BlastRadiusGraph;
  focus: AccessFocus;
  onSelectIdentity: (id: string) => void;
  onSelectAsset: (id: string) => void;
}

/** Who can reach what, drawn so that each line is one membership or one grant. */
export function AccessGraph({ graph, focus, onSelectIdentity, onSelectAsset }: AccessGraphProps) {
  const [active, setActive] = useState<string | null>(null);
  const layout = useMemo(() => layoutAccess(graph, focus), [graph, focus]);
  // Nested groups add columns, so tighten up before the items are pushed out of view.
  const wide = layout.columns.length <= 3;
  const boxWidth = wide ? 264 : 240;
  const gap = wide ? 96 : 50;
  const scroller = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollLeft = scroller.current.scrollWidth;
  }, [layout]);
  const boxes = useMemo(
    () =>
      new Map(
        layout.columns.flatMap((column, index) =>
          column.boxes.map((box, row) => [box.key, { box, left: index * (boxWidth + gap), top: TOP + row * ROW }] as const),
        ),
      ),
    [layout, boxWidth, gap],
  );

  if (layout.lines.length === 0) {
    return (
      <p className="rounded-xl border border-rule bg-surface p-8 text-center text-sm text-muted">
        {focus.identityId || focus.assetId ? "This is not in the drawn part of the graph. Its access is listed below." : "Nothing drawn here matches. The lists below cover everyone."}
      </p>
    );
  }

  // Follow lines both ways from the box under the pointer, so its whole route stands out.
  const related = new Set<string>();
  if (active) {
    const follow = (key: string, ends: "from" | "to") => {
      related.add(key);
      for (const line of layout.lines) {
        if (line[ends] !== key) continue;
        related.add(line.key);
        follow(ends === "from" ? line.to : line.from, ends);
      }
    };
    follow(active, "from");
    follow(active, "to");
  }

  const width = layout.columns.length * boxWidth + (layout.columns.length - 1) * gap;
  const height = TOP + Math.max(...layout.columns.map((column) => column.boxes.length + (column.hidden > 0 ? 0.6 : 0))) * ROW;
  const selected = (box: AccessBox) => box.node.id === focus.identityId || assetIdOf(box.node.id) === assetIdOf(focus.assetId ?? "");

  return (
    <figure className="rounded-xl border border-rule bg-surface">
      <div ref={scroller} className="overflow-x-auto p-5">
        <div className="relative mx-auto" style={{ width, height }}>
          <svg width={width} height={height} className="absolute inset-0" aria-hidden="true">
            {layout.lines.map((line) => {
              const from = boxes.get(line.from)!;
              const to = boxes.get(line.to)!;
              const x1 = from.left + boxWidth;
              const y1 = from.top + BOX_HEIGHT / 2;
              const y2 = to.top + BOX_HEIGHT / 2;
              const middle = (x1 + to.left) / 2;
              const highlighted = related.has(line.key);
              const colour = from.box.node.kind === "anonymous" ? "var(--color-danger-solid)" : from.box.node.kind === "external" ? "var(--color-high-solid)" : highlighted ? "var(--color-accent)" : "var(--color-idle)";
              return (
                <path
                  key={line.key}
                  d={`M ${x1} ${y1} C ${middle} ${y1}, ${middle} ${y2}, ${to.left} ${y2}`}
                  fill="none"
                  stroke={colour}
                  strokeWidth={highlighted ? 2.5 : 1.5}
                  strokeDasharray={line.kind === "membership" ? "4 4" : undefined}
                  opacity={active && !highlighted ? 0.15 : 0.9}
                />
              );
            })}
          </svg>

          {layout.columns.map((column, index) => (
            <div key={index}>
              <div
                className="absolute top-0 text-xs font-semibold text-ink-2"
                style={{ left: index * (boxWidth + gap), width: boxWidth }}
              >
                {column.role === "members" && layout.columns[index + 1]?.role === "members" ? "Members of members" : HEADINGS[column.role]}
              </div>
              {column.hidden > 0 && (
                <div
                  className="absolute text-xs text-muted"
                  style={{ left: index * (boxWidth + gap), top: TOP + column.boxes.length * ROW }}
                >
                  And {column.hidden.toLocaleString("en-AU")} more
                </div>
              )}
            </div>
          ))}

          {[...boxes.values()].map(({ box, left, top }) => {
            const { name, detail } = naming(box);
            return (
              <button
                key={box.key}
                type="button"
                aria-pressed={selected(box)}
                title={`${box.node.label}\n${detail}`}
                onClick={() => (box.node.kind === "asset" ? onSelectAsset(assetIdOf(box.node.id)) : onSelectIdentity(box.node.id))}
                onMouseEnter={() => setActive(box.key)}
                onMouseLeave={() => setActive(null)}
                onFocus={() => setActive(box.key)}
                onBlur={() => setActive(null)}
                className={`absolute flex flex-col justify-center rounded-md border px-3 text-left transition-opacity duration-150 ${boxColours(box.node)} ${
                  selected(box) ? "ring-2 ring-ink" : ""
                } ${active && !related.has(box.key) ? "opacity-40" : ""}`}
                style={{ left, top, width: boxWidth, height: BOX_HEIGHT }}
              >
                <span className="line-clamp-2 w-full text-xs font-medium leading-4 text-ink [overflow-wrap:anywhere]">{name}</span>
                <span className="block w-full truncate text-2xs text-muted">{detail}</span>
              </button>
            );
          })}
        </div>
      </div>
      <figcaption className="border-t border-rule px-5 py-3 text-xs text-muted">
        A solid line is a permission and a dashed line is a membership. Red is anyone without signing in, and orange is someone
        outside the organisation.
        {graph.truncated && " This tenancy is too large to draw in full, so the riskiest items are shown. The lists and exports are complete."}
      </figcaption>
    </figure>
  );
}
