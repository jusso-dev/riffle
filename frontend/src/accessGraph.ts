import type { BlastRadiusGraph, BlastRadiusNode } from "./types";

/** One box. Someone can appear twice: once granted access directly, and once through a group. */
export interface AccessBox {
  key: string;
  node: BlastRadiusNode;
  /** The repository of an item, or null for anyone who has access. */
  repository: string | null;
}

export interface AccessLine {
  key: string;
  from: string;
  to: string;
  labels: string[];
  kind: "grant" | "membership";
}

export interface AccessColumn {
  role: "members" | "granted" | "items";
  boxes: AccessBox[];
  /** How many more belong here but are not drawn. */
  hidden: number;
}

export interface AccessLayout {
  /** From left to right. Lines only ever join neighbouring columns. */
  columns: AccessColumn[];
  lines: AccessLine[];
}

export interface AccessFocus {
  identityId?: string | null;
  assetId?: string | null;
  /** Narrows an unfocused graph to these people and groups. */
  includes?: (node: BlastRadiusNode) => boolean;
  query?: string;
}

const MAX_DEPTH = 4;
const ASSET_PREFIX = "asset:";

export const assetNodeId = (assetId: string) => (assetId.startsWith(ASSET_PREFIX) ? assetId : `${ASSET_PREFIX}${assetId}`);
export const assetIdOf = (nodeId: string) => (nodeId.startsWith(ASSET_PREFIX) ? nodeId.slice(ASSET_PREFIX.length) : nodeId);

function group<T>(entries: T[], keyOf: (entry: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const entry of entries) {
    const key = keyOf(entry);
    const known = groups.get(key);
    if (known) known.push(entry);
    else groups.set(key, [entry]);
  }
  return groups;
}

/** People outside the organisation come first, because they matter most if a column is cut short. */
function concern(node: BlastRadiusNode): number {
  return node.kind === "anonymous" ? 2 : node.kind === "external" ? 1 : 0;
}

/**
 * Arranges who can reach what as columns: members, then whoever was granted access, then the items.
 * Every line is one real membership or grant, so nothing appears to pass through a box it does not.
 */
export function layoutAccess(graph: BlastRadiusGraph, focus: AccessFocus = {}, limit = 12): AccessLayout {
  const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
  const grants = graph.edges.filter((edge) => edge.relation === "granted-access" && nodes.has(edge.from) && nodes.has(edge.to));
  const memberships = graph.edges.filter((edge) => edge.relation === "member-of" && nodes.has(edge.from) && nodes.has(edge.to));
  const membersOf = group(memberships, (edge) => edge.to);
  const repositoryOf = new Map(
    graph.edges.filter((edge) => edge.relation === "contains").map((edge) => [edge.to, nodes.get(edge.from)?.label ?? null]),
  );

  // With an identity in focus, only it and the groups it belongs to are relevant.
  let onlyThrough: Set<string> | null = null;
  if (focus.identityId) {
    const groupsOf = group(memberships, (edge) => edge.from);
    onlyThrough = new Set([focus.identityId]);
    for (const id of onlyThrough) for (const edge of groupsOf.get(id) ?? []) onlyThrough.add(edge.to);
  }

  let shown = grants.filter((edge) => !onlyThrough || onlyThrough.has(edge.from));
  if (focus.assetId) shown = shown.filter((edge) => edge.to === assetNodeId(focus.assetId!));
  if (!focus.identityId && !focus.assetId) {
    if (focus.includes) shown = shown.filter((edge) => focus.includes!(nodes.get(edge.from)!));
    const query = focus.query?.trim().toLowerCase();
    if (query) {
      const matching = new Set(
        shown
          .filter((edge) => [nodes.get(edge.from)!.label, nodes.get(edge.to)!.label, repositoryOf.get(edge.to) ?? ""].some((text) => text.toLowerCase().includes(query)))
          .map((edge) => edge.to),
      );
      shown = shown.filter((edge) => matching.has(edge.to));
    }
  }

  const items = [...new Set(shown.map((edge) => edge.to))]
    .map((id) => nodes.get(id)!)
    .sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0) || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  // Hiding a single row would take as much room as showing it.
  const cap = (total: number) => (total === limit + 1 ? total : limit);
  const columns: AccessColumn[] = [
    {
      role: "items",
      boxes: items.slice(0, cap(items.length)).map((node) => ({ key: `items/${node.id}`, node, repository: repositoryOf.get(node.id) ?? null })),
      hidden: Math.max(0, items.length - cap(items.length)),
    },
  ];
  const lines: AccessLine[] = [];

  // Adds the column to the left of the last one, holding everyone those boxes lead back to.
  const addColumn = (role: "granted" | "members", links: Array<{ from: string; to: string; label: string }>) => {
    const right = new Map(columns[columns.length - 1]!.boxes.map((box, row) => [box.node.id, { key: box.key, row }]));
    const joined = links.filter((link) => right.has(link.to));
    const byPerson = [...group(joined, (link) => link.from)].map(([id, own]) => ({
      node: nodes.get(id)!,
      own,
      // Sitting level with what they lead to keeps lines short and crossings few.
      position: own.reduce((sum, link) => sum + right.get(link.to)!.row, 0) / own.length,
    }));
    if (byPerson.length === 0) return false;

    const kept = byPerson
      .sort((a, b) => concern(b.node) - concern(a.node) || b.own.length - a.own.length || a.node.label.localeCompare(b.node.label))
      .slice(0, cap(byPerson.length))
      .sort((a, b) => a.position - b.position || concern(b.node) - concern(a.node) || a.node.label.localeCompare(b.node.label));
    const depth = columns.length;
    columns.push({
      role,
      boxes: kept.map(({ node }) => ({ key: `${depth}/${node.id}`, node, repository: null })),
      hidden: byPerson.length - kept.length,
    });
    for (const { node, own } of kept) {
      for (const [to, same] of group(own, (link) => link.to)) {
        lines.push({
          key: `${depth}/${node.id}>${to}`,
          from: `${depth}/${node.id}`,
          to: right.get(to)!.key,
          labels: [...new Set(same.map((link) => link.label))],
          kind: role === "granted" ? "grant" : "membership",
        });
      }
    }
    return true;
  };

  if (addColumn("granted", shown)) {
    for (let depth = 1; depth <= MAX_DEPTH; depth++) {
      const parents = columns[columns.length - 1]!.boxes.map((box) => box.node.id);
      const links = parents
        .flatMap((id) => membersOf.get(id) ?? [])
        .filter((edge) => !onlyThrough || onlyThrough.has(edge.from))
        .map((edge) => ({ from: edge.from, to: edge.to, label: edge.label }));
      if (!addColumn("members", links)) break;
    }
  }

  return { columns: columns.reverse(), lines };
}
