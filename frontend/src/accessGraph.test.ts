import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { layoutAccess, type AccessLayout } from "./accessGraph.js";
import type { BlastRadiusEdge, BlastRadiusGraph, BlastRadiusNode } from "./types.js";

const node = (id: string, kind: BlastRadiusNode["kind"], riskScore?: number): BlastRadiusNode => ({ id, label: id.toUpperCase(), kind, riskScore });
const edge = (from: string, to: string, relation: BlastRadiusEdge["relation"], label = "read"): BlastRadiusEdge => ({
  id: `${from}>${to}:${label}`,
  from,
  to,
  relation,
  label,
});

const graph = {
  nodes: [
    node("ann", "identity"),
    node("bob", "identity"),
    node("anyone", "anonymous"),
    node("staff", "group"),
    node("finance", "group"),
    node("repo:share", "repository"),
    node("asset:pay", "asset", 100),
    node("asset:memo", "asset", 40),
  ],
  edges: [
    edge("repo:share", "asset:pay", "contains"),
    edge("repo:share", "asset:memo", "contains"),
    edge("ann", "finance", "member-of"),
    edge("finance", "staff", "member-of"),
    edge("bob", "staff", "member-of"),
    edge("staff", "asset:pay", "granted-access"),
    edge("anyone", "asset:pay", "granted-access", "link"),
    edge("ann", "asset:memo", "granted-access"),
    edge("ann", "asset:memo", "granted-access", "owner"),
  ],
} as unknown as BlastRadiusGraph;

const shape = (layout: AccessLayout) => layout.columns.map((column) => [column.role, column.boxes.map((box) => box.node.id).sort()]);

describe("access graph layout", () => {
  it("places members, whoever was granted access, and items in order", () => {
    assert.deepEqual(shape(layoutAccess(graph)), [
      ["members", ["ann"]],
      ["members", ["bob", "finance"]],
      ["granted", ["ann", "anyone", "staff"]],
      ["items", ["asset:memo", "asset:pay"]],
    ]);
  });

  it("only joins neighbouring columns, and never draws a repository as if it granted access", () => {
    const { columns, lines } = layoutAccess(graph);
    const columnOf = new Map(columns.flatMap((column, index) => column.boxes.map((box) => [box.key, index] as const)));
    for (const line of lines) assert.equal(columnOf.get(line.to)! - columnOf.get(line.from)!, 1, line.key);
    assert.ok(!columns.some((column) => column.boxes.some((box) => box.node.kind === "repository")));
    assert.equal(columns.at(-1)!.boxes[0]!.repository, "REPO:SHARE");
    assert.deepEqual(lines.find((line) => line.to.endsWith("asset:memo"))!.labels, ["read", "owner"]);
  });

  it("shows only how one person gets in", () => {
    assert.deepEqual(shape(layoutAccess(graph, { identityId: "bob" })), [
      ["members", ["bob"]],
      ["granted", ["staff"]],
      ["items", ["asset:pay"]],
    ]);
  });

  it("accepts an item ID with or without its prefix", () => {
    const plain = layoutAccess(graph, { assetId: "memo" });
    assert.deepEqual(shape(plain), [["granted", ["ann"]], ["items", ["asset:memo"]]]);
    assert.deepEqual(shape(layoutAccess(graph, { assetId: "asset:memo" })), shape(plain));
  });

  it("keeps outsiders when a column is cut short, and says how many are hidden", () => {
    const granted = layoutAccess(graph, {}, 1).columns.find((column) => column.role === "granted")!;
    assert.deepEqual(granted.boxes.map((box) => box.node.id), ["anyone"]);
    assert.equal(granted.hidden, 2);
  });

  it("never hides a single row, which would take as much room as showing it", () => {
    const granted = layoutAccess(graph, {}, 2).columns.find((column) => column.role === "granted")!;
    assert.equal(granted.boxes.length, 3);
    assert.equal(granted.hidden, 0);
  });

  it("copes with groups that contain each other", () => {
    const loop = { ...graph, edges: [...graph.edges, edge("staff", "finance", "member-of")] };
    assert.ok(layoutAccess(loop).columns.length <= 6);
    assert.equal(layoutAccess(loop, { identityId: "bob" }).columns.at(-1)!.boxes.length, 1);
  });
});
