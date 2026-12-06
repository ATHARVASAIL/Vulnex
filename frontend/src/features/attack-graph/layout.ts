import type { GraphNode, GraphRelationship } from "../../api/types";

export const NODE_W = 230;
export const NODE_H = 70;
const GAP_X = 110;
const GAP_Y = 30;

export type Positions = Record<string, { x: number; y: number }>;

// Within a column, entry points first and impact last when nothing else decides.
const TYPE_ORDER: Record<string, number> = {
  entry_point: 0,
  domain: 1,
  host: 2,
  asset: 3,
  api: 4,
  endpoint: 5,
  user_role: 6,
  auth_boundary: 7,
  trust_boundary: 8,
  vulnerability: 9,
  sensitive_resource: 10,
  impact: 11,
};

/**
 * Deterministic left-to-right layout (same data → same picture, so exported
 * images are stable): each node's column is the longest chain of edges
 * leading to it (cycles are cut by bounding the passes), then one barycentre
 * sweep orders each column by its neighbours to reduce crossings.
 */
export function layoutGraph(nodes: GraphNode[], rels: GraphRelationship[]): Positions {
  const ids = new Set(nodes.map((n) => n.id));
  const edges = rels.filter((r) => ids.has(r.source) && ids.has(r.target) && r.source !== r.target);
  const rank = new Map<string, number>(nodes.map((n) => [n.id, 0]));
  const passes = Math.min(nodes.length, 40);
  for (let i = 0; i < passes; i++) {
    let changed = false;
    for (const e of edges) {
      const want = (rank.get(e.source) ?? 0) + 1;
      if (want > (rank.get(e.target) ?? 0) && want <= passes) {
        rank.set(e.target, want);
        changed = true;
      }
    }
    if (!changed) break;
  }
  // Compress empty columns.
  const used = [...new Set(rank.values())].sort((a, b) => a - b);
  const col = new Map(used.map((r, i) => [r, i]));
  const columns = new Map<number, GraphNode[]>();
  for (const n of nodes) {
    const c = col.get(rank.get(n.id) ?? 0) ?? 0;
    columns.set(c, [...(columns.get(c) ?? []), n]);
  }
  const order = new Map<string, number>();
  const sorted = [...columns.keys()].sort((a, b) => a - b);
  const preds = new Map<string, string[]>();
  for (const e of edges) preds.set(e.target, [...(preds.get(e.target) ?? []), e.source]);
  for (const c of sorted) {
    const items = columns.get(c)!;
    items.sort((a, b) => {
      const ba = barycentre(a.id, preds, order);
      const bb = barycentre(b.id, preds, order);
      if (ba !== bb) return ba - bb;
      const t = (TYPE_ORDER[a.node_type] ?? 99) - (TYPE_ORDER[b.node_type] ?? 99);
      return t || a.label.localeCompare(b.label) || a.id.localeCompare(b.id);
    });
    items.forEach((n, i) => order.set(n.id, i));
  }
  const tallest = Math.max(1, ...[...columns.values()].map((l) => l.length));
  const pos: Positions = {};
  for (const c of sorted) {
    const items = columns.get(c)!;
    const offset = ((tallest - items.length) * (NODE_H + GAP_Y)) / 2;
    items.forEach((n, i) => {
      pos[n.id] = { x: c * (NODE_W + GAP_X), y: offset + i * (NODE_H + GAP_Y) };
    });
  }
  return pos;
}

function barycentre(id: string, preds: Map<string, string[]>, order: Map<string, number>): number {
  const ps = (preds.get(id) ?? []).map((p) => order.get(p)).filter((x): x is number => x !== undefined);
  return ps.length ? ps.reduce((a, b) => a + b, 0) / ps.length : Number.MAX_SAFE_INTEGER;
}
