import type { AttackGraph, AttackPath, GraphNode, GraphRelationship } from "../../api/types";
import type { Severity, ValidationStatus } from "../../lib/severity";

export interface GraphFilters {
  severities: Severity[]; // empty = all
  assetId: string | null;
  statuses: ValidationStatus[]; // empty = all
  showNotLive: boolean;
  pathsOnly: boolean;
}

export const NO_FILTERS: GraphFilters = { severities: [], assetId: null, statuses: [], showNotLive: true, pathsOnly: false };

export function nodeAssetId(n: GraphNode): string | null {
  return n.asset?.id ?? n.finding?.asset_id ?? null;
}

/** Nodes and relationships left after the filters, in the graph's order. */
export function applyFilters(
  g: AttackGraph,
  f: GraphFilters,
  paths: AttackPath[] = [],
): { nodes: GraphNode[]; rels: GraphRelationship[] } {
  let nodes = g.nodes.filter((n) => {
    if (n.finding && !n.finding.live && !f.showNotLive) return false;
    if (f.severities.length && n.finding && !f.severities.includes(n.finding.severity)) return false;
    return true;
  });
  if (f.assetId) {
    // The asset's own nodes, its findings' nodes, and their direct neighbours for context.
    const core = new Set(nodes.filter((n) => nodeAssetId(n) === f.assetId).map((n) => n.id));
    const keep = new Set(core);
    for (const r of g.relationships) {
      if (core.has(r.source)) keep.add(r.target);
      if (core.has(r.target)) keep.add(r.source);
    }
    nodes = nodes.filter((n) => keep.has(n.id));
  }
  if (f.pathsOnly) {
    const onPath = new Set(paths.flatMap((p) => p.node_ids));
    nodes = nodes.filter((n) => onPath.has(n.id));
  }
  const ids = new Set(nodes.map((n) => n.id));
  const rels = g.relationships.filter(
    (r) =>
      ids.has(r.source) && ids.has(r.target) && (f.statuses.length === 0 || f.statuses.includes(r.effective_status)),
  );
  return { nodes, rels };
}

/** Case-insensitive match on the label, the finding ID/title and the asset name. */
export function searchNodes(nodes: GraphNode[], q: string): string[] {
  const needle = q.trim().toLowerCase();
  if (!needle) return [];
  return nodes
    .filter((n) =>
      [n.label, n.finding?.finding_ref, n.finding?.title, n.asset?.name].some((s) => s?.toLowerCase().includes(needle)),
    )
    .map((n) => n.id);
}
