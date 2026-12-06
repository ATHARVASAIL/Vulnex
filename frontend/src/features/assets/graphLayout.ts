import type { AssetGraph, AssetType } from "../../api/types";

/** Left-to-right layers: what something runs on, then what runs on it.
 *  Front-ends sit left of the APIs they call so "depends on" edges run forwards. */
export const LAYER: Record<AssetType, number> = {
  domain: 0,
  subdomain: 1,
  ip_address: 2,
  host: 2,
  cloud_resource: 2,
  web_application: 3,
  mobile_application: 3,
  api: 4,
  endpoint: 5,
};

export const NODE_W = 220;
export const NODE_H = 72;
const GAP_X = 90;
const GAP_Y = 28;

/** Deterministic layout: same data → same picture, so screenshots in reports are stable. */
export function layoutGraph(nodes: AssetGraph["nodes"]): Record<string, { x: number; y: number }> {
  const layers = new Map<number, AssetGraph["nodes"]>();
  for (const n of nodes) {
    const l = LAYER[n.asset_type];
    layers.set(l, [...(layers.get(l) ?? []), n]);
  }
  const tallest = Math.max(1, ...[...layers.values()].map((l) => l.length));
  // Empty layers are skipped so a domain → application map has no blank columns.
  const column = new Map([...layers.keys()].sort((a, b) => a - b).map((l, i) => [l, i]));
  const pos: Record<string, { x: number; y: number }> = {};
  for (const [l, items] of layers) {
    const sorted = [...items].sort((a, b) => a.name.localeCompare(b.name));
    const offset = ((tallest - sorted.length) * (NODE_H + GAP_Y)) / 2; // centre short columns
    sorted.forEach((n, i) => {
      pos[n.id] = { x: column.get(l)! * (NODE_W + GAP_X), y: offset + i * (NODE_H + GAP_Y) };
    });
  }
  return pos;
}
