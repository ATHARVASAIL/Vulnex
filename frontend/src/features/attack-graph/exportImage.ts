import type { GraphNode, GraphRelationship } from "../../api/types";
import { SEVERITY_HEX } from "../../lib/severity";
import { VALIDATION_META, VALIDATION_STATUSES } from "../../lib/severity";
import { EDGE_STYLE, NODE_TYPE_LABEL, REL_LABEL, STATUS_HEX } from "./graphMeta";
import { NODE_H, NODE_W, type Positions } from "./layout";

const PAD = 40;
const HEADER = 70;
const LEGEND = 64;
const FONT = "Inter, ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif";

/** Escapes text for SVG: labels come from scanner data and analysts. */
export function xml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;")
    // Characters XML 1.0 can't carry (they would make the file unreadable).
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]/g, "");
}

function clip(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

export interface ExportInput {
  title: string;
  nodes: GraphNode[];
  rels: GraphRelationship[];
  positions: Positions;
  highlight?: { nodes: Set<string>; rels: Set<string> } | null;
  generatedAt?: Date;
}

/** A self-contained SVG of the graph as filtered, with a legend and the
 *  "potential, not proof" notice. Pure: same input → same output. */
export function buildSvg({ title, nodes, rels, positions, highlight, generatedAt = new Date() }: ExportInput): string {
  const placed = nodes.filter((n) => positions[n.id]);
  const xs = placed.map((n) => positions[n.id]!.x);
  const ys = placed.map((n) => positions[n.id]!.y);
  const minX = Math.min(0, ...xs);
  const minY = Math.min(0, ...ys);
  const width = Math.max(640, Math.max(0, ...xs) - minX + NODE_W + PAD * 2);
  const height = Math.max(0, ...ys) - minY + NODE_H + PAD * 2 + HEADER + LEGEND;
  const ox = PAD - minX;
  const oy = PAD + HEADER - minY;
  const dim = (on: boolean) => (highlight && !on ? ' opacity="0.18"' : "");
  const at = (id: string) => positions[id]!;
  const byId = new Map(placed.map((n) => [n.id, n]));

  const out: string[] = [];
  out.push(
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" font-family="${xml(FONT)}">`,
    `<rect width="100%" height="100%" fill="#070C18"/>`,
    "<defs>",
    ...VALIDATION_STATUSES.map(
      (s) => `<marker id="arrow-${s}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${STATUS_HEX[s]}"/></marker>`,
    ),
    "</defs>",
    `<text x="${PAD}" y="${PAD}" fill="#E6ECF6" font-size="18" font-weight="600">${xml(clip(title, 120))}</text>`,
    `<text x="${PAD}" y="${PAD + 22}" fill="#91A0BD" font-size="12">Potential attack paths — relationships show how far each step has been verified. Nothing here states that an attack was carried out. Exported ${xml(generatedAt.toISOString().slice(0, 16).replace("T", " "))} UTC.</text>`,
  );

  for (const r of rels) {
    if (!byId.has(r.source) || !byId.has(r.target)) continue;
    const s = at(r.source);
    const t = at(r.target);
    const x1 = s.x + ox + NODE_W;
    const y1 = s.y + oy + NODE_H / 2;
    let x2 = t.x + ox;
    const y2 = t.y + oy + NODE_H / 2;
    let path: string;
    if (x2 > x1) {
      const mid = (x1 + x2) / 2;
      path = `M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`;
    } else {
      // Backwards edge (cycle): loop below the nodes.
      x2 = t.x + ox + NODE_W / 2;
      const low = Math.max(y1, y2) + NODE_H;
      path = `M${x1},${y1} C${x1 + 60},${low} ${x2},${low + 40} ${x2},${t.y + oy + NODE_H}`;
    }
    const st = EDGE_STYLE[r.effective_status];
    const on = !highlight || highlight.rels.has(r.id);
    out.push(
      `<path d="${path}" fill="none" stroke="${STATUS_HEX[r.effective_status]}" stroke-width="${on && highlight ? st.width + 1 : st.width}"${st.dash ? ` stroke-dasharray="${st.dash}"` : ""} marker-end="url(#arrow-${r.effective_status})"${dim(on)}/>`,
    );
    const lx = (x1 + x2) / 2;
    const ly = (y1 + y2) / 2 - 6;
    const label = `${r.effective_status === "ai_suggested" ? "AI · " : ""}${REL_LABEL[r.relationship_type]}`;
    out.push(
      `<text x="${lx}" y="${ly}" fill="#91A0BD" font-size="10" text-anchor="middle"${dim(on)}>${xml(label)}</text>`,
    );
  }

  for (const n of placed) {
    const p = at(n.id);
    const x = p.x + ox;
    const y = p.y + oy;
    const on = !highlight || highlight.nodes.has(n.id);
    const sev = n.finding?.severity;
    const accent = sev ? SEVERITY_HEX[sev] : n.is_sensitive_resource ? "#EF4444" : n.is_entry_point ? "#38BDF8" : "#2C3E62";
    const sub = [
      NODE_TYPE_LABEL[n.node_type],
      n.is_entry_point ? "entry point" : "",
      n.is_sensitive_resource ? "sensitive" : "",
      n.finding && !n.finding.live ? n.finding.status.replace("_", " ") : "",
    ]
      .filter(Boolean)
      .join(" · ");
    out.push(
      `<g${dim(on)}>`,
      `<rect x="${x}" y="${y}" width="${NODE_W}" height="${NODE_H}" rx="9" fill="#0C1425" stroke="${on && highlight ? "#E6ECF6" : "#2C3E62"}" stroke-width="${on && highlight ? 2 : 1}"/>`,
      `<rect x="${x}" y="${y}" width="5" height="${NODE_H}" rx="2" fill="${accent}"/>`,
      `<text x="${x + 16}" y="${y + 28}" fill="#E6ECF6" font-size="13" font-weight="500">${xml(clip(n.label, 30))}</text>`,
      `<text x="${x + 16}" y="${y + 50}" fill="#91A0BD" font-size="11">${xml(clip(sub, 38))}</text>`,
      "</g>",
    );
  }

  // Legend: every status with its line pattern, not colour alone.
  const ly = height - LEGEND + 18;
  let lx = PAD;
  for (const s of VALIDATION_STATUSES) {
    const st = EDGE_STYLE[s];
    out.push(
      `<line x1="${lx}" y1="${ly}" x2="${lx + 34}" y2="${ly}" stroke="${STATUS_HEX[s]}" stroke-width="${st.width}"${st.dash ? ` stroke-dasharray="${st.dash}"` : ""}/>`,
      `<text x="${lx + 42}" y="${ly + 4}" fill="#E6ECF6" font-size="12">${xml(VALIDATION_META[s].label)}</text>`,
    );
    lx += 190;
  }
  out.push(
    `<text x="${PAD}" y="${ly + 26}" fill="#606F8D" font-size="11">Arrows point the way an attacker could move. A path is only as strong as its weakest relationship. AI suggestions are hypotheses.</text>`,
    "</svg>",
  );
  return out.join("\n");
}

function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function safeFileName(s: string): string {
  return (s.replace(/[^\w.-]+/g, "-").replace(/^-+|-+$/g, "") || "attack-graph").slice(0, 80);
}

export function downloadSvg(svg: string, base: string) {
  download(new Blob([svg], { type: "image/svg+xml" }), `${safeFileName(base)}.svg`);
}

/** Renders the SVG onto a canvas (2× for sharpness) and downloads a PNG. */
export function downloadPng(svg: string, base: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const width = Number(/width="(\d+(?:\.\d+)?)"/.exec(svg)?.[1] ?? 1200);
    const height = Number(/height="(\d+(?:\.\d+)?)"/.exec(svg)?.[1] ?? 800);
    // Browsers cap canvas size; scale down huge graphs instead of failing.
    const scale = Math.min(2, Math.sqrt(32_000_000 / Math.max(1, width * height)), 16_000 / Math.max(width, height));
    const img = new Image();
    const url = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml" }));
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(width * scale));
      canvas.height = Math.max(1, Math.round(height * scale));
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        URL.revokeObjectURL(url);
        reject(new Error("This browser can't draw the image."));
        return;
      }
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0);
      URL.revokeObjectURL(url);
      canvas.toBlob((blob) => {
        if (!blob) {
          reject(new Error("The image could not be created."));
          return;
        }
        download(blob, `${safeFileName(base)}.png`);
        resolve();
      }, "image/png");
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error("The image could not be created."));
    };
    img.src = url;
  });
}
