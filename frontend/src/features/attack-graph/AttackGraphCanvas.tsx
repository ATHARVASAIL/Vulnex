import "@xyflow/react/dist/style.css";

import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
  type NodeProps,
} from "@xyflow/react";
import clsx from "clsx";
import { useCallback, useEffect, useMemo, useState, type MutableRefObject } from "react";

import type { GraphNode, GraphRelationship } from "../../api/types";
import { FINDING_STATUS_LABEL, SEVERITY_HEX, SEVERITY_LABEL, VALIDATION_META } from "../../lib/severity";
import { EDGE_STYLE, NODE_ICON, NODE_TYPE_LABEL, REL_LABEL, STATUS_HEX } from "./graphMeta";
import { NODE_H, NODE_W, type Positions } from "./layout";

export type Selection = { kind: "node" | "rel"; id: string } | null;

interface NodeData extends Record<string, unknown> {
  node: GraphNode;
  dim: boolean;
  match: boolean;
  selected: boolean;
}

function GraphNodeCard({ data }: NodeProps<Node<NodeData>>) {
  const n = data.node;
  const Icon = NODE_ICON[n.node_type];
  const sev = n.finding?.severity;
  const notLive = n.finding && !n.finding.live;
  return (
    <div
      className={clsx(
        "flex h-full flex-col justify-center rounded-lg border border-l-4 bg-navy-900 px-3 py-2 shadow-card transition-opacity",
        data.selected ? "border-ink" : data.match ? "border-accent" : "border-line-strong",
        data.match && "ring-2 ring-accent/60",
        (data.dim || notLive) && "opacity-30",
      )}
      style={{
        width: NODE_W,
        height: NODE_H,
        borderLeftColor: sev
          ? SEVERITY_HEX[sev]
          : n.is_sensitive_resource
            ? "#EF4444"
            : n.is_entry_point
              ? "#38BDF8"
              : undefined,
      }}
      title={`${NODE_TYPE_LABEL[n.node_type]}: ${n.label}`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-line-strong" />
      <div className="flex items-center gap-2">
        <Icon size={15} className={clsx("shrink-0", sev ? "text-ink" : "text-accent")} aria-hidden />
        <span className="truncate text-[13px] font-medium text-ink">{n.label}</span>
      </div>
      <div className="mt-1 flex items-center gap-1.5 overflow-hidden text-[11px] text-ink-faint">
        <span className="truncate">{NODE_TYPE_LABEL[n.node_type]}</span>
        {n.is_entry_point && <span className="rounded bg-accent/15 px-1 text-accent">entry</span>}
        {n.is_sensitive_resource && <span className="rounded bg-sev-critical/15 px-1 text-sev-critical">sensitive</span>}
        {sev && (
          <span className="rounded px-1 font-medium text-navy-950" style={{ background: SEVERITY_HEX[sev] }}>
            {SEVERITY_LABEL[sev]}
          </span>
        )}
        {notLive && <span className="text-ink-muted">{FINDING_STATUS_LABEL[n.finding!.status]}</span>}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-line-strong" />
    </div>
  );
}

const nodeTypes = { graph: GraphNodeCard };

// Big graphs: only elements in view are rendered, and edge labels (thousands of
// text boxes) are drawn only for the selected or highlighted relationships.
// Status stays readable from the line pattern and the legend.
export const RENDER_VISIBLE_ONLY_ABOVE = 300;
export const EDGE_LABELS_UP_TO = 600;

interface Props {
  nodes: GraphNode[];
  rels: GraphRelationship[];
  positions: Positions;
  highlight: { nodes: Set<string>; rels: Set<string> } | null;
  matches: Set<string>;
  selected: Selection;
  onSelect: (s: Selection) => void;
  focus: { id: string; nonce: number } | null;
  positionsRef: MutableRefObject<(() => Positions) | null>;
}

function Canvas({ nodes, rels, positions, highlight, matches, selected, onSelect, focus, positionsRef }: Props) {
  const flow = useReactFlow();
  // Positions the analyst dragged to (kept while the page is open; not saved).
  const [dragged, setDragged] = useState<Positions>({});

  const rfNodes = useMemo<Node<NodeData>[]>(
    () =>
      nodes.map((n) => ({
        id: n.id,
        type: "graph",
        position: dragged[n.id] ?? positions[n.id] ?? { x: 0, y: 0 },
        data: {
          node: n,
          dim: !!highlight && !highlight.nodes.has(n.id),
          match: matches.has(n.id),
          selected: selected?.kind === "node" && selected.id === n.id,
        },
        width: NODE_W,
        height: NODE_H,
        ariaLabel: `${NODE_TYPE_LABEL[n.node_type]}: ${n.label}`,
      })),
    [nodes, positions, dragged, highlight, matches, selected],
  );

  const rfEdges = useMemo<Edge[]>(
    () => {
      const labels = rels.length <= EDGE_LABELS_UP_TO;
      return rels.map((r) => {
        const st = EDGE_STYLE[r.effective_status];
        const on = !highlight || highlight.rels.has(r.id);
        const isSel = selected?.kind === "rel" && selected.id === r.id;
        const color = STATUS_HEX[r.effective_status];
        const showLabel = labels || isSel || (!!highlight && on);
        return {
          id: r.id,
          source: r.source,
          target: r.target,
          label: showLabel ? `${r.effective_status === "ai_suggested" ? "AI · " : ""}${REL_LABEL[r.relationship_type]}` : undefined,
          ariaLabel: `${REL_LABEL[r.relationship_type]} — ${VALIDATION_META[r.effective_status].label}`,
          markerEnd: { type: MarkerType.ArrowClosed, color },
          style: {
            stroke: color,
            strokeWidth: st.width + (isSel ? 1.5 : highlight && on ? 1 : 0),
            strokeDasharray: st.dash,
            opacity: on ? 1 : 0.15,
          },
          labelStyle: { fill: isSel ? "#E6ECF6" : "#91A0BD", fontSize: 11 },
          labelBgStyle: { fill: "#0C1425", opacity: on ? 1 : 0.3 },
          interactionWidth: 18,
        };
      });
    },
    [rels, highlight, selected],
  );

  const onNodesChange = useCallback((changes: NodeChange<Node<NodeData>>[]) => {
    // Keyboard selection (Tab to a node, Enter) arrives as a select change.
    const picked = changes.find((c) => c.type === "select" && c.selected);
    if (picked && picked.type === "select") onSelect({ kind: "node", id: picked.id });
    const moved = changes.filter((c) => c.type === "position" && c.position);
    if (!moved.length) return;
    setDragged((prev) => {
      const next = { ...prev };
      for (const c of moved) if (c.type === "position" && c.position) next[c.id] = c.position;
      return next;
    });
  }, [onSelect]);

  const onEdgesChange = useCallback(
    (changes: EdgeChange<Edge>[]) => {
      const picked = changes.find((c) => c.type === "select" && c.selected);
      if (picked && picked.type === "select") onSelect({ kind: "rel", id: picked.id });
    },
    [onSelect],
  );

  useEffect(() => {
    positionsRef.current = () => {
      const out: Positions = {};
      for (const n of nodes) out[n.id] = dragged[n.id] ?? positions[n.id] ?? { x: 0, y: 0 };
      return out;
    };
  }, [nodes, positions, dragged, positionsRef]);

  // A different set of nodes (filters, "only nodes on paths") is fitted into
  // view; edits and highlights keep the current view.
  const signature = useMemo(() => nodes.map((n) => n.id).join(","), [nodes]);
  useEffect(() => {
    const frame = requestAnimationFrame(() => void flow.fitView());
    return () => cancelAnimationFrame(frame);
  }, [signature, flow]);

  useEffect(() => {
    if (!focus) return;
    const p = dragged[focus.id] ?? positions[focus.id];
    if (p) void flow.setCenter(p.x + NODE_W / 2, p.y + NODE_H / 2, { zoom: 1.1, duration: 400 });
    // Only when a new focus is requested.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus?.nonce]);

  return (
    <ReactFlow
      nodes={rfNodes}
      edges={rfEdges}
      nodeTypes={nodeTypes}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      onlyRenderVisibleElements={nodes.length > RENDER_VISIBLE_ONLY_ABOVE}
      onNodeClick={(_, n) => onSelect({ kind: "node", id: n.id })}
      onEdgeClick={(_, e) => onSelect({ kind: "rel", id: e.id })}
      onPaneClick={() => onSelect(null)}
      fitView
      minZoom={0.1}
      maxZoom={2}
      nodesConnectable={false}
      elementsSelectable
      proOptions={{ hideAttribution: true }}
      colorMode="dark"
      style={{ ["--xy-background-color" as string]: "transparent" }}
    >
      <Background color="rgb(var(--border))" gap={22} />
      <Controls showInteractive={false} />
      <MiniMap
        pannable
        zoomable
        nodeColor={(n) => {
          const d = n.data as NodeData;
          return d.node.finding ? SEVERITY_HEX[d.node.finding.severity] : "rgba(56, 189, 248, 0.55)";
        }}
        maskColor="rgb(7 12 24 / 0.7)"
      />
    </ReactFlow>
  );
}

export default function AttackGraphCanvas(props: Props) {
  return (
    <ReactFlowProvider>
      <Canvas {...props} />
    </ReactFlowProvider>
  );
}
