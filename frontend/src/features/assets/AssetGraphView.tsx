import "@xyflow/react/dist/style.css";

import { Background, Controls, Handle, MarkerType, MiniMap, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import clsx from "clsx";
import { Network } from "lucide-react";
import { useMemo } from "react";
import { useNavigate } from "react-router";

import { assets as api } from "../../api/endpoints";
import type { AssetGraph } from "../../api/types";
import { Card, EmptyState, ErrorState, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";
import { ASSET_TYPE_LABEL, RELATIONSHIP_LABEL } from "../../lib/labels";
import { SEVERITY_HEX } from "../../lib/severity";
import { ASSET_ICON } from "../../lib/assetIcons";
import { layoutGraph, NODE_H, NODE_W } from "./graphLayout";

type GraphNodeData = AssetGraph["nodes"][number];

const CRIT_BORDER: Record<GraphNodeData["business_criticality"], string> = {
  critical: "border-l-sev-critical",
  high: "border-l-sev-high",
  medium: "border-l-sev-medium",
  low: "border-l-sev-low",
};

function AssetNode({ data }: NodeProps<Node<GraphNodeData>>) {
  const Icon = ASSET_ICON[data.asset_type];
  const top = (["critical", "high", "medium", "low", "info"] as const).find((s) => data.findings[s] > 0);
  return (
    <div
      className={clsx(
        "flex h-full flex-col justify-center rounded-lg border border-l-4 border-line-strong bg-navy-900 px-3 py-2 shadow-card",
        CRIT_BORDER[data.business_criticality],
      )}
      style={{ width: NODE_W, height: NODE_H }}
      title={`${ASSET_TYPE_LABEL[data.asset_type]} · ${data.business_criticality} criticality`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-line-strong" />
      <div className="flex items-center gap-2">
        <Icon size={15} className="shrink-0 text-accent" />
        <span className="truncate text-sm font-medium text-ink">{data.name}</span>
      </div>
      <div className="mt-1 flex items-center justify-between text-[11px] text-ink-faint">
        <span>
          {ASSET_TYPE_LABEL[data.asset_type]}
          {data.exposure === "internet" && <span className="ml-1 text-sev-high">· internet</span>}
        </span>
        {data.findings_total > 0 && (
          <span className="tabular rounded px-1.5 font-medium text-navy-950" style={{ background: top ? SEVERITY_HEX[top] : undefined }}>
            {data.findings_total}
          </span>
        )}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-line-strong" />
    </div>
  );
}

const nodeTypes = { asset: AssetNode };

// Passed to an SVG fill attribute, where CSS variables are not resolved.
const MINIMAP_NODE = "rgba(56, 189, 248, 0.55)";

export function AssetGraphView({ assessmentId }: { assessmentId: string }) {
  const navigate = useNavigate();
  const res = useApi(`asset-graph:${assessmentId}`, (s) => api.graph(assessmentId, s));
  const g = res.data?.assessment_id === assessmentId ? res.data : undefined;

  const { nodes, edges } = useMemo(() => {
    if (!g) return { nodes: [] as Node<GraphNodeData>[], edges: [] as Edge[] };
    const pos = layoutGraph(g.nodes);
    return {
      nodes: g.nodes.map((n) => ({ id: n.id, type: "asset", position: pos[n.id]!, data: n, draggable: true })),
      edges: g.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: RELATIONSHIP_LABEL[e.relationship_type],
        markerEnd: { type: MarkerType.ArrowClosed, color: "rgb(var(--border-strong))" },
        style: { stroke: "rgb(var(--border-strong))" },
        labelStyle: { fill: "rgb(var(--text-muted))", fontSize: 11 },
        labelBgStyle: { fill: "rgb(var(--surface-1))" },
      })),
    };
  }, [g]);

  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!g) return <Skeleton className="h-[34rem] rounded-xl" />;
  if (g.nodes.length === 0) {
    return (
      <Card>
        <EmptyState icon={<Network size={22} />} title="No assets in this assessment yet" />
      </Card>
    );
  }
  return (
    <Card bodyClassName="p-0" title="Relationship map" subtitle={`${g.nodes.length} assets · ${g.edges.length} relationships · click an asset to open it`}>
      {g.truncated && <p className="px-5 pt-3 text-xs text-sev-medium">Showing the first 500 assets.</p>}
      {g.edges.length === 0 && (
        <p className="px-5 pt-3 text-xs text-ink-muted">No relationships recorded yet. Add them from an asset's page (e.g. a domain hosts an application).</p>
      )}
      <div className="h-[34rem]" data-testid="asset-graph">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          minZoom={0.2}
          maxZoom={1.75}
          proOptions={{ hideAttribution: true }}
          nodesConnectable={false}
          onNodeClick={(_, n) => navigate(`/assets/${n.id}`)}
          colorMode="dark"
      style={{ ["--xy-background-color" as string]: "transparent" }}
        >
          <Background color="rgb(var(--border))" gap={22} />
          <Controls showInteractive={false} />
          <MiniMap pannable zoomable nodeColor={MINIMAP_NODE} maskColor="rgb(7 12 24 / 0.7)" />
        </ReactFlow>
      </div>
      <div className="flex flex-wrap gap-4 border-t border-line/70 px-5 py-3 text-[11px] text-ink-faint">
        <span>Left border = business criticality</span>
        <span>Badge = open findings (colour = highest severity)</span>
        <span>Layout: domains → subdomains → hosts/IPs → applications → APIs → endpoints</span>
      </div>
    </Card>
  );
}
