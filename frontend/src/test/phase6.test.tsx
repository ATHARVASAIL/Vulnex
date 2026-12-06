import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type { AttackGraph, AttackPathPage, GraphNode, GraphRelationship, NodeDetail, RelationshipDetail } from "../api/types";
import { App } from "../app/App";
import { Card } from "../components/ui";
import { buildSvg, safeFileName, xml } from "../features/attack-graph/exportImage";
import { applyFilters, NO_FILTERS, searchNodes } from "../features/attack-graph/filters";
import { layoutGraph } from "../features/attack-graph/layout";
import { REAL, assessmentDetail, mockApi } from "./fixtures";

// React Flow measures with DOMMatrixReadOnly, which jsdom lacks.
class DOMMatrixRO {
  m22 = 1;
}
(globalThis as unknown as { DOMMatrixReadOnly: typeof DOMMatrixRO }).DOMMatrixReadOnly ??= DOMMatrixRO;

const now = new Date().toISOString();
const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );

const ASSET = { id: "as-1", name: "docs-api", asset_type: "api" as const, business_criticality: "critical" as const, exposure: "internet" as const };

function node(id: string, label: string, over: Partial<GraphNode> = {}): GraphNode {
  return {
    id,
    node_type: "asset",
    label,
    description: null,
    asset: null,
    finding: null,
    is_entry_point: false,
    is_sensitive_resource: false,
    made_by_builder: true,
    created_at: now,
    updated_at: now,
    ...over,
  };
}

function finding(id: string, ref: string, severity: "critical" | "high" | "medium", over: Partial<NonNullable<GraphNode["finding"]>> = {}) {
  return { id, finding_ref: ref, title: "t", severity, status: "open" as const, live: true, duplicate_of_ref: null, asset_id: "as-1", ...over };
}

function rel(id: string, source: string, target: string, over: Partial<GraphRelationship> = {}): GraphRelationship {
  return {
    id,
    source,
    target,
    relationship_type: "leads_to",
    explanation: "Because of a recorded reason.",
    confidence: "low",
    validation_status: "unverified",
    effective_status: "unverified",
    origin: "rule",
    evidence_count: 0,
    created_by: null,
    validated_by: null,
    validated_at: null,
    ai_analysis_id: null,
    made_by_builder: true,
    created_at: now,
    updated_at: now,
    ...over,
  };
}

const NODES: GraphNode[] = [
  node("n-entry", "docs-api", { node_type: "api", is_entry_point: true, asset: ASSET }),
  node("n-role", "Signed-in user of docs-api", { node_type: "user_role", asset: ASSET }),
  node("n-bola", "VX-0001 · BOLA on documents", { node_type: "vulnerability", finding: finding("v-1", "VX-0001", "high") }),
  node("n-impact", "Potential compromise of docs-api", { node_type: "impact", is_sensitive_resource: true, asset: ASSET }),
  node("n-key", "VX-0002 · Hardcoded key", { node_type: "vulnerability", finding: finding("v-2", "VX-0002", "critical", { asset_id: "as-2" }) }),
  node("n-fixed", "VX-0003 · Old bug", { node_type: "vulnerability", finding: finding("v-3", "VX-0003", "medium", { status: "fixed", live: false }) }),
];
const RELS: GraphRelationship[] = [
  rel("r-1", "n-entry", "n-role", { relationship_type: "authenticates_as" }),
  rel("r-2", "n-role", "n-bola", { relationship_type: "exploits", validation_status: "analyst_validated", effective_status: "analyst_validated", origin: "analyst", made_by_builder: false }),
  rel("r-3", "n-bola", "n-impact", { validation_status: "evidence_confirmed", effective_status: "evidence_confirmed", evidence_count: 1 }),
  rel("r-4", "n-key", "n-impact", { relationship_type: "grants_access_to", validation_status: "ai_suggested", effective_status: "ai_suggested", origin: "ai", made_by_builder: false, explanation: "Hypothesis: the key may be accepted." }),
];
const counts = { evidence_confirmed: 1, analyst_validated: 1, ai_suggested: 1, unverified: 1 };

function graph(over: Partial<AttackGraph> = {}): AttackGraph {
  return {
    assessment_id: "a-1",
    assessment_name: "Portal VAPT",
    nodes: NODES,
    relationships: RELS,
    by_status: counts,
    permissions: { edit: true, validate: true },
    node_limit: 2000,
    relationship_limit: 6000,
    suppressed: 0,
    ...over,
  };
}

const PATHS: AttackPathPage = {
  items: [
    {
      node_ids: ["n-entry", "n-role", "n-bola", "n-impact"],
      relationship_ids: ["r-1", "r-2", "r-3"],
      labels: ["docs-api", "Signed-in user of docs-api", "VX-0001 · BOLA on documents", "Potential compromise of docs-api"],
      status: "unverified",
      hops: 3,
      max_severity: "high",
      findings: 1,
    },
  ],
  total: 1,
  listed: 1,
  capped: false,
  by_status: { evidence_confirmed: 0, analyst_validated: 0, ai_suggested: 0, unverified: 1 },
  entry_points: 1,
  sensitive_resources: 1,
  left_out: 1,
  max_depth: 8,
};

function relDetail(r: GraphRelationship, over: Partial<RelationshipDetail> = {}): RelationshipDetail {
  const label = (id: string) => NODES.find((n) => n.id === id)!.label;
  return { ...r, source_label: label(r.source), target_label: label(r.target), evidence: [], history: [], ...over };
}

const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /assessments": () => ({ body: { items: [assessmentDetail()], total: 1, page: 1, page_size: 100 } }),
  "GET /assessments/a-1/graph": () => ({ body: graph() }),
  "GET /assessments/a-1/attack-paths": () => ({ body: PATHS }),
};

beforeEach(() => {
  window.localStorage.clear();
  document.cookie = "vulnex_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
});

// ----------------------------------------------------------- pure helpers
describe("graph helpers", () => {
  it("lays chains out left to right, deterministically, and survives cycles", () => {
    const pos = layoutGraph(NODES, RELS);
    expect(pos["n-entry"]!.x).toBeLessThan(pos["n-role"]!.x);
    expect(pos["n-role"]!.x).toBeLessThan(pos["n-bola"]!.x);
    expect(pos["n-bola"]!.x).toBeLessThan(pos["n-impact"]!.x);
    expect(layoutGraph(NODES, RELS)).toEqual(pos);
    const cyclic = [...RELS, rel("r-back", "n-impact", "n-entry")];
    const p2 = layoutGraph(NODES, cyclic);
    expect(Object.keys(p2)).toHaveLength(NODES.length);
  });

  it("filters by severity, asset, status, paths and live findings", () => {
    const g = graph();
    const ids = (f: Partial<typeof NO_FILTERS>) => applyFilters(g, { ...NO_FILTERS, ...f }, PATHS.items).nodes.map((n) => n.id);
    // Severity hides other findings but keeps non-finding nodes.
    expect(ids({ severities: ["critical"] })).toEqual(["n-entry", "n-role", "n-impact", "n-key"]);
    // Asset: its nodes, its findings' nodes (through the finding's asset) and their neighbours.
    expect(ids({ assetId: "as-2" })).toEqual(["n-impact", "n-key"]);
    expect(ids({ showNotLive: false })).not.toContain("n-fixed");
    expect(ids({ pathsOnly: true })).toEqual(["n-entry", "n-role", "n-bola", "n-impact"]);
    const rels = applyFilters(g, { ...NO_FILTERS, statuses: ["ai_suggested"] }).rels.map((r) => r.id);
    expect(rels).toEqual(["r-4"]);
    expect(searchNodes(g.nodes, "vx-0002")).toEqual(["n-key"]);
    expect(searchNodes(g.nodes, "DOCS-API")).toEqual(["n-entry", "n-role", "n-impact"]);
  });

  it("exports an escaped SVG with the legend and the potential-not-proof notice", () => {
    const evil = node("n-x", '<script>alert("x")</script> & co', { finding: finding("v-9", "VX-0009", "high") });
    const svg = buildSvg({
      title: "Portal <VAPT>",
      nodes: [...NODES, evil],
      rels: RELS,
      positions: layoutGraph([...NODES, evil], RELS),
      highlight: { nodes: new Set(["n-entry"]), rels: new Set(["r-1"]) },
      generatedAt: new Date("2026-12-02T10:00:00Z"),
    });
    expect(svg).not.toContain("<script>");
    expect(svg).toContain("&lt;script&gt;");
    expect(svg).toContain("Portal &lt;VAPT&gt;");
    expect(svg).toContain("Nothing here states that an attack was carried out");
    for (const label of ["Evidence-confirmed", "Analyst-validated", "AI-suggested", "Unverified"]) expect(svg).toContain(label);
    expect(svg).toContain('stroke-dasharray="8 5"'); // AI: dashed
    expect(svg).toContain('stroke-dasharray="2 5"'); // unverified: dotted
    expect(svg).toContain('opacity="0.18"'); // not on the highlighted path
    expect(new DOMParser().parseFromString(svg, "image/svg+xml").querySelector("parsererror")).toBeNull();
    expect(xml("a\u0000b")).toBe("ab");
    expect(safeFileName("Portal VAPT / Q4")).toBe("Portal-VAPT-Q4");
  });
});

// ------------------------------------------------------------------- page
describe("attack graph page", () => {
  it("asks for an assessment, then shows the graph, legend and potential paths", async () => {
    mockApi(base);
    renderAt("/attack-graph");
    expect(await screen.findByText("Choose an assessment")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "Assessment" }), "a-1");
    expect(await screen.findByText("6 of 6 nodes · 4 of 4 relationships")).toBeInTheDocument();
    const legend = screen.getByLabelText("Legend");
    for (const l of ["Evidence-confirmed", "Analyst-validated", "AI-suggested", "Unverified"]) expect(within(legend).getByText(l)).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "Potential attack paths" });
    expect(within(list).getByText(/docs-api → Signed-in user of docs-api → VX-0001/)).toBeInTheDocument();
    expect(screen.getByText(/1 node\(s\) of fixed, closed or false-positive findings are left out/)).toBeInTheDocument();
    expect(screen.getByText(/Nothing here states that an attack was carried out/)).toBeInTheDocument();
    // Highlighting a path
    await userEvent.click(within(list).getByRole("button"));
    expect(within(list).getByRole("button")).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(screen.getByRole("button", { name: /Clear highlight/ }));
    expect(within(list).getByRole("button")).toHaveAttribute("aria-pressed", "false");
  });

  it("filters update the URL-held view and the counts", async () => {
    mockApi(base);
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    await userEvent.click(within(screen.getByRole("group", { name: "Finding severity" })).getByRole("button", { name: "Critical" }));
    expect(await screen.findByText("4 of 6 nodes · 2 of 4 relationships")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("6 of 6 nodes · 4 of 4 relationships")).toBeInTheDocument();
  });

  it("read-only users see the graph without editing controls", async () => {
    mockApi({ ...base, "GET /assessments/a-1/graph": () => ({ body: graph({ permissions: { edit: false, validate: false } }) }) });
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    expect(screen.queryByRole("button", { name: /Build from assessment data/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Node$/ })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /SVG/ })).toBeEnabled();
  });

  it("an empty graph explains how to start", async () => {
    mockApi({ ...base, "GET /assessments/a-1/graph": () => ({ body: graph({ nodes: [], relationships: [] }) }) });
    renderAt("/attack-graph?assessment=a-1");
    expect(await screen.findByText("This attack graph is empty")).toBeInTheDocument();
    expect(screen.getByText(/everything drawn is/)).toBeInTheDocument();
  });

  it("search selects a node and the inspector shows its finding", async () => {
    const detail: NodeDetail = {
      ...NODES[2]!,
      relationships_in: 1,
      relationships_out: 1,
      finding_evidence: [
        { id: "e-1", evidence_type: "http_request", title: "Request", content: "Cookie: [redacted]", masked: true, truncated: false, size_bytes: 10, import_id: null, restricted: false, hidden: false, kind: "text", has_file: false, created_at: now },
      ],
      finding_evidence_total: 1,
      history: [],
    };
    mockApi({ ...base, "GET /graph/nodes/n-bola": () => ({ body: detail }) });
    // (the relationship list in the inspector is checked in the AI test)
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    const search = screen.getByRole("searchbox", { name: "Search the graph" });
    await userEvent.type(search, "BOLA{Enter}");
    const panel = await screen.findByRole("complementary", { name: "Inspector" });
    expect(within(panel).getByRole("link", { name: "VX-0001" })).toHaveAttribute("href", "/vulnerabilities/v-1");
    expect(within(panel).getByText("Masked")).toBeInTheDocument();
    expect(within(panel).getByText("Graph builder (from assessment data)")).toBeInTheDocument();
  });

  it("an AI suggestion can't be edited and needs a reason to be validated", async () => {
    const calls = mockApi({
      ...base,
      "GET /graph/relationships/r-4": () => ({ body: relDetail(RELS[3]!) }),
      "GET /graph/nodes/n-key": () => ({
        body: { ...NODES[4]!, relationships_in: 0, relationships_out: 1, finding_evidence: [], finding_evidence_total: 0, history: [] },
      }),
      "POST /graph/relationships/r-4/validation": () => ({ body: relDetail(RELS[3]!, { validation_status: "analyst_validated", effective_status: "analyst_validated" }) }),
    });
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    // Open the key's node, then its relationship from the inspector's list
    // (keyboard-friendly; React Flow doesn't draw edges in jsdom).
    await userEvent.type(screen.getByRole("searchbox", { name: "Search the graph" }), "Hardcoded{Enter}");
    const nodePanel = await screen.findByRole("complementary", { name: "Inspector" });
    await userEvent.click(within(nodePanel).getByRole("button", { name: /grants access to/ }));
    await waitFor(() => expect(screen.getByRole("complementary", { name: "Inspector" })).toHaveTextContent("AI suggestion — a hypothesis"));
    const panel = screen.getByRole("complementary", { name: "Inspector" });
    expect(within(panel).getByText(/AI suggestion — a hypothesis, not a finding/)).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: /Edit/ })).not.toBeInTheDocument();
    await userEvent.click(within(panel).getByRole("button", { name: "Change validation" }));
    const dialog = await screen.findByRole("dialog", { name: "Change validation" });
    // Evidence-confirmed needs linked evidence.
    expect(within(dialog).getByRole("radio", { name: /Evidence-confirmed/ })).toBeDisabled();
    await userEvent.click(within(dialog).getByRole("radio", { name: /Analyst-validated/ }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(await within(dialog).findByText(/Give your reason/)).toBeInTheDocument();
    expect(calls.records!.some((c) => c.method === "POST")).toBe(false);
    await userEvent.type(within(dialog).getByLabelText(/Your reason/), "Replayed the key against the API.");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.records!.find((c) => c.method === "POST")?.body).toEqual({ status: "analyst_validated", note: "Replayed the key against the API." }));
  });

  it("adding an evidence-confirmed relationship needs evidence and an explanation", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/graph/evidence": () => ({
        body: { items: [{ id: "e-1", title: "SQLi request", evidence_type: "http_request", finding_ref: "VX-0001", vulnerability_id: "v-1", created_at: now, related: false, linked: false }], total: 1, page: 1, page_size: 10 },
      }),
      "POST /assessments/a-1/graph/relationships": () => ({ status: 201, body: relDetail(RELS[0]!, { id: "r-new" }) }),
      "GET /graph/relationships/r-new": () => ({ body: relDetail(RELS[0]!, { id: "r-new" }) }),
    });
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    await userEvent.click(screen.getByRole("button", { name: /^Relationship$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add relationship" });
    await userEvent.selectOptions(within(dialog).getByLabelText(/From/), "n-key");
    await userEvent.selectOptions(within(dialog).getByLabelText(/^To/), "n-entry");
    await userEvent.type(within(dialog).getByLabelText(/Explanation/), "short");
    await userEvent.click(within(dialog).getByRole("radio", { name: "Evidence-confirmed" }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Add relationship" }));
    expect(within(dialog).getByText(/at least 10 characters/)).toBeInTheDocument();
    expect(within(dialog).getByText("Pick at least one evidence item.")).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText(/Explanation/), " but now long enough");
    await userEvent.click(await within(dialog).findByRole("checkbox", { name: /SQLi request/ }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Add relationship" }));
    await waitFor(() => {
      const post = calls.records!.find((c) => c.method === "POST");
      expect(post?.body).toMatchObject({
        source_node_id: "n-key",
        target_node_id: "n-entry",
        validation_status: "evidence_confirmed",
        evidence_ids: ["e-1"],
        explanation: "short but now long enough",
      });
    });
  });

  it("builds from assessment data and can restore removed items", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/graph": () => ({ body: graph({ suppressed: 2 }) }),
      "POST /assessments/a-1/graph/build": () => ({
        body: {
          nodes_created: 3, nodes_updated: 0, relationships_created: 5, nodes_removed: 0, relationships_removed: 1,
          skipped_removed_by_analyst: 0, findings_drawn: 3, findings_not_drawn: 0, findings_without_asset: 1,
          findings_below_medium: 2, restored: 2, limit_reached: false,
        },
      }),
    });
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    await userEvent.click(screen.getByRole("button", { name: /Build from assessment data/ }));
    const dialog = await screen.findByRole("dialog", { name: "Build from assessment data" });
    expect(within(dialog).getByText(/unverified/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("checkbox", { name: /Restore the 2 item/ }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Build" }));
    expect(await within(dialog).findByText(/without an asset, not drawn: 1/)).toBeInTheDocument();
    expect(calls.records!.find((c) => c.method === "POST")?.body).toEqual({ restore_removed: true });
    await userEvent.click(within(dialog).getByRole("button", { name: "Done" }));
    expect(await screen.findByText(/Graph built: 3 node\(s\) and 5 relationship\(s\) added — all unverified/)).toBeInTheDocument();
  });

  it("deleting a node with validated relationships asks again before cascading", async () => {
    let attempts = 0;
    const calls = mockApi({
      ...base,
      "GET /graph/nodes/n-bola": () => ({
        body: { ...NODES[2]!, relationships_in: 1, relationships_out: 1, finding_evidence: [], finding_evidence_total: 0, history: [] },
      }),
      "DELETE /graph/nodes/n-bola": () => {
        attempts += 1;
        return attempts === 1
          ? { status: 409, body: { error: { code: "conflict", message: "has validated", details: { validated_relationships: 1 } } } }
          : { status: 204, body: null };
      },
    });
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    await userEvent.type(screen.getByRole("searchbox", { name: "Search the graph" }), "BOLA{Enter}");
    const panel = await screen.findByRole("complementary", { name: "Inspector" });
    await userEvent.click(within(panel).getByRole("button", { name: /Delete/ }));
    const dialog = await screen.findByRole("dialog", { name: "Delete node" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(await within(dialog).findByText(/has 1 validated relationship/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete with its relationships" }));
    await waitFor(() => expect(calls.some((u) => u.pathname.endsWith("/graph/nodes/n-bola") && u.searchParams.get("cascade") === "true")).toBe(true));
    expect(await screen.findByText(/Deleted “VX-0001 · BOLA on documents”/)).toBeInTheDocument();
  });

  it("exports the visible graph as an SVG file", async () => {
    mockApi(base);
    const created: Blob[] = [];
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn((b: Blob) => {
      created.push(b);
      return "blob:x";
    }) as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const clicks: string[] = [];
    const origClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) {
      clicks.push(this.download);
    };
    try {
      renderAt("/attack-graph?assessment=a-1");
      await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
      await userEvent.click(screen.getByRole("button", { name: /SVG/ }));
      expect(clicks).toEqual(["Portal-VAPT-attack-graph.svg"]);
      expect(created[0]!.type).toBe("image/svg+xml");
      const text = await new Promise<string>((resolve) => {
        const r = new FileReader();
        r.onload = () => resolve(String(r.result));
        r.readAsText(created[0]!);
      });
      expect(text).toContain("Portal VAPT — attack graph");
    } finally {
      URL.createObjectURL = origCreate;
      URL.revokeObjectURL = origRevoke;
      HTMLAnchorElement.prototype.click = origClick;
    }
  });

  it("the assessment page links to its attack graph", async () => {
    mockApi({ ...base, "GET /assessments/a-1": () => ({ body: assessmentDetail() }) });
    renderAt("/assessments/a-1");
    expect(await screen.findByRole("link", { name: "Attack graph" })).toHaveAttribute("href", "/attack-graph?assessment=a-1");
  });
});

describe("card padding (review of the shared Card)", () => {
  it("a padding class replaces the default instead of competing with it", () => {
    const { container, rerender } = render(<Card bodyClassName="p-0">x</Card>);
    expect(container.querySelector("section > div")!.className).toBe("p-0");
    rerender(<Card bodyClassName="pt-2">x</Card>);
    expect(container.querySelector("section > div")!.className).toBe("p-5 pt-2");
    rerender(<Card>x</Card>);
    expect(container.querySelector("section > div")!.className).toBe("p-5");
  });
});

describe("review fixes", () => {
  function bigGraph(n: number): AttackGraph {
    const nodes = Array.from({ length: n }, (_, i) => node(`b-${i}`, `bulk node ${i}`));
    return graph({ nodes: [...NODES, ...nodes] });
  }

  it("a large graph opens on the nodes of potential paths, and can show everything", async () => {
    mockApi({ ...base, "GET /assessments/a-1/graph": () => ({ body: bigGraph(450) }) });
    renderAt("/attack-graph?assessment=a-1");
    expect(await screen.findByText("4 of 456 nodes · 3 of 4 relationships")).toBeInTheDocument();
    expect(screen.getByText(/so it opens showing only nodes on potential paths/)).toBeInTheDocument();
    const box = screen.getByRole("checkbox", { name: "Only nodes on paths" });
    expect(box).toBeChecked();
    expect(screen.queryByRole("button", { name: "Clear filters" })).not.toBeInTheDocument();
    await userEvent.click(box);
    expect(await screen.findByText("456 of 456 nodes · 4 of 4 relationships")).toBeInTheDocument();
    // Clearing other filters keeps the explicit choice.
    await userEvent.click(within(screen.getByRole("group", { name: "Finding severity" })).getByRole("button", { name: "High" }));
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("456 of 456 nodes · 4 of 4 relationships")).toBeInTheDocument();
  });

  it("the search counter stays in range when filters shrink the matches", async () => {
    mockApi(base);
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    const search = screen.getByRole("searchbox", { name: "Search the graph" });
    await userEvent.type(search, "VX-");
    await userEvent.keyboard("{Enter}{Enter}{Enter}");
    expect(screen.getByText(/3 of 3 — Enter for next/)).toBeInTheDocument();
    await userEvent.click(within(screen.getByRole("group", { name: "Finding severity" })).getByRole("button", { name: "Critical" }));
    expect(await screen.findByText(/1 of 1 — Enter for next/)).toBeInTheDocument();
  });

  it("a link to an assessment outside the workspace says so", async () => {
    mockApi(base);
    renderAt("/attack-graph?assessment=elsewhere");
    expect(await screen.findByText(/The linked assessment isn't one you can open in this workspace/)).toBeInTheDocument();
  });

  it("the finding picker searches beyond the first 100 findings", async () => {
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities": (u: URL) => ({
        body: {
          items: u.searchParams.get("q") === "VX-0150" ? [{ id: "v-150", finding_ref: "VX-0150", title: "Far down", severity: "low" }] : [],
          total: u.searchParams.get("q") ? 1 : 250,
          page: 1,
          page_size: 100,
          facets: { status: {}, severity: {} },
        },
      }),
      "GET /assets": () => ({ body: { items: [], total: 0, page: 1, page_size: 100 } }),
    });
    renderAt("/attack-graph?assessment=a-1");
    await screen.findByText("6 of 6 nodes · 4 of 4 relationships");
    await userEvent.click(screen.getByRole("button", { name: /^Node$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add node" });
    await userEvent.selectOptions(within(dialog).getByLabelText(/^Type/), "vulnerability");
    expect(await within(dialog).findByText(/Showing 0 of 250; search to find others/)).toBeInTheDocument();
    await userEvent.type(within(dialog).getByRole("searchbox", { name: "Search findings" }), "VX-0150");
    expect(await within(dialog).findByRole("option", { name: /VX-0150 · Low · Far down/ })).toBeInTheDocument();
    expect(calls.some((u) => u.pathname.endsWith("/vulnerabilities") && u.searchParams.get("q") === "VX-0150")).toBe(true);
  });

  it("a node's relationship list shows at most 50", async () => {
    const many = Array.from({ length: 60 }, (_, i) => node(`m-${i}`, `target ${i}`));
    const rels = many.map((m, i) => rel(`rm-${i}`, "n-entry", m.id));
    mockApi({
      ...base,
      "GET /assessments/a-1/graph": () => ({ body: graph({ nodes: [...NODES, ...many], relationships: [...RELS, ...rels] }) }),
      "GET /graph/nodes/n-entry": () => ({
        body: { ...NODES[0]!, relationships_in: 0, relationships_out: 61, finding_evidence: [], finding_evidence_total: 0, history: [] },
      }),
    });
    renderAt("/attack-graph?assessment=a-1&paths=0");
    await screen.findByText(/of 66 nodes/);
    const search = screen.getByRole("searchbox", { name: "Search the graph" });
    await userEvent.type(search, "docs-api{Enter}");
    const panel = await screen.findByRole("complementary", { name: "Inspector" });
    expect(await within(panel).findByText("Showing 50 of 61. Select a relationship on the canvas for the others.")).toBeInTheDocument();
  });
});
