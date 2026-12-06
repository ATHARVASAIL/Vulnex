import clsx from "clsx";
import { CheckCircle2, Download, Hammer, Info, Network, Plus, Search, X } from "lucide-react";
import { lazy, Suspense, useCallback, useMemo, useRef, useState } from "react";

import { attackGraph } from "../../api/endpoints";
import type { AttackGraph, BuildResult } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { Dialog, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtNumber } from "../../lib/format";
import { SEVERITIES, SEVERITY_LABEL, VALIDATION_META, VALIDATION_STATUSES, type Severity, type ValidationStatus } from "../../lib/severity";
import type { Selection } from "./AttackGraphCanvas";
import { NodeDialog, RelationshipDialog } from "./dialogs";
import { applyFilters, searchNodes, type GraphFilters } from "./filters";
import { EDGE_STYLE, STATUS_HEX } from "./graphMeta";
import { buildSvg, downloadPng, downloadSvg } from "./exportImage";
import { NodePanel, RelationshipPanel } from "./Inspector";
import { layoutGraph, type Positions } from "./layout";
import { PathsPanel } from "./PathsPanel";

const AttackGraphCanvas = lazy(() => import("./AttackGraphCanvas"));

/** Above this many nodes the graph opens showing only nodes on potential paths:
 *  drawing thousands of nodes at once is slow and unreadable. */
export const LARGE_GRAPH = 400;

/** AttackGraph AI (Phase 6): one assessment's graph, paths and validation. */
export function AttackGraphPage() {
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const { get, set } = useUrlState();
  const assessment = choices.items.find((a) => a.id === get("assessment"));

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-ink">Attack Graph</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">
          Potential attack paths from where an attacker starts to what they are after. Every relationship says how far it has been
          verified — evidence-confirmed, analyst-validated, AI-suggested or unverified — and a path is only as strong as its weakest
          relationship. Nothing here states that an attack was carried out.
        </p>
      </div>
      <label className="block w-fit text-xs text-ink-faint">
        Assessment
        <Select
          aria-label="Assessment"
          className="mt-1 block min-w-[16rem]"
          value={assessment?.id ?? ""}
          onChange={(e) => set({ assessment: e.target.value || null, q: null, sev: null, asset: null, status: null, paths: null, notlive: null })}
        >
          <option value="">Choose…</option>
          {choices.items.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </Select>
      </label>
      {choices.error && <ErrorState message={choices.error.message} requestId={choices.error.requestId} onRetry={choices.reload} />}
      {!assessment && get("assessment") && choices.data && (
        <p role="status" className="flex items-start gap-2 rounded-lg border border-sev-medium/40 bg-sev-medium/10 px-3 py-2 text-sm text-ink">
          <Info size={15} className="mt-0.5 shrink-0 text-sev-medium" />
          The linked assessment isn't one you can open in this workspace. Switch workspace, or choose an assessment below.
        </p>
      )}
      {!assessment ? (
        choices.data ? (
          <EmptyState icon={<Network size={22} />} title="Choose an assessment">
            Each assessment has its own attack graph.
          </EmptyState>
        ) : (
          <Skeleton className="h-40" />
        )
      ) : (
        <GraphWorkspace key={assessment.id} assessmentId={assessment.id} />
      )}
    </div>
  );
}

function GraphWorkspace({ assessmentId }: { assessmentId: string }) {
  const { get, set } = useUrlState();
  const [nonce, setNonce] = useState(0);
  const graphRes = useApi(`attack-graph:${assessmentId}:${nonce}`, (s) => attackGraph.get(assessmentId, s), { keepPrevious: true });
  const pathsRes = useApi(`attack-paths:${assessmentId}:${nonce}`, (s) => attackGraph.paths(assessmentId, s), { keepPrevious: true });
  const g = graphRes.data?.assessment_id === assessmentId ? graphRes.data : undefined;
  const paths = pathsRes.data;

  const [selected, setSelected] = useState<Selection>(null);
  const [activePath, setActivePath] = useState<number | null>(null);
  const [flash, setFlash] = useState<string>();
  const [dialog, setDialog] = useState<{ kind: "node" } | { kind: "rel"; from?: string } | { kind: "build" } | null>(null);
  const [focus, setFocus] = useState<{ id: string; nonce: number } | null>(null);
  const [matchIndex, setMatchIndex] = useState(0);
  const positionsRef = useRef<(() => Positions) | null>(null);
  const [exportError, setExportError] = useState<string>();

  const sevRaw = get("sev");
  const assetRaw = get("asset");
  const statusRaw = get("status");
  const notLiveRaw = get("notlive");
  const pathsRaw = get("paths");
  const filters = useMemo<GraphFilters>(
    () => ({
      severities: sevRaw.split(",").filter((s): s is Severity => (SEVERITIES as readonly string[]).includes(s)),
      assetId: assetRaw || null,
      statuses: statusRaw.split(",").filter((s): s is ValidationStatus => (VALIDATION_STATUSES as readonly string[]).includes(s)),
      showNotLive: notLiveRaw !== "0",
      // "1" on, "0" off; unset: on for large graphs.
      pathsOnly: pathsRaw === "1" || (pathsRaw === "" && (g?.nodes.length ?? 0) > LARGE_GRAPH),
    }),
    [sevRaw, assetRaw, statusRaw, notLiveRaw, pathsRaw, g],
  );
  const largeDefault = pathsRaw === "" && (g?.nodes.length ?? 0) > LARGE_GRAPH;
  const q = get("q");

  const refresh = useCallback((msg?: string) => {
    setNonce((n) => n + 1);
    setActivePath(null);
    if (msg) setFlash(msg);
  }, []);

  const visible = useMemo(() => (g ? applyFilters(g, filters, paths?.items) : { nodes: [], rels: [] }), [g, paths, filters]);
  const positions = useMemo(() => layoutGraph(visible.nodes, visible.rels), [visible]);
  const matches = useMemo(() => searchNodes(visible.nodes, q), [visible, q]);
  const matchSet = useMemo(() => new Set(matches), [matches]);
  const highlight = useMemo(() => {
    const p = activePath !== null ? paths?.items[activePath] : undefined;
    return p ? { nodes: new Set(p.node_ids), rels: new Set(p.relationship_ids) } : null;
  }, [activePath, paths]);
  // Assets that appear in the graph (a finding's node is matched through its finding's asset).
  const assetsInGraph = useMemo(() => {
    const m = new Map<string, string>();
    for (const n of g?.nodes ?? []) if (n.asset) m.set(n.asset.id, n.asset.name);
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [g]);

  const goToMatch = (i: number) => {
    if (!matches.length) return;
    const idx = ((i % matches.length) + matches.length) % matches.length;
    setMatchIndex(idx);
    const id = matches[idx]!;
    setSelected({ kind: "node", id });
    setFocus({ id, nonce: Date.now() });
  };

  const doExport = async (kind: "svg" | "png") => {
    if (!g) return;
    setExportError(undefined);
    const svg = buildSvg({
      title: `${g.assessment_name} — attack graph`,
      nodes: visible.nodes,
      rels: visible.rels,
      positions: positionsRef.current?.() ?? positions,
      highlight,
    });
    const base = `${g.assessment_name}-attack-graph`;
    try {
      if (kind === "svg") downloadSvg(svg, base);
      else await downloadPng(svg, base);
    } catch (e) {
      setExportError(e instanceof Error ? e.message : "The image could not be created.");
    }
  };

  if (graphRes.error && !g) return <ErrorState message={graphRes.error.message} requestId={graphRes.error.requestId} onRetry={graphRes.reload} />;
  if (!g) return <Skeleton className="h-[34rem] rounded-xl" />;
  const can = g.permissions;
  const selectedNode = selected?.kind === "node" ? g.nodes.find((n) => n.id === selected.id) : undefined;
  const filtering =
    filters.severities.length > 0 || !!filters.assetId || filters.statuses.length > 0 || !filters.showNotLive || pathsRaw === "1";

  return (
    <div className="space-y-4">
      {flash && (
        <p role="status" className="flex items-center gap-2 rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink">
          <CheckCircle2 size={15} className="text-accent" /> {flash}
          <button type="button" aria-label="Dismiss" className="ml-auto text-ink-muted hover:text-ink" onClick={() => setFlash(undefined)}>
            <X size={14} />
          </button>
        </p>
      )}
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[15rem] flex-1">
          <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
          <TextInput
            type="search"
            aria-label="Search the graph"
            placeholder="Search nodes, finding IDs or assets"
            className="pl-9"
            value={q}
            maxLength={200}
            onChange={(e) => {
              set({ q: e.target.value || null });
              setMatchIndex(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                goToMatch(e.shiftKey ? matchIndex - 1 : matches[matchIndex] && selected?.id === matches[matchIndex] ? matchIndex + 1 : matchIndex);
              }
            }}
          />
        </div>
        {q && (
          <span className="text-xs text-ink-muted" role="status">
            {matches.length ? `${Math.min(matchIndex, matches.length - 1) + 1} of ${matches.length} — Enter for next` : "No matching node"}
          </span>
        )}
        <div className="ml-auto flex flex-wrap gap-2">
          {can.edit && (
            <>
              <Button size="sm" onClick={() => setDialog({ kind: "build" })}>
                <Hammer size={14} /> Build from assessment data
              </Button>
              <Button size="sm" onClick={() => setDialog({ kind: "node" })}>
                <Plus size={14} /> Node
              </Button>
              <Button size="sm" disabled={g.nodes.length < 2} onClick={() => setDialog({ kind: "rel" })}>
                <Plus size={14} /> Relationship
              </Button>
            </>
          )}
          <Button size="sm" disabled={!visible.nodes.length} onClick={() => doExport("svg")}>
            <Download size={14} /> SVG
          </Button>
          <Button size="sm" disabled={!visible.nodes.length} onClick={() => doExport("png")}>
            <Download size={14} /> PNG
          </Button>
        </div>
      </div>
      {exportError && <ErrorState message={exportError} />}
      {/* Filters */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-line bg-navy-900/60 px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Finding severity">
          <span className="mr-1 text-ink-faint">Severity</span>
          {SEVERITIES.map((s) => {
            const on = filters.severities.includes(s);
            return (
              <button
                key={s}
                type="button"
                aria-pressed={on}
                onClick={() => set({ sev: on ? filters.severities.filter((x) => x !== s) : [...filters.severities, s] })}
                className={clsx("rounded-md border px-2 py-0.5", on ? "border-accent text-ink" : "border-line text-ink-muted hover:text-ink")}
              >
                {SEVERITY_LABEL[s]}
              </button>
            );
          })}
        </div>
        <label className="flex items-center gap-1.5 text-ink-faint">
          Asset
          <Select aria-label="Asset" className="h-7 min-w-[10rem] text-xs" value={filters.assetId ?? ""} onChange={(e) => set({ asset: e.target.value || null })}>
            <option value="">All</option>
            {assetsInGraph.map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </Select>
        </label>
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Relationship status">
          <span className="mr-1 text-ink-faint">Relationships</span>
          {VALIDATION_STATUSES.map((s) => {
            const on = filters.statuses.includes(s);
            return (
              <button
                key={s}
                type="button"
                aria-pressed={on}
                onClick={() => set({ status: on ? filters.statuses.filter((x) => x !== s) : [...filters.statuses, s] })}
                className={clsx("rounded-md border px-2 py-0.5", on ? "border-accent text-ink" : "border-line text-ink-muted hover:text-ink")}
              >
                {VALIDATION_META[s].label} <span className="tabular text-ink-faint">{g.by_status[s] ?? 0}</span>
              </button>
            );
          })}
        </div>
        <label className="flex items-center gap-1.5 text-ink-muted">
          <input type="checkbox" checked={filters.pathsOnly} onChange={(e) => set({ paths: e.target.checked ? "1" : "0" })} />
          Only nodes on paths
        </label>
        <label className="flex items-center gap-1.5 text-ink-muted">
          <input type="checkbox" checked={filters.showNotLive} onChange={(e) => set({ notlive: e.target.checked ? null : "0" })} />
          Show fixed / false-positive findings
        </label>
        {filtering && (
          <button
            type="button"
            className="text-accent hover:underline"
            onClick={() => set({ sev: null, asset: null, status: null, paths: pathsRaw === "0" ? "0" : null, notlive: null })}
          >
            Clear filters
          </button>
        )}
      </div>

      {largeDefault && (
        <p role="status" className="flex items-start gap-2 rounded-lg border border-line bg-navy-900/60 px-3 py-2 text-xs text-ink-muted">
          <Info size={14} className="mt-0.5 shrink-0 text-accent" />
          This graph has {fmtNumber(g.nodes.length)} nodes, so it opens showing only nodes on potential paths. Untick “Only nodes on paths” to
          draw everything (slower); relationship labels are then shown only for the selected or highlighted relationships.
        </p>
      )}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-3">
          {g.nodes.length === 0 ? (
            <Card>
              <EmptyState icon={<Network size={22} />} title="This attack graph is empty">
                {can.edit ? (
                  <>
                    Draw it from the assessment's assets and findings with <strong>Build from assessment data</strong> (everything drawn is
                    unverified), or add nodes and relationships yourself.
                  </>
                ) : (
                  "Nobody has drawn this assessment's attack graph yet."
                )}
              </EmptyState>
            </Card>
          ) : (
            <Card
              bodyClassName="p-0"
              title={`${fmtNumber(visible.nodes.length)} of ${fmtNumber(g.nodes.length)} nodes · ${fmtNumber(visible.rels.length)} of ${fmtNumber(g.relationships.length)} relationships`}
              subtitle="Drag to pan, scroll to zoom, click a node or relationship to inspect it. Dragged positions aren't saved."
              actions={
                highlight && (
                  <Button size="sm" variant="ghost" onClick={() => setActivePath(null)}>
                    <X size={13} /> Clear highlight
                  </Button>
                )
              }
            >
              <div className="h-[36rem]" data-testid="attack-graph">
                {visible.nodes.length === 0 ? (
                  <div className="p-6">
                    <EmptyState title="No node matches the filters" />
                  </div>
                ) : (
                  <Suspense fallback={<Skeleton className="h-full rounded-none" />}>
                    <AttackGraphCanvas
                      nodes={visible.nodes}
                      rels={visible.rels}
                      positions={positions}
                      highlight={highlight}
                      matches={matchSet}
                      selected={selected}
                      onSelect={setSelected}
                      focus={focus}
                      positionsRef={positionsRef}
                    />
                  </Suspense>
                )}
              </div>
              <Legend />
            </Card>
          )}
        </div>
        <div className="min-w-0 space-y-4">
          {selected?.kind === "node" && g.nodes.some((n) => n.id === selected.id) && (
            <NodePanel
              key={selected.id}
              graph={g}
              nodeId={selected.id}
              nonce={nonce}
              onClose={() => setSelected(null)}
              onChanged={(m) => refresh(m)}
              onDeleted={(m) => {
                setSelected(null);
                refresh(m);
              }}
              onAddRelationship={(from) => setDialog({ kind: "rel", from })}
              onSelectRelationship={(id) => setSelected({ kind: "rel", id })}
            />
          )}
          {selected?.kind === "rel" && g.relationships.some((r) => r.id === selected.id) && (
            <RelationshipPanel
              key={selected.id}
              graph={g}
              relId={selected.id}
              nonce={nonce}
              onClose={() => setSelected(null)}
              onChanged={(m) => refresh(m)}
              onDeleted={(m) => {
                setSelected(null);
                refresh(m);
              }}
            />
          )}
          <PathsPanel
            data={paths}
            error={pathsRes.error}
            onRetry={pathsRes.reload}
            active={activePath}
            onPick={setActivePath}
            throughNode={selectedNode ? { id: selectedNode.id, label: selectedNode.label } : null}
          />
          {g.suppressed > 0 && (
            <p className="flex items-start gap-1.5 text-xs text-ink-faint">
              <Info size={13} className="mt-0.5 shrink-0" />
              {g.suppressed} item(s) the graph builder drew were removed by an analyst; rebuilding leaves them out unless you restore them.
            </p>
          )}
        </div>
      </div>

      {dialog?.kind === "node" && (
        <NodeDialog
          open
          assessmentId={assessmentId}
          onClose={() => setDialog(null)}
          onSaved={(n) => {
            setDialog(null);
            setSelected({ kind: "node", id: n.id });
            refresh(`Added “${n.label}”.`);
          }}
        />
      )}
      {dialog?.kind === "rel" && (
        <RelationshipDialog
          open
          graph={g}
          defaultSource={dialog.from}
          canValidate={can.validate}
          onClose={() => setDialog(null)}
          onSaved={(r) => {
            setDialog(null);
            setSelected({ kind: "rel", id: r.id });
            refresh("Relationship added.");
          }}
        />
      )}
      {dialog?.kind === "build" && (
        <BuildDialog
          graph={g}
          onClose={() => setDialog(null)}
          onBuilt={(msg) => {
            setDialog(null);
            refresh(msg);
          }}
        />
      )}
    </div>
  );
}

function Legend() {
  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-line/70 px-5 py-3 text-[11px] text-ink-muted" aria-label="Legend">
      {VALIDATION_STATUSES.map((s) => {
        const st = EDGE_STYLE[s];
        return (
          <span key={s} className="flex items-center gap-2" title={VALIDATION_META[s].hint}>
            <svg width="34" height="8" aria-hidden>
              <line x1="0" y1="4" x2="34" y2="4" stroke={STATUS_HEX[s]} strokeWidth={st.width} strokeDasharray={st.dash} />
            </svg>
            {VALIDATION_META[s].label}
          </span>
        );
      })}
      <span>Arrows point the way an attacker could move · left border = severity, entry point (blue) or sensitive resource (red)</span>
    </div>
  );
}

function BuildDialog({ graph, onClose, onBuilt }: { graph: AttackGraph; onClose: () => void; onBuilt: (msg: string) => void }) {
  const [restore, setRestore] = useState(false);
  const action = useAction();
  const [result, setResult] = useState<BuildResult>();
  const run = async () => {
    const out = await action.run(() => attackGraph.build(graph.assessment_id, restore));
    if (out) setResult(out);
  };
  return (
    <Dialog open title="Build from assessment data" onClose={result ? () => onBuilt(summary(result)) : onClose}>
      {!result ? (
        <div className="space-y-3 text-sm text-ink-muted">
          <p>
            Draws assets, live findings rated medium or higher, the assets' recorded relationships and a few explained rules (for example,
            an authorization flaw needs a signed-in user; an injection flaw may reach what its application depends on).
          </p>
          <p>
            Everything drawn is <strong className="text-ink">unverified</strong> and says which rule made it. Nothing you drew, edited,
            validated or deleted is changed; drawn items that the data no longer supports and nobody worked on are removed.
          </p>
          {graph.suppressed > 0 && (
            <label className="flex items-start gap-2 text-ink">
              <input type="checkbox" className="mt-0.5" checked={restore} onChange={(e) => setRestore(e.target.checked)} />
              <span>
                Restore the {graph.suppressed} item(s) analysts removed
                <span className="block text-xs text-ink-faint">Otherwise they stay out of the graph.</span>
              </span>
            </label>
          )}
          {action.error && (
            <p role="alert" className="text-sev-critical">
              {action.error.message}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button variant="primary" disabled={action.pending} onClick={run}>
              {action.pending ? "Building…" : "Build"}
            </Button>
          </div>
        </div>
      ) : (
        <div className="space-y-3 text-sm">
          <ul className="space-y-1 text-ink-muted">
            <li>
              Added <strong className="text-ink">{result.nodes_created}</strong> node(s) and{" "}
              <strong className="text-ink">{result.relationships_created}</strong> relationship(s)
              {result.nodes_updated > 0 && `; ${result.nodes_updated} drawn node(s) followed changes to their asset or finding`}.
            </li>
            {(result.nodes_removed > 0 || result.relationships_removed > 0) && (
              <li>
                Removed {result.nodes_removed} node(s) and {result.relationships_removed} relationship(s) the data no longer supports.
              </li>
            )}
            {result.skipped_removed_by_analyst > 0 && <li>Left out {result.skipped_removed_by_analyst} item(s) analysts removed.</li>}
            <li>
              Findings drawn: {result.findings_drawn}
              {result.findings_below_medium > 0 && ` · below medium, not drawn: ${result.findings_below_medium}`}
              {result.findings_without_asset > 0 && ` · without an asset, not drawn: ${result.findings_without_asset}`}
              {result.findings_not_drawn > 0 && ` · over the 1,000-finding limit: ${result.findings_not_drawn}`}
            </li>
            {result.limit_reached && <li className="text-sev-medium">The graph reached its size limit; some items were not drawn.</li>}
          </ul>
          <div className="flex justify-end">
            <Button variant="primary" onClick={() => onBuilt(summary(result))}>
              Done
            </Button>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function summary(r: BuildResult): string {
  return `Graph built: ${r.nodes_created} node(s) and ${r.relationships_created} relationship(s) added — all unverified.`;
}
