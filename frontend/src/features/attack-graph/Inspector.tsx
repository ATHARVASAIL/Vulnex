import clsx from "clsx";
import { AlertTriangle, ArrowRight, EyeOff, FileText, Pencil, Plus, Trash2, Unlink, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";

import { attackGraph } from "../../api/endpoints";
import type { AttackGraph, EvidenceItem, HistoryEntry, NodeDetail, RelationshipDetail } from "../../api/types";
import { Button, ErrorState, SeverityBadge, Skeleton, ValidationBadge } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { EVIDENCE_TYPE_LABEL } from "../../lib/labels";
import { FINDING_STATUS_LABEL } from "../../lib/severity";
import { EvidenceBody, EvidenceFlags } from "../evidence/shared";
import { ConfirmDialog, EvidenceDialog, NodeDialog, RelationshipDialog, ValidationDialog } from "./dialogs";
import { CONFIDENCE_LABEL, NODE_TYPE_LABEL, ORIGIN_LABEL, REL_LABEL } from "./graphMeta";

export function EvidenceList({
  items,
  onUnlink,
  unlinking,
}: {
  items: (EvidenceItem & { finding_ref?: string | null; linked_by?: string | null; note?: string | null })[];
  onUnlink?: (id: string) => void;
  unlinking?: boolean;
}) {
  const anyMasked = items.some((e) => e.masked);
  return (
    <>
      {anyMasked && (
        <p className="mb-2 flex items-start gap-1.5 text-xs text-ink-muted">
          <EyeOff size={13} className="mt-0.5 shrink-0" /> Cookies, tokens and passwords are masked for display; the original is stored
          unchanged.
        </p>
      )}
      <ul className="space-y-2">
        {items.map((e) => (
          <li key={e.id} className="rounded-lg border border-line">
            <details>
              <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-sm">
                <FileText size={14} className="shrink-0 text-ink-faint" />
                <span className="text-ink-faint">{EVIDENCE_TYPE_LABEL[e.evidence_type] ?? e.evidence_type}</span>
                <span className="min-w-0 break-all text-ink">{e.title}</span>
                {e.finding_ref && <span className="text-xs text-ink-faint">{e.finding_ref}</span>}
                <EvidenceFlags restricted={e.restricted} masked={e.masked} />
              </summary>
              <div className="border-t border-line px-3 py-2">
                <EvidenceBody e={e} maxHeight="max-h-72" />
                <Link to={`/evidence/${e.id}`} className="mt-2 inline-block text-xs text-accent hover:underline">
                  Open in the Evidence Library
                </Link>
                {(e.linked_by || e.note) && (
                  <p className="mt-2 text-xs text-ink-faint">
                    {e.linked_by && `Linked by ${e.linked_by}`}
                    {e.note && ` · ${e.note}`}
                  </p>
                )}
                {onUnlink && (
                  <Button size="sm" variant="ghost" className="mt-2" disabled={unlinking} onClick={() => onUnlink(e.id)}>
                    <Unlink size={13} /> Unlink
                  </Button>
                )}
              </div>
            </details>
          </li>
        ))}
      </ul>
    </>
  );
}

function History({ items }: { items: HistoryEntry[] }) {
  if (!items.length) return null;
  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-ink-muted hover:text-ink">History ({items.length})</summary>
      <ol className="mt-2 space-y-1.5">
        {items.map((h, i) => (
          <li key={i} className="text-ink-muted">
            <span className="text-ink">{h.summary}</span>
            <span className="block text-ink-faint">
              {h.actor_name ?? "System"} · {fmtRelative(h.created_at)}
              {typeof h.details.note === "string" && h.details.note && ` · “${h.details.note}”`}
            </span>
          </li>
        ))}
      </ol>
    </details>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 text-sm">
      <dt className="w-24 shrink-0 text-ink-faint">{label}</dt>
      <dd className="min-w-0 text-ink">{children}</dd>
    </div>
  );
}

function PanelShell({ title, onClose, children }: { title: ReactNode; onClose: () => void; children: ReactNode }) {
  return (
    <aside aria-label="Inspector" className="rounded-xl border border-line bg-navy-900 shadow-card">
      <header className="flex items-start justify-between gap-2 border-b border-line/70 px-4 py-3">
        <h2 className="min-w-0 text-sm font-semibold text-ink">{title}</h2>
        <button type="button" aria-label="Close inspector" onClick={onClose} className="rounded p-1 text-ink-muted hover:text-ink">
          <X size={15} />
        </button>
      </header>
      <div className="space-y-4 p-4">{children}</div>
    </aside>
  );
}

const RELS_SHOWN = 50;

/** The node's relationships as a list: the keyboard-friendly way to open one. */
function NodeRelationships({ graph, nodeId, onSelect }: { graph: AttackGraph; nodeId: string; onSelect: (id: string) => void }) {
  const label = (id: string) => graph.nodes.find((x) => x.id === id)?.label ?? "?";
  const rels = graph.relationships.filter((r) => r.source === nodeId || r.target === nodeId);
  if (!rels.length) return null;
  return (
    <section>
      <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-ink-faint">Relationships ({rels.length})</h3>
      <ul className="space-y-1">
        {rels.slice(0, RELS_SHOWN).map((r) => {
          const out = r.source === nodeId;
          return (
            <li key={r.id}>
              <button
                type="button"
                onClick={() => onSelect(r.id)}
                className="flex w-full flex-wrap items-center gap-1.5 rounded-md px-2 py-1 text-left text-xs hover:bg-navy-850"
              >
                <ValidationBadge status={r.effective_status} />
                <span className="text-ink-muted">{out ? REL_LABEL[r.relationship_type] : `← ${REL_LABEL[r.relationship_type]}`}</span>
                <span className="min-w-0 truncate text-ink">{label(out ? r.target : r.source)}</span>
              </button>
            </li>
          );
        })}
      </ul>
      {rels.length > RELS_SHOWN && (
        <p className="mt-1 text-xs text-ink-faint">
          Showing {RELS_SHOWN} of {rels.length}. Select a relationship on the canvas for the others.
        </p>
      )}
    </section>
  );
}

// -------------------------------------------------------------------- node
export function NodePanel({
  graph,
  nodeId,
  nonce,
  onClose,
  onChanged,
  onDeleted,
  onAddRelationship,
  onSelectRelationship,
}: {
  graph: AttackGraph;
  nodeId: string;
  nonce: number;
  onClose: () => void;
  onChanged: (msg: string) => void;
  onDeleted: (msg: string) => void;
  onAddRelationship: (from: string) => void;
  onSelectRelationship: (id: string) => void;
}) {
  const res = useApi(`graph-node:${nodeId}:${nonce}`, (s) => attackGraph.node(nodeId, s));
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const del = useAction();
  const n: NodeDetail | undefined = res.data?.id === nodeId ? res.data : undefined;
  const can = graph.permissions;
  // A 409 with validated relationships asks for confirmation; the next click cascades.
  const details = del.error?.status === 409 ? (del.error.details as { validated_relationships?: number } | undefined) : undefined;
  const cascadeCount = details?.validated_relationships ?? 0;

  const confirmDelete = async () => {
    const ok = await del.run(async () => {
      await attackGraph.deleteNode(nodeId, cascadeCount > 0);
      return true;
    });
    if (ok) {
      setDeleting(false);
      onDeleted(`Deleted “${n?.label}”.`);
    }
  };

  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!n) return <Skeleton className="h-64 rounded-xl" />;
  return (
    <PanelShell title={n.label} onClose={onClose}>
      <dl className="space-y-1.5">
        <Row label="Type">{NODE_TYPE_LABEL[n.node_type]}</Row>
        {(n.is_entry_point || n.is_sensitive_resource) && (
          <Row label="Role">
            {[n.is_entry_point && "Entry point", n.is_sensitive_resource && "Sensitive resource"].filter(Boolean).join(" · ")}
          </Row>
        )}
        {n.finding && (
          <Row label="Finding">
            <Link to={`/vulnerabilities/${n.finding.id}`} className="text-accent hover:underline">
              {n.finding.finding_ref}
            </Link>{" "}
            <SeverityBadge severity={n.finding.severity} /> <span className="text-ink-muted">{FINDING_STATUS_LABEL[n.finding.status]}</span>
            {!n.finding.live && <span className="block text-xs text-sev-medium">Not live, so it is left out of attack paths.</span>}
            {n.finding.duplicate_of_ref && (
              <span className="block text-xs text-ink-faint">Merged into {n.finding.duplicate_of_ref}; consider linking that finding.</span>
            )}
          </Row>
        )}
        {n.asset && (
          <Row label="Asset">
            <Link to={`/assets/${n.asset.id}`} className="text-accent hover:underline">
              {n.asset.name}
            </Link>
          </Row>
        )}
        <Row label="Links">
          {n.relationships_in} in · {n.relationships_out} out
        </Row>
        <Row label="Drawn by">{n.made_by_builder ? "Graph builder (from assessment data)" : "Analyst"}</Row>
      </dl>
      {n.description && <p className="whitespace-pre-wrap text-sm text-ink-muted">{n.description}</p>}
      {can.edit && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => onAddRelationship(n.id)}>
            <Plus size={13} /> Relationship from here
          </Button>
          <Button size="sm" onClick={() => setEditing(true)}>
            <Pencil size={13} /> Edit
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setDeleting(true)}>
            <Trash2 size={13} /> Delete
          </Button>
        </div>
      )}
      <NodeRelationships graph={graph} nodeId={n.id} onSelect={onSelectRelationship} />
      {n.finding && n.finding_evidence_total > 0 && (
        <section>
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-ink-faint">Finding evidence ({n.finding_evidence_total})</h3>
          <EvidenceList items={n.finding_evidence} />
          {n.finding_evidence_total > n.finding_evidence.length && (
            <p className="mt-2 text-xs text-ink-faint">Showing the newest {n.finding_evidence.length}; the finding's page lists more.</p>
          )}
        </section>
      )}
      <History items={n.history} />
      {editing && (
        <NodeDialog
          open
          assessmentId={graph.assessment_id}
          node={n}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            onChanged("Node updated.");
          }}
        />
      )}
      <ConfirmDialog
        open={deleting}
        title="Delete node"
        confirmLabel={cascadeCount ? "Delete with its relationships" : "Delete"}
        pending={del.pending}
        error={cascadeCount ? undefined : del.error?.message}
        onClose={() => {
          setDeleting(false);
          del.clearError();
        }}
        onConfirm={confirmDelete}
      >
        {cascadeCount ? (
          <p className="text-sev-medium">
            “{n.label}” has {cascadeCount} validated relationship(s). Deleting the node deletes them too, and the decision is recorded in the
            history.
          </p>
        ) : (
          <p>
            Delete “{n.label}” and its {n.relationships_in + n.relationships_out} relationship(s)?
            {n.made_by_builder && " The graph builder won't draw it again unless you restore removed items."}
          </p>
        )}
      </ConfirmDialog>
    </PanelShell>
  );
}

// ------------------------------------------------------------ relationship
export function RelationshipPanel({
  graph,
  relId,
  nonce,
  onClose,
  onChanged,
  onDeleted,
}: {
  graph: AttackGraph;
  relId: string;
  nonce: number;
  onClose: () => void;
  onChanged: (msg: string) => void;
  onDeleted: (msg: string) => void;
}) {
  const res = useApi(`graph-rel:${relId}:${nonce}`, (s) => attackGraph.relationship(relId, s));
  const [dialog, setDialog] = useState<"edit" | "validate" | "evidence" | "delete" | null>(null);
  const act = useAction();
  const r: RelationshipDetail | undefined = res.data?.id === relId ? res.data : undefined;
  const can = graph.permissions;

  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!r) return <Skeleton className="h-64 rounded-xl" />;
  const ai = r.origin === "ai";
  const unlink = async (evidenceId: string) => {
    const out = await act.run(() => attackGraph.unlinkEvidence(r.id, evidenceId));
    if (out) onChanged("Evidence unlinked.");
  };
  const remove = async () => {
    const ok = await act.run(async () => {
      await attackGraph.deleteRelationship(r.id);
      return true;
    });
    if (ok) {
      setDialog(null);
      onDeleted("Relationship deleted.");
    }
  };
  const done = (msg: string) => () => {
    setDialog(null);
    onChanged(msg);
  };

  return (
    <PanelShell
      onClose={onClose}
      title={
        <span className="flex flex-wrap items-center gap-1.5">
          <span>{r.source_label}</span>
          <ArrowRight size={13} className="text-ink-faint" />
          <span className="text-ink-muted">{REL_LABEL[r.relationship_type]}</span>
          <ArrowRight size={13} className="text-ink-faint" />
          <span>{r.target_label}</span>
        </span>
      }
    >
      {ai && (
        <p className="rounded-lg border border-val-ai/40 bg-val-ai/10 px-3 py-2 text-xs text-ink">
          AI suggestion — a hypothesis, not a finding. It counts as AI-suggested until a person validates it.
        </p>
      )}
      {r.validation_status === "evidence_confirmed" && r.evidence_count === 0 && (
        <p className="flex items-start gap-2 rounded-lg border border-sev-medium/40 bg-sev-medium/10 px-3 py-2 text-xs text-ink">
          <AlertTriangle size={14} className="mt-0.5 shrink-0 text-sev-medium" />
          Recorded as evidence-confirmed but no evidence is linked, so paths treat it as analyst-validated. Link evidence or change the status.
        </p>
      )}
      <dl className="space-y-1.5">
        <Row label="Status">
          <ValidationBadge status={r.effective_status} />
        </Row>
        <Row label="Confidence">{CONFIDENCE_LABEL[r.confidence]}</Row>
        <Row label="Origin">
          {ORIGIN_LABEL[r.origin]}
          {r.created_by && <span className="text-ink-faint"> · {r.created_by}</span>}
          {r.ai_analysis_id && (
            <>
              {" · "}
              <Link to={`/ai-analyst/analyses/${r.ai_analysis_id}`} className="text-accent hover:underline">
                AI analysis
              </Link>
            </>
          )}
        </Row>
        {r.validated_by && (
          <Row label="Validated">
            {r.validated_by}
            {r.validated_at && <span className="text-ink-faint"> · {fmtRelative(r.validated_at)}</span>}
          </Row>
        )}
      </dl>
      <p className="whitespace-pre-wrap text-sm text-ink">{r.explanation}</p>
      {act.error && <p role="alert" className="text-xs text-sev-critical">{act.error.message}</p>}
      <div className="flex flex-wrap gap-2">
        {can.validate && (
          <>
            <Button size="sm" variant="primary" onClick={() => setDialog("validate")}>
              Change validation
            </Button>
            <Button size="sm" onClick={() => setDialog("evidence")}>
              <Plus size={13} /> Link evidence
            </Button>
          </>
        )}
        {can.edit && !ai && (
          <Button size="sm" onClick={() => setDialog("edit")}>
            <Pencil size={13} /> Edit
          </Button>
        )}
        {can.edit && (
          <Button size="sm" variant="ghost" onClick={() => setDialog("delete")}>
            <Trash2 size={13} /> Delete
          </Button>
        )}
      </div>
      <section>
        <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-ink-faint">Supporting evidence ({r.evidence_count})</h3>
        {r.evidence.length ? (
          <EvidenceList items={r.evidence} onUnlink={can.validate ? unlink : undefined} unlinking={act.pending} />
        ) : (
          <p className={clsx("text-sm", "text-ink-muted")}>No evidence linked. Evidence-confirmed needs at least one item.</p>
        )}
      </section>
      <History items={r.history} />
      {dialog === "edit" && (
        <RelationshipDialog open graph={graph} rel={r} canValidate={can.validate} onClose={() => setDialog(null)} onSaved={done("Relationship updated.")} />
      )}
      {dialog === "validate" && <ValidationDialog open rel={r} onClose={() => setDialog(null)} onSaved={done("Validation updated.")} />}
      {dialog === "evidence" && (
        <EvidenceDialog open assessmentId={graph.assessment_id} rel={r} onClose={() => setDialog(null)} onSaved={done("Evidence linked.")} />
      )}
      <ConfirmDialog
        open={dialog === "delete"}
        title="Delete relationship"
        confirmLabel="Delete"
        pending={act.pending}
        error={act.error?.message}
        onClose={() => setDialog(null)}
        onConfirm={remove}
      >
        <p>
          Delete “{r.source_label}” {REL_LABEL[r.relationship_type]} “{r.target_label}”?
          {r.made_by_builder && " The graph builder won't draw it again unless you restore removed items."}
        </p>
      </ConfirmDialog>
    </PanelShell>
  );
}
