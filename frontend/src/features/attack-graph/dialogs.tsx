import clsx from "clsx";
import { AlertTriangle } from "lucide-react";
import { useId, useState, type FormEvent } from "react";

import { attackGraph, assets, vulnerabilities } from "../../api/endpoints";
import type {
  AttackGraph,
  Confidence,
  GraphNode,
  GraphNodeInput,
  GraphNodeType,
  GraphRelationshipType,
  RelationshipDetail,
  SettableValidation,
} from "../../api/types";
import { Button, Select } from "../../components/ui";
import { Dialog, Field, TextArea, TextInput } from "../../components/ui/form";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { EVIDENCE_TYPE_LABEL } from "../../lib/labels";
import { SEVERITY_LABEL, VALIDATION_META, type ValidationStatus } from "../../lib/severity";
import {
  CONFIDENCE_LABEL,
  EXPLANATION_MIN,
  NODE_TYPE_LABEL,
  NODE_TYPES,
  REL_LABEL,
  RELATIONSHIP_TYPES,
  VALIDATION_NOTE_MIN,
} from "./graphMeta";

function ErrorBanner({ message }: { message?: string }) {
  if (!message) return null;
  return (
    <p role="alert" className="flex items-start gap-2 rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-sm text-ink">
      <AlertTriangle size={15} className="mt-0.5 shrink-0 text-sev-critical" /> {message}
    </p>
  );
}

function Check({ label, checked, onChange, hint }: { label: string; checked: boolean; onChange: (v: boolean) => void; hint?: string }) {
  return (
    <label className="flex items-start gap-2 text-sm text-ink">
      <input type="checkbox" className="mt-0.5 accent-[rgb(var(--accent))]" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {label}
        {hint && <span className="block text-xs text-ink-faint">{hint}</span>}
      </span>
    </label>
  );
}

// ------------------------------------------------------------------- nodes
export function NodeDialog({
  open,
  onClose,
  assessmentId,
  node,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  assessmentId: string;
  node?: GraphNode;
  onSaved: (n: GraphNode) => void;
}) {
  const id = useId();
  const [type, setType] = useState<GraphNodeType>(node?.node_type ?? "asset");
  const [label, setLabel] = useState(node?.label ?? "");
  const [description, setDescription] = useState(node?.description ?? "");
  const [entry, setEntry] = useState(node?.is_entry_point ?? false);
  const [sensitive, setSensitive] = useState(node?.is_sensitive_resource ?? false);
  const [findingId, setFindingId] = useState(node?.finding?.id ?? "");
  const [assetId, setAssetId] = useState(node?.asset?.id ?? "");
  // Pickers list 100 at a time; search reaches the rest. The chosen item stays listed.
  const [findingQ, setFindingQ] = useState("");
  const [assetQ, setAssetQ] = useState("");
  const [picked, setPicked] = useState<{ finding?: { id: string; label: string }; asset?: { id: string; label: string } }>(() => ({
    finding: node?.finding ? { id: node.finding.id, label: `${node.finding.finding_ref} · ${node.finding.title}` } : undefined,
    asset: node?.asset ? { id: node.asset.id, label: node.asset.name } : undefined,
  }));
  const [clientError, setClientError] = useState<string>();
  const action = useAction();
  const findings = useApi(open && type === "vulnerability" ? `graph-findings:${assessmentId}:${findingQ}` : null, (s) =>
    vulnerabilities.list({ assessment_id: assessmentId, q: findingQ || undefined, sort: "severity", page_size: 100 }, s),
  );
  const assetChoices = useApi(open ? `graph-assets:${assessmentId}:${assetQ}` : null, (s) =>
    assets.list({ assessment_id: assessmentId, q: assetQ || undefined, sort: "name", page_size: 100 }, s),
  );
  const fe = action.error?.fieldErrors ?? {};

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!label.trim()) {
      setClientError("Give the node a label.");
      return;
    }
    setClientError(undefined);
    const body: GraphNodeInput = {
      node_type: type,
      label: label.trim(),
      description: description.trim() || null,
      asset_id: assetId || null,
      vulnerability_id: type === "vulnerability" ? findingId || null : null,
      is_entry_point: entry,
      is_sensitive_resource: sensitive,
    };
    let out: GraphNode | undefined;
    if (node) {
      const patch: Partial<GraphNodeInput> = {};
      if (body.node_type !== node.node_type) patch.node_type = body.node_type;
      if (body.label !== node.label) patch.label = body.label;
      if ((body.description ?? null) !== (node.description ?? null)) patch.description = body.description;
      if ((body.asset_id ?? null) !== (node.asset?.id ?? null)) patch.asset_id = body.asset_id;
      if ((body.vulnerability_id ?? null) !== (node.finding?.id ?? null)) patch.vulnerability_id = body.vulnerability_id;
      if (body.is_entry_point !== node.is_entry_point) patch.is_entry_point = body.is_entry_point;
      if (body.is_sensitive_resource !== node.is_sensitive_resource) patch.is_sensitive_resource = body.is_sensitive_resource;
      out = await action.run(() => attackGraph.updateNode(node.id, patch));
    } else {
      out = await action.run(() => attackGraph.createNode(assessmentId, body));
    }
    if (out) onSaved(out);
  };

  return (
    <Dialog open={open} title={node ? "Edit node" : "Add node"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3" noValidate>
        <ErrorBanner message={clientError ?? (action.error && !Object.keys(fe).length ? action.error.message : undefined)} />
        <Field label="Type" htmlFor={`${id}-type`} required>
          <Select
            id={`${id}-type`}
            className="w-full"
            value={type}
            onChange={(e) => {
              const t = e.target.value as GraphNodeType;
              setType(t);
              if (t === "entry_point") setEntry(true);
              if (t === "sensitive_resource") setSensitive(true);
            }}
          >
            {NODE_TYPES.map((t) => (
              <option key={t} value={t}>
                {NODE_TYPE_LABEL[t]}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Label" htmlFor={`${id}-label`} required error={fe.label}>
          <TextInput id={`${id}-label`} value={label} maxLength={300} invalid={!!fe.label} onChange={(e) => setLabel(e.target.value)} />
        </Field>
        {type === "vulnerability" && (
          <Field
            label="Finding"
            htmlFor={`${id}-finding`}
            error={fe.vulnerability_id}
            hint={
              findings.data && findings.data.total > findings.data.items.length
                ? `Showing ${findings.data.items.length} of ${findings.data.total}; search to find others. A finding has at most one node.`
                : "Optional. A finding has at most one node; merged duplicates can't be linked."
            }
          >
            <div className="mb-1.5">
              <SearchInput value={findingQ} onChange={setFindingQ} label="Search findings" placeholder="Search ID, title, CWE…" />
            </div>
            <Select
              id={`${id}-finding`}
              className="w-full"
              value={findingId}
              onChange={(e) => {
                setFindingId(e.target.value);
                const v = findings.data?.items.find((x) => x.id === e.target.value);
                if (v) setPicked((p) => ({ ...p, finding: { id: v.id, label: `${v.finding_ref} · ${v.title}` } }));
              }}
            >
              <option value="">No finding (a hypothetical weakness)</option>
              {picked.finding && picked.finding.id === findingId && !findings.data?.items.some((v) => v.id === findingId) && (
                <option value={picked.finding.id}>{picked.finding.label}</option>
              )}
              {findings.data?.items.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.finding_ref} · {SEVERITY_LABEL[v.severity]} · {v.title}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Field
          label="Asset"
          htmlFor={`${id}-asset`}
          error={fe.asset_id}
          hint={
            assetChoices.data && assetChoices.data.total > assetChoices.data.items.length
              ? `Showing ${assetChoices.data.items.length} of ${assetChoices.data.total}; search to find others.`
              : "Optional: the asset this node stands for or sits on."
          }
        >
          <div className="mb-1.5">
            <SearchInput value={assetQ} onChange={setAssetQ} label="Search assets" placeholder="Search name, URL, IP…" />
          </div>
          <Select
            id={`${id}-asset`}
            className="w-full"
            value={assetId}
            onChange={(e) => {
              setAssetId(e.target.value);
              const a = assetChoices.data?.items.find((x) => x.id === e.target.value);
              if (a) setPicked((p) => ({ ...p, asset: { id: a.id, label: a.name } }));
            }}
          >
            <option value="">None</option>
            {picked.asset && picked.asset.id === assetId && !assetChoices.data?.items.some((a) => a.id === assetId) && (
              <option value={picked.asset.id}>{picked.asset.label}</option>
            )}
            {assetChoices.data?.items.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Description" htmlFor={`${id}-desc`} error={fe.description}>
          <TextArea id={`${id}-desc`} value={description} maxLength={4000} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <div className="space-y-2">
          <Check
            label="Entry point"
            hint="Where an attacker starts (paths begin here)."
            checked={entry || type === "entry_point"}
            onChange={setEntry}
          />
          <Check
            label="Sensitive resource"
            hint="What an attacker is after (paths end here)."
            checked={sensitive || type === "sensitive_resource"}
            onChange={setSensitive}
          />
        </div>
        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" disabled={action.pending}>
            {action.pending ? "Saving…" : node ? "Save" : "Add node"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- evidence
export function EvidencePicker({
  assessmentId,
  relationshipId,
  selected,
  onChange,
}: {
  assessmentId: string;
  relationshipId?: string;
  selected: string[];
  onChange: (ids: string[]) => void;
}) {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const res = useApi(`graph-evidence:${assessmentId}:${relationshipId ?? ""}:${q}:${page}`, (s) =>
    attackGraph.evidenceOptions(assessmentId, { relationship_id: relationshipId, q: q || undefined, page, page_size: 10 }, s),
  );
  return (
    <div className="space-y-2">
      <SearchInput
        value={q}
        onChange={(v) => {
          setQ(v);
          setPage(1);
        }}
        label="Search evidence"
        placeholder="Search evidence by title or finding ID"
      />
      {res.error && <ErrorBanner message={res.error.message} />}
      <ul className="max-h-60 divide-y divide-line/60 overflow-y-auto rounded-lg border border-line" aria-busy={res.loading}>
        {res.data?.items.length === 0 && (
          <li className="px-3 py-3 text-sm text-ink-muted">
            No evidence in this assessment{q ? " matches" : " yet"}. Add evidence in the Evidence Library; imported requests and
            responses appear here too.
          </li>
        )}
        {res.data?.items.map((o) => (
          <li key={o.id} className="px-3 py-2">
            <label className={clsx("flex items-start gap-2 text-sm", o.linked ? "text-ink-faint" : "text-ink")}>
              <input
                type="checkbox"
                className="mt-0.5"
                disabled={o.linked}
                checked={o.linked || selected.includes(o.id)}
                onChange={(e) => onChange(e.target.checked ? [...selected, o.id] : selected.filter((x) => x !== o.id))}
              />
              <span className="min-w-0">
                <span className="block truncate">{o.title}</span>
                <span className="text-xs text-ink-faint">
                  {EVIDENCE_TYPE_LABEL[o.evidence_type] ?? o.evidence_type}
                  {o.finding_ref && ` · ${o.finding_ref}`}
                  {o.related && <span className="ml-1 text-accent">· from a finding on this relationship</span>}
                  {o.linked && " · already linked"}
                </span>
              </span>
            </label>
          </li>
        ))}
      </ul>
      {res.data && res.data.total > 10 && (
        <Pagination page={page} pageSize={10} total={res.data.total} onPage={setPage} />
      )}
    </div>
  );
}

export function EvidenceDialog({
  open,
  onClose,
  assessmentId,
  rel,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  assessmentId: string;
  rel: RelationshipDetail;
  onSaved: (r: RelationshipDetail) => void;
}) {
  const [ids, setIds] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const action = useAction();
  const submit = async () => {
    const out = await action.run(() => attackGraph.linkEvidence(rel.id, ids, note.trim() || undefined));
    if (out) onSaved(out);
  };
  return (
    <Dialog open={open} title="Link evidence" onClose={onClose}>
      <div className="space-y-3">
        <p className="text-sm text-ink-muted">
          Evidence that supports “{rel.source_label}” {REL_LABEL[rel.relationship_type]} “{rel.target_label}”.
        </p>
        <ErrorBanner message={action.error?.message} />
        <EvidencePicker assessmentId={assessmentId} relationshipId={rel.id} selected={ids} onChange={setIds} />
        <Field label="Note (optional)" htmlFor="ev-note">
          <TextInput id="ev-note" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!ids.length || action.pending} onClick={submit}>
            {action.pending ? "Linking…" : `Link ${ids.length || ""} item${ids.length === 1 ? "" : "s"}`.replace("  ", " ")}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

// ----------------------------------------------------------- relationships
export function RelationshipDialog({
  open,
  onClose,
  graph,
  rel,
  defaultSource,
  canValidate,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  graph: AttackGraph;
  rel?: RelationshipDetail;
  defaultSource?: string;
  canValidate: boolean;
  onSaved: (r: RelationshipDetail) => void;
}) {
  const id = useId();
  const [source, setSource] = useState(rel?.source ?? defaultSource ?? "");
  const [target, setTarget] = useState(rel?.target ?? "");
  const [type, setType] = useState<GraphRelationshipType>(rel?.relationship_type ?? "exploits");
  const [explanation, setExplanation] = useState(rel?.explanation ?? "");
  const [confidence, setConfidence] = useState<Confidence>(rel?.confidence ?? "low");
  const [status, setStatus] = useState<SettableValidation>("unverified");
  const [evidence, setEvidence] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const action = useAction();
  const fe = { ...(action.error?.fieldErrors ?? {}), ...errors };
  const nodes = [...graph.nodes].sort((a, b) => a.label.localeCompare(b.label));
  const typeChangeResets = !!rel && type !== rel.relationship_type && (rel.validation_status === "analyst_validated" || rel.validation_status === "evidence_confirmed");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!rel) {
      if (!source) errs.source_node_id = "Choose where the relationship starts.";
      if (!target) errs.target_node_id = "Choose where it leads.";
      if (source && source === target) errs.target_node_id = "Choose a different node.";
      if (status === "evidence_confirmed" && !evidence.length) errs.evidence_ids = "Pick at least one evidence item.";
    }
    if (explanation.trim().length < EXPLANATION_MIN) errs.explanation = `Explain the relationship (at least ${EXPLANATION_MIN} characters).`;
    setErrors(errs);
    if (Object.keys(errs).length) return;
    let out: RelationshipDetail | undefined;
    if (rel) {
      const patch: Parameters<typeof attackGraph.updateRelationship>[1] = {};
      if (type !== rel.relationship_type) patch.relationship_type = type;
      if (explanation.trim() !== rel.explanation) patch.explanation = explanation.trim();
      if (confidence !== rel.confidence) patch.confidence = confidence;
      out = await action.run(() => attackGraph.updateRelationship(rel.id, patch));
    } else {
      out = await action.run(() =>
        attackGraph.createRelationship(graph.assessment_id, {
          source_node_id: source,
          target_node_id: target,
          relationship_type: type,
          explanation: explanation.trim(),
          confidence,
          validation_status: status,
          evidence_ids: status === "evidence_confirmed" ? evidence : [],
          note: note.trim() || null,
        }),
      );
    }
    if (out) onSaved(out);
  };

  const shown = ["source_node_id", "target_node_id", "explanation", "evidence_ids"];
  const stray = action.error && !Object.keys(action.error.fieldErrors).some((k) => shown.includes(k)) ? action.error.message : undefined;

  return (
    <Dialog open={open} title={rel ? "Edit relationship" : "Add relationship"} onClose={onClose}>
      <form onSubmit={submit} className="max-h-[75vh] space-y-3 overflow-y-auto pr-1" noValidate>
        <ErrorBanner message={stray} />
        {!rel && (
          <>
            <Field label="From" htmlFor={`${id}-src`} required error={fe.source_node_id}>
              <Select id={`${id}-src`} className="w-full" value={source} onChange={(e) => setSource(e.target.value)}>
                <option value="">Choose…</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.label} ({NODE_TYPE_LABEL[n.node_type]})
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="To" htmlFor={`${id}-tgt`} required error={fe.target_node_id}>
              <Select id={`${id}-tgt`} className="w-full" value={target} onChange={(e) => setTarget(e.target.value)}>
                <option value="">Choose…</option>
                {nodes
                  .filter((n) => n.id !== source)
                  .map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.label} ({NODE_TYPE_LABEL[n.node_type]})
                    </option>
                  ))}
              </Select>
            </Field>
          </>
        )}
        <Field label="Relationship" htmlFor={`${id}-type`} required hint="Arrows point the way an attacker could move.">
          <Select id={`${id}-type`} className="w-full" value={type} onChange={(e) => setType(e.target.value as GraphRelationshipType)}>
            {RELATIONSHIP_TYPES.map((t) => (
              <option key={t} value={t}>
                {REL_LABEL[t]}
              </option>
            ))}
          </Select>
        </Field>
        {typeChangeResets && (
          <p className="text-xs text-sev-medium">Changing the type makes this a different claim: its validation goes back to unverified.</p>
        )}
        <Field label="Explanation" htmlFor={`${id}-expl`} required error={fe.explanation} hint="Why this step is possible — what you saw, or what you assume.">
          <TextArea id={`${id}-expl`} value={explanation} maxLength={4000} invalid={!!fe.explanation} onChange={(e) => setExplanation(e.target.value)} />
        </Field>
        <Field label="Confidence" htmlFor={`${id}-conf`}>
          <Select id={`${id}-conf`} className="w-full" value={confidence} onChange={(e) => setConfidence(e.target.value as Confidence)}>
            {(["low", "medium", "high"] as Confidence[]).map((c) => (
              <option key={c} value={c}>
                {CONFIDENCE_LABEL[c]}
              </option>
            ))}
          </Select>
        </Field>
        {!rel && (
          <>
            <fieldset className="space-y-1.5">
              <legend className="mb-1 text-xs font-medium text-ink-muted">Validation</legend>
              {(["unverified", "analyst_validated", "evidence_confirmed"] as SettableValidation[]).map((s) => (
                <label key={s} className={clsx("flex items-center gap-2 text-sm", !canValidate && s !== "unverified" ? "text-ink-faint" : "text-ink")}>
                  <input
                    type="radio"
                    name={`${id}-status`}
                    value={s}
                    checked={status === s}
                    disabled={!canValidate && s !== "unverified"}
                    onChange={() => setStatus(s)}
                  />
                  {VALIDATION_META[s].label}
                </label>
              ))}
            </fieldset>
            {status === "evidence_confirmed" && (
              <div>
                <p className="mb-1.5 text-xs font-medium text-ink-muted">
                  Evidence <span className="text-sev-critical">*</span>
                </p>
                <EvidencePicker assessmentId={graph.assessment_id} selected={evidence} onChange={setEvidence} />
                {fe.evidence_ids && (
                  <p className="mt-1 text-xs text-sev-critical" role="alert">
                    {fe.evidence_ids}
                  </p>
                )}
              </div>
            )}
            <Field label="Note (optional)" htmlFor={`${id}-note`} hint="Recorded in the history.">
              <TextInput id={`${id}-note`} value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
            </Field>
          </>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" disabled={action.pending}>
            {action.pending ? "Saving…" : rel ? "Save" : "Add relationship"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// -------------------------------------------------------------- validation
export function ValidationDialog({
  open,
  onClose,
  rel,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  rel: RelationshipDetail;
  onSaved: (r: RelationshipDetail) => void;
}) {
  const ai = rel.origin === "ai";
  const options: ValidationStatus[] = ai
    ? ["ai_suggested", "analyst_validated", "evidence_confirmed"]
    : ["unverified", "analyst_validated", "evidence_confirmed"];
  const [status, setStatus] = useState<ValidationStatus>(rel.validation_status);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string>();
  const action = useAction();
  const needsReason = ai && rel.validation_status === "ai_suggested" && (status === "analyst_validated" || status === "evidence_confirmed");
  const submit = async () => {
    if (needsReason && note.trim().length < VALIDATION_NOTE_MIN) {
      setError(`Give your reason (at least ${VALIDATION_NOTE_MIN} characters).`);
      return;
    }
    setError(undefined);
    const out = await action.run(() => attackGraph.setValidation(rel.id, status, note.trim() || undefined));
    if (out) onSaved(out);
  };
  const serverNote = action.error?.fieldErrors.note;
  return (
    <Dialog open={open} title="Change validation" onClose={onClose}>
      <div className="space-y-3">
        {ai && (
          <p className="rounded-lg border border-val-ai/40 bg-val-ai/10 px-3 py-2 text-xs text-ink">
            This is an AI suggestion — a hypothesis. Validate it only after you checked it yourself, and say how.
          </p>
        )}
        <ErrorBanner message={action.error && !serverNote ? action.error.message : undefined} />
        <fieldset className="space-y-2">
          <legend className="sr-only">Validation status</legend>
          {options.map((s) => {
            const blocked = s === "evidence_confirmed" && rel.evidence_count === 0;
            return (
              <label key={s} className={clsx("flex items-start gap-2 text-sm", blocked ? "text-ink-faint" : "text-ink")}>
                <input type="radio" name="validation" className="mt-0.5" checked={status === s} disabled={blocked} onChange={() => setStatus(s)} />
                <span>
                  {s === "ai_suggested" ? "Back to AI suggestion" : VALIDATION_META[s].label}
                  {blocked && <span className="block text-xs">Link at least one evidence item first.</span>}
                </span>
              </label>
            );
          })}
        </fieldset>
        <Field
          label={needsReason ? "Your reason" : "Note (optional)"}
          htmlFor="val-note"
          required={needsReason}
          error={error ?? serverNote}
          hint="Recorded in the relationship's history."
        >
          <TextArea id="val-note" value={note} maxLength={2000} invalid={!!(error ?? serverNote)} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={action.pending || status === rel.validation_status} onClick={submit}>
            {action.pending ? "Saving…" : "Save"}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

// ------------------------------------------------------------------ confirm
export function ConfirmDialog({
  open,
  title,
  children,
  confirmLabel,
  pending,
  error,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  children: React.ReactNode;
  confirmLabel: string;
  pending: boolean;
  error?: string;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Dialog open={open} title={title} onClose={onClose}>
      <div className="space-y-3">
        <div className="text-sm text-ink-muted">{children}</div>
        <ErrorBanner message={error} />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" className="!bg-sev-critical !text-white hover:!bg-sev-critical/90" disabled={pending} onClick={onConfirm}>
            {pending ? "Working…" : confirmLabel}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
