import { AlertTriangle, ArrowDown, ArrowUp, Bot, ChevronDown, ChevronRight, Lock, Plus, RotateCcw, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { reports } from "../../api/endpoints";
import type { FindingField, ReportDetail, ReportFinding } from "../../api/types";
import { Button, EmptyState, ErrorState, SeverityBadge, Skeleton } from "../../components/ui";
import { Dialog, TextArea } from "../../components/ui/form";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { EVIDENCE_TYPE_LABEL } from "../../lib/labels";
import { FINDING_STATUS_LABEL } from "../../lib/severity";
import { AIDraftDialog } from "./AIDraftDialog";
import type { EditorProps } from "./ReportEditorPage";
import { SourceBadge } from "./reportBadges";
import { FIELD_LABEL, useReportDirty } from "./reportMeta";

const FIELDS: FindingField[] = ["description", "reproduction_steps", "business_impact", "remediation"];
/** Fields an AI analysis can draft (reproduction steps come only from testers). */
const AI_FIELDS = new Set<FindingField>(["description", "business_impact", "remediation"]);

/** The findings in the report, their order, evidence and report-only wording. */
export function FindingsTab({ report, apply, busy, onDirty }: EditorProps) {
  const [adding, setAdding] = useState(false);
  const [open, setOpen] = useState<string>();
  const [removing, setRemoving] = useState<ReportFinding>();
  const editable = report.permissions.edit && report.status !== "final";
  const ids = report.findings.map((f) => f.id);

  const remove = (id: string) => apply(() => reports.changeFindings(report.id, { base_version: report.version, remove: [id] }));
  const move = (id: string, delta: -1 | 1) => {
    const i = ids.indexOf(id);
    const j = i + delta;
    if (j < 0 || j >= ids.length) return;
    const order = [...ids];
    [order[i], order[j]] = [order[j]!, order[i]!];
    void apply(() => reports.changeFindings(report.id, { base_version: report.version, order }));
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-ink-muted">
          Only these findings are exported, in this order. {report.assessment_findings} finding{report.assessment_findings === 1 ? "" : "s"}{" "}
          in the assessment can be included; merged duplicates and false positives cannot. Wording changed here applies to this report only
          — the findings themselves are not changed.
        </p>
        {editable && (
          <Button variant="primary" onClick={() => setAdding(true)} disabled={busy}>
            <Plus size={14} /> Add findings
          </Button>
        )}
      </div>
      {report.findings.length === 0 ? (
        <EmptyState title="No findings in this report">
          {editable ? "Add the findings this report should cover." : "This report has no findings."}
        </EmptyState>
      ) : (
        <ol className="space-y-2">
          {report.findings.map((f, i) => (
            <li key={f.id} className="rounded-xl border border-line bg-navy-900/60">
              <div className="flex flex-wrap items-center gap-2 px-3 py-2">
                <button
                  type="button"
                  className="flex min-w-0 flex-1 items-center gap-2 text-left"
                  aria-expanded={open === f.id}
                  onClick={() => setOpen(open === f.id ? undefined : f.id)}
                >
                  {open === f.id ? (
                    <ChevronDown size={14} className="text-ink-faint" />
                  ) : (
                    <ChevronRight size={14} className="text-ink-faint" />
                  )}
                  <span className="w-6 text-right text-xs text-ink-faint">{i + 1}</span>
                  <SeverityBadge severity={f.severity} />
                  <span className="text-xs text-ink-faint">{f.finding_ref}</span>
                  <span className="min-w-0 truncate text-sm text-ink">{f.title}</span>
                </button>
                <span className="text-xs text-ink-faint">
                  {FINDING_STATUS_LABEL[f.status]} · {f.evidence.filter((e) => e.selected).length} of {f.evidence_total} evidence
                  {Object.keys(f.overrides).length > 0 && " · reworded"}
                </span>
                {editable && (
                  <span className="flex items-center">
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Move ${f.finding_ref} up`}
                      disabled={busy || i === 0}
                      onClick={() => move(f.id, -1)}
                    >
                      <ArrowUp size={13} />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Move ${f.finding_ref} down`}
                      disabled={busy || i === ids.length - 1}
                      onClick={() => move(f.id, 1)}
                    >
                      <ArrowDown size={13} />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Remove ${f.finding_ref}`}
                      disabled={busy}
                      onClick={() =>
                        // Report-only wording goes with the finding: ask first.
                        Object.keys(f.overrides).length > 0 ? setRemoving(f) : void remove(f.id)
                      }
                    >
                      <X size={13} />
                    </Button>
                  </span>
                )}
              </div>
              {f.excluded && (
                <p className="flex items-center gap-1.5 border-t border-line/60 px-3 py-1.5 text-xs text-sev-high">
                  <AlertTriangle size={12} /> Left out of the export: {f.excluded}. Remove it from the report.
                </p>
              )}
              {open === f.id && (
                <FindingDetail report={report} finding={f} apply={apply} busy={busy} onDirty={onDirty} editable={editable} />
              )}
            </li>
          ))}
        </ol>
      )}
      {removing && (
        <Dialog open title={`Remove ${removing.finding_ref}`} onClose={() => setRemoving(undefined)}>
          <p className="text-sm text-ink-muted">
            “{removing.title}” has wording written for this report ({Object.keys(removing.overrides).length} field
            {Object.keys(removing.overrides).length === 1 ? "" : "s"}). Removing it drops that wording and its evidence choice; the finding
            itself is not changed.
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setRemoving(undefined)}>Keep it</Button>
            <Button
              variant="primary"
              disabled={busy}
              onClick={async () => {
                const id = removing.id;
                setRemoving(undefined);
                await remove(id);
              }}
            >
              Remove
            </Button>
          </div>
        </Dialog>
      )}
      {adding && (
        <AddFindingsDialog
          report={report}
          onClose={() => setAdding(false)}
          onAdd={(add) => apply(() => reports.changeFindings(report.id, { base_version: report.version, add }))}
        />
      )}
    </div>
  );
}

function FindingDetail({
  report,
  finding: f,
  apply,
  busy,
  onDirty,
  editable,
}: EditorProps & { finding: ReportFinding; editable: boolean }) {
  const restrictedOk = report.permissions.restricted;
  return (
    <div className="space-y-4 border-t border-line/60 px-4 py-3">
      <section aria-label={`Evidence for ${f.finding_ref}`}>
        <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-faint">Evidence in the report</h3>
        {f.evidence.length === 0 ? (
          <p className="mt-1 text-sm text-ink-muted">
            No evidence recorded for this finding.{" "}
            <Link to={`/evidence?assessment=${report.assessment_id}&finding=${f.id}`} className="text-accent hover:underline">
              Evidence Library
            </Link>
          </p>
        ) : (
          <ul className="mt-1 space-y-1">
            {f.evidence.map((e) => {
              const locked = e.restricted && !restrictedOk && !e.selected;
              return (
                <li key={e.id}>
                  <label className={`flex items-center gap-2 text-sm ${locked ? "text-ink-faint" : "text-ink"}`}>
                    <input
                      type="checkbox"
                      checked={e.selected}
                      disabled={!editable || busy || locked}
                      onChange={(ev) =>
                        apply(() =>
                          reports.changeEvidence(report.id, f.id, {
                            base_version: report.version,
                            ...(ev.target.checked ? { add: [e.id] } : { remove: [e.id] }),
                          }),
                        )
                      }
                    />
                    {e.restricted && <Lock size={12} className="text-sev-high" aria-label="Restricted" />}
                    <span className="min-w-0 truncate">{e.title}</span>
                    <span className="text-xs text-ink-faint">
                      {EVIDENCE_TYPE_LABEL[e.evidence_type] ?? e.evidence_type}
                      {e.via_finding_ref && ` · from merged duplicate ${e.via_finding_ref}`}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        )}
        {f.evidence_total > f.evidence.length && (
          <p className="mt-1 text-xs text-ink-faint">
            Showing {f.evidence.length} of {f.evidence_total}: the chosen items and the newest others.{" "}
            <Link to={`/evidence?assessment=${report.assessment_id}&finding=${f.id}`} className="text-accent hover:underline">
              All evidence in the Evidence Library
            </Link>
          </p>
        )}
        {f.evidence.some((e) => e.restricted) && (
          <p className="mt-1 text-xs text-ink-faint">
            Restricted evidence is shown masked and makes the whole report restricted: only people who may reveal evidence can then preview
            or export it.
          </p>
        )}
      </section>
      <section aria-label={`Wording for ${f.finding_ref}`} className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-faint">Wording in this report</h3>
        {FIELDS.map((field) => (
          <WordingField
            key={field}
            report={report}
            finding={f}
            field={field}
            apply={apply}
            busy={busy}
            onDirty={onDirty}
            editable={editable}
          />
        ))}
        <p className="text-xs text-ink-faint">
          Title, severity, CVSS, CWE and the other facts come from{" "}
          <Link to={`/vulnerabilities/${f.id}`} className="text-accent hover:underline">
            the finding
          </Link>{" "}
          and are not edited per report.
        </p>
      </section>
    </div>
  );
}

function WordingField({
  report,
  finding: f,
  field,
  apply,
  busy,
  onDirty,
  editable,
}: EditorProps & { finding: ReportFinding; field: FindingField; editable: boolean }) {
  const o = f.overrides[field];
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(o?.text ?? "");
  const [ai, setAi] = useState(false);
  useReportDirty(onDirty, `wording:${f.id}:${field}`, editing && text !== (o?.text ?? ""));
  const save = (body: { text?: string | null; reviewed?: boolean | null }) =>
    apply(() => reports.setOverride(report.id, f.id, field, { base_version: report.version, ...body }));

  return (
    <div className="rounded-lg border border-line/70 p-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-ink">{FIELD_LABEL[field]}</span>
        {o ? (
          <SourceBadge source={o.source} reviewed={o.reviewed} />
        ) : (
          <span className="text-xs text-ink-faint">the finding's own text</span>
        )}
        {editable && !editing && (
          <span className="ml-auto flex flex-wrap gap-1">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setText(o?.text ?? "");
                setEditing(true);
              }}
            >
              {o ? "Edit" : "Reword for this report"}
            </Button>
            {AI_FIELDS.has(field) && (
              <Button size="sm" variant="ghost" onClick={() => setAi(true)} disabled={busy}>
                <Bot size={12} /> AI draft
              </Button>
            )}
            {o && (
              <Button size="sm" variant="ghost" onClick={() => save({ text: null })} disabled={busy}>
                <RotateCcw size={12} /> Use the finding's text
              </Button>
            )}
          </span>
        )}
      </div>
      {o && !editing && <p className="mt-1.5 whitespace-pre-wrap text-sm text-ink-muted">{o.text}</p>}
      {o?.source === "ai" && !o.reviewed && editable && !editing && (
        <label className="mt-1.5 flex items-center gap-1.5 text-xs text-ink">
          <input type="checkbox" disabled={busy} onChange={(e) => e.target.checked && save({ reviewed: true })} />I have reviewed this AI
          draft
        </label>
      )}
      {editing && (
        <div className="mt-2 space-y-2">
          <TextArea
            aria-label={`${FIELD_LABEL[field]} for ${f.finding_ref}`}
            value={text}
            maxLength={20000}
            placeholder="Leave empty to use the finding's own text."
            onChange={(e) => setText(e.target.value)}
          />
          <div className="flex justify-end gap-2">
            <Button size="sm" onClick={() => setEditing(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="primary"
              disabled={busy}
              onClick={async () => {
                if (await save({ text: text.trim() ? text : null })) setEditing(false);
              }}
            >
              Save wording
            </Button>
          </div>
        </div>
      )}
      {ai && (
        <AIDraftDialog
          report={report}
          target={{ finding_id: f.id, field }}
          label={`${f.finding_ref} · ${FIELD_LABEL[field]}`}
          onClose={() => setAi(false)}
          onPick={(analysisId) =>
            apply(() => reports.aiDraft(report.id, { base_version: report.version, analysis_id: analysisId, finding_id: f.id, field }))
          }
        />
      )}
    </div>
  );
}

const PICK_PAGE = 20;

function AddFindingsDialog({
  report,
  onClose,
  onAdd,
}: {
  report: ReportDetail;
  onClose: () => void;
  onAdd: (ids: string[]) => Promise<boolean>;
}) {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const opts = useApi(`report-options:${report.id}:${report.version}:${q}:${page}`, (s) =>
    reports.findingOptions(report.id, { q: q || undefined, page, page_size: PICK_PAGE }, s),
  );

  return (
    <Dialog open title="Add findings" onClose={onClose} wide>
      <div className="space-y-3">
        <SearchInput
          value={q}
          onChange={(v) => {
            setQ(v);
            setPage(1);
          }}
          label="Search findings"
          placeholder="Search ID or title"
        />
        {opts.error && <ErrorState message={opts.error.message} requestId={opts.error.requestId} onRetry={opts.reload} />}
        {!opts.data && !opts.error && <Skeleton className="h-48" />}
        {opts.data && (
          <ul className="divide-y divide-line rounded-lg border border-line" aria-label="Findings">
            {opts.data.items.map((o) => {
              const disabled = o.in_report || !!o.blocked;
              return (
                <li key={o.id}>
                  <label
                    className={`flex items-center gap-2 px-3 py-2 text-sm ${disabled ? "opacity-60" : "cursor-pointer hover:bg-navy-850"}`}
                  >
                    <input
                      type="checkbox"
                      disabled={disabled}
                      checked={o.in_report || picked.has(o.id)}
                      onChange={(e) =>
                        setPicked((p) => {
                          const n = new Set(p);
                          if (e.target.checked) n.add(o.id);
                          else n.delete(o.id);
                          return n;
                        })
                      }
                    />
                    <SeverityBadge severity={o.severity} />
                    <span className="text-xs text-ink-faint">{o.finding_ref}</span>
                    <span className="min-w-0 flex-1 truncate text-ink">{o.title}</span>
                    <span className="shrink-0 text-xs text-ink-faint">
                      {o.in_report ? "in the report" : o.blocked ? o.blocked : FINDING_STATUS_LABEL[o.status]}
                    </span>
                  </label>
                </li>
              );
            })}
            {opts.data.items.length === 0 && <li className="px-3 py-6 text-center text-sm text-ink-faint">No findings match.</li>}
          </ul>
        )}
        {opts.data && <Pagination page={page} pageSize={PICK_PAGE} total={opts.data.total} onPage={setPage} />}
        <div className="flex items-center justify-end gap-2">
          <span className="mr-auto text-xs text-ink-faint">{picked.size} selected</span>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            disabled={busy || picked.size === 0}
            onClick={async () => {
              setBusy(true);
              const ok = await onAdd([...picked]);
              setBusy(false);
              if (ok) onClose();
            }}
          >
            Add {picked.size || ""} finding{picked.size === 1 ? "" : "s"}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
