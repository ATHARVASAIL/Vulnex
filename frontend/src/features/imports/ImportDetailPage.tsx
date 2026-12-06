import { AlertTriangle, CheckCircle2, ListChecks, Undo2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { imports as api } from "../../api/endpoints";
import type { ImportDetail, ImportIssue } from "../../api/types";
import { Button, Card, ErrorState, Skeleton } from "../../components/ui";
import { Dialog } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtDate, fmtNumber } from "../../lib/format";
import { FINDING_STATUS_LABEL, type FindingStatus } from "../../lib/severity";
import { formatBytes } from "./guess";
import { ImportStatusBadge } from "./ImportBadges";

const DATE_TIME: Intl.DateTimeFormatOptions = { dateStyle: "medium", timeStyle: "short" };

export function ImportDetailPage() {
  const { id = "" } = useParams();
  const [sp] = useSearchParams();
  const res = useApi(`import:${id}`, (s) => api.get(id, s));
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="h-96" />;
  return <ImportReport job={res.data} duplicate={sp.get("duplicate") === "1"} />;
}

function ImportReport({ job, duplicate }: { job: ImportDetail; duplicate: boolean }) {
  const navigate = useNavigate();
  const s = job.stats;
  const failed = job.status === "failed";
  const findingsLink = `/vulnerabilities?import=${job.id}&assessment=${job.assessment_id}&status=all`;
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Link to="/vulnerabilities/import" className="text-xs text-ink-muted hover:text-ink">
            ← Import scan results
          </Link>
          <h1 className="mt-2 flex flex-wrap items-center gap-2 text-xl font-semibold text-ink">
            <span className="break-all">{job.original_filename}</span>
            <ImportStatusBadge status={job.status} />
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            {job.importer_label} ·{" "}
            <Link className="hover:text-accent" to={`/assessments/${job.assessment_id}`}>
              {job.assessment_name}
            </Link>{" "}
            · {fmtDate(job.created_at, DATE_TIME)}
            {job.uploaded_by && ` · ${job.uploaded_by}`}
          </p>
        </div>
        <div className="flex gap-2">
          {!failed && s.findings_created + s.findings_matched > 0 && (
            <Button onClick={() => navigate(findingsLink)}>
              <ListChecks size={14} /> View imported findings
            </Button>
          )}
          {job.can_undo && <UndoButton job={job} />}
        </div>
      </div>

      {duplicate && (
        <p className="flex items-start gap-2 rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink" role="status">
          <CheckCircle2 size={15} className="mt-0.5 shrink-0 text-accent" />
          This exact file was already imported into {job.assessment_name}, so nothing was imported again. This is the earlier import.
        </p>
      )}
      {failed && (
        <p className="flex items-start gap-2 rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical" role="alert">
          <AlertTriangle size={15} className="mt-0.5 shrink-0" />
          {job.error_message ?? "The file could not be imported."} Nothing was added to the assessment.
        </p>
      )}

      {!failed && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <Stat label="Records read" value={s.records} />
          <Stat label="New findings" value={s.findings_created} hint={s.findings_merged ? `${s.findings_merged} duplicate record(s) merged` : undefined} />
          <Stat label="Matched existing" value={s.findings_matched} hint="Already known; scanner source added" />
          <Stat label="Skipped records" value={s.skipped} />
          <Stat label="New assets" value={s.assets_created} hint={s.assets_matched ? `${s.assets_matched} existing asset(s) reused` : undefined} />
          <Stat label="Relationships" value={s.relationships_created} />
          <Stat label="Evidence items" value={s.evidence_items} />
          <Stat label="Errors / warnings" value={`${fmtNumber(s.error_count)} / ${fmtNumber(s.warning_count)}`} />
        </div>
      )}

      {s.reappeared.length > 0 && (
        <Card title="Resolved findings seen again">
          <p className="mb-2 text-sm text-ink-muted">
            These findings were marked fixed or closed but appear in this scan. Their status was not changed; review them and reopen if needed.
          </p>
          <ul className="flex flex-wrap gap-2 text-sm">
            {s.reappeared.map((r) => (
              <li key={r.finding_ref}>
                <Link className="rounded-md bg-navy-800 px-2 py-1 font-mono text-xs text-ink hover:text-accent" to={`/vulnerabilities?assessment=${job.assessment_id}&q=${encodeURIComponent(r.finding_ref)}&status=all`}>
                  {r.finding_ref}
                </Link>{" "}
                <span className="text-xs text-ink-faint">{FINDING_STATUS_LABEL[r.status as FindingStatus] ?? r.status}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <div className="grid gap-5 xl:grid-cols-2">
        <IssueList title="Errors" tone="error" items={s.errors} total={s.error_count} empty="No record was rejected." />
        <IssueList title="Warnings" tone="warning" items={s.warnings} total={s.warning_count} empty="No warnings." />
      </div>

      <Card title="File">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-ink-faint">Size</dt>
          <dd className="text-ink">{formatBytes(job.size_bytes)}</dd>
          <dt className="text-ink-faint">SHA-256</dt>
          <dd className="break-all font-mono text-xs text-ink">{job.sha256}</dd>
          <dt className="text-ink-faint">Mode</dt>
          <dd className="text-ink-muted">File import. The file itself is not stored; each record's original data is kept with the finding it produced.</dd>
        </dl>
      </Card>
    </div>
  );
}

function Stat({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="rounded-xl border border-line bg-navy-900 px-4 py-3">
      <div className="text-[11px] uppercase tracking-wider text-ink-faint">{label}</div>
      <div className="tabular mt-1 text-xl font-semibold text-ink">{typeof value === "number" ? fmtNumber(value) : value}</div>
      {hint && <div className="mt-0.5 text-xs text-ink-faint">{hint}</div>}
    </div>
  );
}

function IssueList({ title, items, total, empty, tone }: { title: string; items: ImportIssue[]; total: number; empty: string; tone: "error" | "warning" }) {
  return (
    <Card title={`${title}${total ? ` (${fmtNumber(total)})` : ""}`}>
      {items.length === 0 ? (
        <p className="text-sm text-ink-faint">{empty}</p>
      ) : (
        <>
          <ul className="max-h-80 space-y-1.5 overflow-y-auto text-sm">
            {items.map((issue, i) => (
              <li key={i} className="flex gap-2">
                <span className={tone === "error" ? "shrink-0 text-sev-critical" : "shrink-0 text-sev-medium"}>
                  {issue.record != null ? `#${issue.record}` : "file"}
                </span>
                <span className="break-words text-ink">{issue.message}</span>
              </li>
            ))}
          </ul>
          {total > items.length && <p className="mt-2 text-xs text-ink-faint">Showing the first {items.length} of {fmtNumber(total)}.</p>}
        </>
      )}
    </Card>
  );
}

function UndoButton({ job }: { job: ImportDetail }) {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const undo = useAction();
  const close = () => {
    setOpen(false);
    undo.clearError();
  };
  const touched =
    undo.error?.status === 409 && undo.error.details && !Array.isArray(undo.error.details)
      ? ((undo.error.details as { finding_refs?: string[] }).finding_refs ?? [])
      : [];
  const confirm = async () => {
    const result = await undo.run(() => api.undo(job.id));
    if (result) navigate(`/vulnerabilities/import?assessment=${job.assessment_id}`, { replace: true, state: { undone: { file: job.original_filename, ...result } } });
  };
  return (
    <>
      <Button onClick={() => setOpen(true)}>
        <Undo2 size={14} /> Undo import
      </Button>
      <Dialog open={open} title={`Undo ${job.original_filename}`} onClose={close}>
        <div className="space-y-4 text-sm text-ink-muted">
          <p>
            Remove the {job.stats.findings_created} finding(s) and the assets this import created, and the evidence and scanner sources it added to existing findings.
            Undo works only while none of its findings has been worked on. The undo is recorded in the audit log.
          </p>
          {undo.error && <ErrorState message={undo.error.message} requestId={undo.error.requestId} />}
          {touched.length > 0 && (
            <p className="text-xs">
              Worked on:{" "}
              {touched.map((ref, i) => (
                <span key={ref}>
                  {i > 0 && ", "}
                  <Link className="font-mono text-accent hover:underline" to={`/vulnerabilities?assessment=${job.assessment_id}&q=${encodeURIComponent(ref)}&status=all`}>
                    {ref}
                  </Link>
                </span>
              ))}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <Button onClick={close}>Cancel</Button>
            {touched.length === 0 && (
              <Button className="!border-sev-critical/50 !text-sev-critical" disabled={undo.pending} onClick={confirm}>
                {undo.pending ? "Undoing…" : "Undo import"}
              </Button>
            )}
          </div>
        </div>
      </Dialog>
    </>
  );
}
