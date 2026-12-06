import { AlertTriangle, ArrowLeft, CheckCircle2, Lock, RefreshCw, Trash2 } from "lucide-react";
import { useCallback, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { ApiError } from "../../api/client";
import { reports } from "../../api/endpoints";
import type { ReportDetail, ReportStatus } from "../../api/types";
import { Button, ErrorState, Skeleton } from "../../components/ui";
import { Dialog, Field, TextArea } from "../../components/ui/form";
import { useApi } from "../../hooks/useApi";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtRelative } from "../../lib/format";
import { FilesTab } from "./FilesTab";
import { FindingsTab } from "./FindingsTab";
import { PreviewTab } from "./PreviewTab";
import { ReportStatusPill } from "./reportBadges";
import { isVersionConflict } from "./reportMeta";
import { SectionsTab } from "./SectionsTab";
import { SettingsTab } from "./SettingsTab";

const TABS = [
  { key: "content", label: "Sections" },
  { key: "findings", label: "Findings" },
  { key: "settings", label: "Settings" },
  { key: "preview", label: "Preview" },
  { key: "files", label: "Export" },
] as const;
type Tab = (typeof TABS)[number]["key"];

/** What every tab gets: the report, and a way to apply a change to it. */
export interface EditorProps {
  report: ReportDetail;
  /** Runs a change; the returned report replaces the one shown. Errors are shown above the tabs. */
  apply: (change: () => Promise<ReportDetail>) => Promise<boolean>;
  busy: boolean;
  /** Tells the editor that a part of a tab holds unsaved edits (or no longer does). */
  onDirty?: (part: string, dirty: boolean) => void;
}

/** The later of the fetched report (a) and the last change's result (b). On a
 * tie the fetched copy wins: it may carry fresher derived fields (warnings,
 * finding data) that don't change the report's version. */
function newer(a?: ReportDetail, b?: ReportDetail): ReportDetail | undefined {
  if (!a) return b;
  if (!b || b.id !== a.id) return a;
  return b.version > a.version ? b : a;
}

const KEPT: Tab[] = ["content", "findings", "settings"]; // tabs with edits stay mounted once opened

/** ReportForge editor for one report (Phase 10). */
export function ReportEditorPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const { get, set } = useUrlState();
  const tabRaw = get("tab");
  const tab: Tab = TABS.some((t) => t.key === tabRaw) ? (tabRaw as Tab) : "content";
  const res = useApi(`report:${id}`, (s) => reports.get(id, s));
  const [fresh, setFresh] = useState<ReportDetail>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [flash, setFlash] = useState<string>();
  const [reopening, setReopening] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [reloads, setReloads] = useState(0); // remounts the tabs, dropping stale unsaved edits
  const [visited, setVisited] = useState<Tab[]>([]); // tabs left by a tab click
  const [dirtyParts, setDirtyParts] = useState<Record<string, true>>({});
  const onDirty = useCallback(
    (part: string, dirty: boolean) =>
      setDirtyParts((x) => {
        if (!!x[part] === dirty) return x;
        const next = { ...x };
        if (dirty) next[part] = true;
        else delete next[part];
        return next;
      }),
    [],
  );
  const unsaved = Object.keys(dirtyParts).length > 0;
  const report = newer(res.data, fresh);

  const apply = async (change: () => Promise<ReportDetail>) => {
    setBusy(true);
    setError(undefined);
    setFlash(undefined);
    try {
      setFresh(await change());
      return true;
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "unknown", "The change could not be saved."));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const opened = visited.includes(tab) ? visited : [...visited, tab]; // the current tab always counts

  const reload = () => {
    setError(undefined);
    setFresh(undefined);
    setReloads((n) => n + 1);
    res.reload();
  };

  if (res.error && !report) {
    return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  }
  if (!report) return <Skeleton className="h-96" />;
  const r = report;
  const p = r.permissions;

  const move = (to: ReportStatus, done: string, note?: string) =>
    apply(() => reports.setStatus(r.id, { base_version: r.version, status: to, note })).then((ok) => ok && setFlash(done));
  // A status change must not leave edits behind: approving would lock the
  // report without them. Saving or undoing first is required.
  const held = busy || unsaved;
  const heldTitle = unsaved ? "Save or undo your unsaved changes first." : undefined;

  return (
    <div className="space-y-5">
      <div>
        <Link
          to={`/reports?assessment=${r.assessment_id}`}
          className="inline-flex items-center gap-1 text-xs text-ink-faint hover:text-ink"
        >
          <ArrowLeft size={12} /> Reports of {r.assessment_name}
        </Link>
        <div className="mt-2 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h1 className="flex flex-wrap items-center gap-2 text-xl font-semibold text-ink">
              <span className="min-w-0 break-words">{r.title}</span>
              <ReportStatusPill status={r.status} />
            </h1>
            <p className="mt-1 text-xs text-ink-faint">
              {r.type_label} · version {r.version} · {r.findings.length} finding{r.findings.length === 1 ? "" : "s"} · changed{" "}
              {fmtRelative(r.updated_at)}
              {r.updated_by && ` by ${r.updated_by}`}
              {r.finalized_at && ` · final since ${fmtRelative(r.finalized_at)}${r.finalized_by ? ` (${r.finalized_by})` : ""}`}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {unsaved && <span className="text-xs text-ink-muted">Unsaved changes</span>}
            {r.status === "draft" && p.edit && (
              <Button onClick={() => move("in_review", "Sent for review.")} disabled={held} title={heldTitle}>
                Send for review
              </Button>
            )}
            {r.status === "in_review" && p.edit && (
              <Button onClick={() => move("draft", "Back to draft.")} disabled={held} title={heldTitle}>
                Back to draft
              </Button>
            )}
            {r.status !== "final" && p.finalize && (
              <Button
                variant="primary"
                onClick={() => move("final", "Approved as final. The report is now locked.")}
                disabled={held || r.blockers.length > 0}
                title={heldTitle ?? (r.blockers.length ? r.blockers.join(" ") : "Lock the report as the approved version.")}
              >
                <CheckCircle2 size={14} /> Approve as final
              </Button>
            )}
            {r.status === "final" && p.reopen && (
              <Button onClick={() => setReopening(true)} disabled={busy}>
                Reopen
              </Button>
            )}
            {r.status !== "final" && p.delete && (
              <Button variant="ghost" onClick={() => setDeleting(true)} disabled={busy} aria-label="Delete report">
                <Trash2 size={14} />
              </Button>
            )}
          </div>
        </div>
      </div>

      {r.status === "final" && (
        <p
          className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-sm text-ink-muted ${r.changed_since_final ? "border-sev-high/40 bg-sev-high/5" : "border-accent/30 bg-accent/5"}`}
        >
          {r.changed_since_final ? (
            <AlertTriangle size={14} className="mt-0.5 shrink-0 text-sev-high" />
          ) : (
            <Lock size={14} className="mt-0.5 shrink-0 text-accent" />
          )}
          <span>
            This report is final and locked.{" "}
            {p.reopen ? "Reopen it to make changes; the reason is recorded." : "A lead or manager can reopen it."}
          </span>
        </p>
      )}
      {r.blockers.length > 0 && r.status !== "final" && (
        <div role="note" className="rounded-lg border border-sev-high/30 bg-sev-high/5 px-3 py-2 text-sm text-ink-muted">
          <p className="font-medium text-ink">Before it can be final</p>
          <ul className="mt-1 list-disc pl-5">
            {r.blockers.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </div>
      )}
      {r.warnings.filter((w) => !r.blockers.includes(w)).length > 0 && (
        <ul className="space-y-1 text-xs text-ink-muted">
          {r.warnings
            .filter((w) => !r.blockers.includes(w))
            .map((w) => (
              <li key={w} className="flex items-start gap-1.5">
                <AlertTriangle size={12} className="mt-0.5 shrink-0 text-sev-medium" /> {w}
              </li>
            ))}
        </ul>
      )}
      {flash && (
        <p role="status" className="flex items-center gap-2 rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink">
          <CheckCircle2 size={15} className="text-accent" /> {flash}
        </p>
      )}
      {error && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-ink"
        >
          <span>
            {error.message}
            {error.requestId && <span className="ml-2 text-[11px] text-ink-faint">Request {error.requestId}</span>}
          </span>
          {isVersionConflict(error) && (
            <Button size="sm" onClick={reload}>
              <RefreshCw size={12} /> Reload the report
            </Button>
          )}
        </div>
      )}

      <div role="tablist" aria-label="Report" className="flex flex-wrap gap-1 border-b border-line">
        {TABS.map((t) => (
          <button
            key={t.key}
            role="tab"
            type="button"
            id={`report-tab-${t.key}`}
            aria-controls={`report-panel-${t.key}`}
            aria-selected={tab === t.key}
            onClick={() => {
              setVisited((v) => (v.includes(tab) ? v : [...v, tab]));
              set({ tab: t.key === "content" ? null : t.key });
            }}
            className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === t.key ? "border-accent text-ink" : "border-transparent text-ink-muted hover:text-ink"}`}
          >
            {t.label}
            {t.key === "findings" && <span className="ml-1 text-xs text-ink-faint">{r.findings.length}</span>}
          </button>
        ))}
      </div>

      {/* Editing tabs stay mounted (hidden) once opened, so switching tabs keeps unsaved edits. */}
      {KEPT.filter((k) => opened.includes(k)).map((k) => (
        <div
          key={`${k}:${r.id}:${reloads}`}
          role="tabpanel"
          id={`report-panel-${k}`}
          aria-labelledby={`report-tab-${k}`}
          hidden={tab !== k}
        >
          {k === "content" && <SectionsTab report={r} apply={apply} busy={busy} onDirty={onDirty} />}
          {k === "findings" && <FindingsTab report={r} apply={apply} busy={busy} onDirty={onDirty} />}
          {k === "settings" && <SettingsTab report={r} apply={apply} busy={busy} onDirty={onDirty} />}
        </div>
      ))}
      {(tab === "preview" || tab === "files") && (
        <div role="tabpanel" id={`report-panel-${tab}`} aria-labelledby={`report-tab-${tab}`}>
          {tab === "preview" ? <PreviewTab report={r} unsaved={unsaved} /> : <FilesTab report={r} unsaved={unsaved} />}
        </div>
      )}

      {reopening && (
        <ReopenDialog
          onClose={() => setReopening(false)}
          onReopen={async (note) => {
            await move("draft", "Reopened as a draft.", note);
            setReopening(false);
          }}
        />
      )}
      {deleting && (
        <Dialog open title="Delete report" onClose={() => setDeleting(false)}>
          <p className="text-sm text-ink-muted">
            “{r.title}” and its {r.artifacts_count} issued file{r.artifacts_count === 1 ? "" : "s"} will be deleted. Findings and evidence
            are not affected. The audit log keeps a record.
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setDeleting(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await reports.remove(r.id);
                  navigate(`/reports?assessment=${r.assessment_id}`);
                } catch (e) {
                  setError(e instanceof ApiError ? e : new ApiError(0, "unknown", "Could not delete the report."));
                  setDeleting(false);
                  setBusy(false);
                }
              }}
            >
              Delete
            </Button>
          </div>
        </Dialog>
      )}
    </div>
  );
}

function ReopenDialog({ onClose, onReopen }: { onClose: () => void; onReopen: (note: string) => Promise<void> }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Dialog open title="Reopen the final report" onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          await onReopen(note.trim());
          setBusy(false);
        }}
        className="space-y-3"
      >
        <p className="text-sm text-ink-muted">The report goes back to draft. Files issued from the final version stay as they are.</p>
        <Field label="Reason" htmlFor="reopen-note" required hint="Recorded in the audit log.">
          <TextArea id="reopen-note" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} required />
        </Field>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy || !note.trim()}>
            Reopen
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
