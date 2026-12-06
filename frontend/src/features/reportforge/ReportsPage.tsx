import { FilePlus2, FileText } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { ApiError } from "../../api/client";
import { reports } from "../../api/endpoints";
import type { Assessment, ReportCatalog, ReportStatus, ReportType } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, EmptyState, ErrorState, Pill, Select, Skeleton } from "../../components/ui";
import { Dialog, Field, TextInput } from "../../components/ui/form";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtNumber, fmtRelative } from "../../lib/format";
import { ReportStatusPill } from "./reportBadges";
import { REPORT_STATUS_LABEL } from "./reportMeta";

const PAGE_SIZE = 25;
const STATUSES: ReportStatus[] = ["draft", "in_review", "final"];

/** ReportForge: the reports of one assessment (Phase 10). */
export function ReportsPage() {
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const { get, set, page } = useUrlState();
  const navigate = useNavigate();
  const assessment = choices.items.find((a) => a.id === get("assessment"));
  const q = get("q");
  const statusRaw = get("status");
  const status = (STATUSES as string[]).includes(statusRaw) ? (statusRaw as ReportStatus) : undefined;
  const catalog = useApi("report-catalog", (s) => reports.catalog(s));
  const typeRaw = get("type");
  const type = catalog.data?.types.some((t) => t.key === typeRaw) ? (typeRaw as ReportType) : undefined;
  const [creating, setCreating] = useState(false);

  const key = assessment ? `reports:${assessment.id}:${q}:${status ?? ""}:${type ?? ""}:${page}` : null;
  const list = useApi(
    key,
    (s) => reports.list(assessment!.id, { q: q || undefined, status, report_type: type, page, page_size: PAGE_SIZE }, s),
    { keepPrevious: true },
  );
  const filtered = !!(q || status || type);
  const canWrite = !!assessment?.permissions.write_reports;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">ReportForge</h1>
          <p className="mt-1 max-w-3xl text-sm text-ink-muted">
            Reports built from the findings you choose. Edit every section, review AI drafts, then export PDF, Word or Excel. Official CVSS
            ratings are shown as recorded; VULNEX's contextual priority appears beside them, never in their place.
          </p>
        </div>
        {assessment && canWrite && (
          <Button variant="primary" onClick={() => setCreating(true)} disabled={!catalog.data}>
            <FilePlus2 size={14} /> New report
          </Button>
        )}
      </div>

      <div className="flex flex-wrap items-end gap-3">
        <label className="text-xs text-ink-faint">
          Assessment
          <Select
            aria-label="Assessment"
            className="mt-1 block min-w-[16rem]"
            value={assessment?.id ?? ""}
            onChange={(e) => set({ assessment: e.target.value || null, q: null, status: null, type: null })}
          >
            <option value="">Choose…</option>
            {choices.items.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </Select>
        </label>
        {assessment && (
          <>
            <div className="min-w-[14rem] flex-1">
              <SearchInput value={q} onChange={(v) => set({ q: v || null })} label="Search reports" placeholder="Search report titles" />
            </div>
            <Select aria-label="Status" value={status ?? ""} onChange={(e) => set({ status: e.target.value || null })}>
              <option value="">Any status</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {REPORT_STATUS_LABEL[s]}
                </option>
              ))}
            </Select>
            <Select aria-label="Report type" value={type ?? ""} onChange={(e) => set({ type: e.target.value || null })}>
              <option value="">All types</option>
              {catalog.data?.types.map((t) => (
                <option key={t.key} value={t.key}>
                  {t.label}
                </option>
              ))}
            </Select>
          </>
        )}
      </div>

      {choices.error && <ErrorState message={choices.error.message} requestId={choices.error.requestId} onRetry={choices.reload} />}
      {!assessment ? (
        choices.data ? (
          <EmptyState icon={<FileText size={22} />} title={get("assessment") ? "Assessment not found" : "Choose an assessment"}>
            Reports belong to one assessment and contain only its findings and evidence.
          </EmptyState>
        ) : (
          <Skeleton className="h-40" />
        )
      ) : (
        <>
          {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
          {!list.data && !list.error && <Skeleton className="h-64" />}
          {list.data && list.data.total === 0 && (
            <EmptyState icon={<FileText size={22} />} title={filtered ? "No reports match" : "No reports yet"}>
              {filtered
                ? "Change or clear the filters."
                : canWrite
                  ? "Create a report: pick a type, and VULNEX suggests the findings and evidence to include. You can change everything before exporting."
                  : "Reports created for this assessment will appear here."}
            </EmptyState>
          )}
          {list.data && list.data.total > 0 && (
            <div className="overflow-x-auto rounded-xl border border-line" aria-busy={list.loading}>
              <table className="w-full text-sm">
                <thead className="bg-navy-900 text-left text-xs text-ink-faint">
                  <tr>
                    <th className="px-3 py-2 font-medium">Report</th>
                    <th className="px-3 py-2 font-medium">Type</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 text-right font-medium">Findings</th>
                    <th className="px-3 py-2 text-right font-medium">Issued files</th>
                    <th className="px-3 py-2 font-medium">Last change</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {list.data.items.map((r) => (
                    <tr key={r.id} className="cursor-pointer hover:bg-navy-850/60" onClick={() => navigate(`/reports/${r.id}`)}>
                      <td className="max-w-md px-3 py-2">
                        <Link
                          to={`/reports/${r.id}`}
                          className="block truncate text-ink hover:text-accent"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {r.title}
                        </Link>
                        <span className="text-[11px] text-ink-faint">version {r.version}</span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-ink-muted">{r.type_label}</td>
                      <td className="px-3 py-2">
                        <ReportStatusPill status={r.status} />
                      </td>
                      <td className="px-3 py-2 text-right text-ink-muted">{r.findings_count}</td>
                      <td className="px-3 py-2 text-right text-ink-muted">{r.artifacts_count}</td>
                      <td className="whitespace-nowrap px-3 py-2 text-ink-faint" title={r.updated_at}>
                        {fmtRelative(r.updated_at)}
                        {r.updated_by && <span className="block text-[11px]">{r.updated_by}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {list.data && (
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-ink-faint">
              <span>
                {fmtNumber(list.data.total)} report{list.data.total === 1 ? "" : "s"}
              </span>
              <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={(p) => set({ page: String(p) })} />
            </div>
          )}
          {creating && catalog.data && (
            <CreateReportDialog
              assessment={assessment}
              catalog={catalog.data}
              onClose={() => setCreating(false)}
              onCreated={(id) => navigate(`/reports/${id}`)}
            />
          )}
        </>
      )}
      {assessment && !canWrite && (
        <p className="text-xs text-ink-faint">
          <Pill className="mr-1">Read-only</Pill>
          {current?.is_demo
            ? "The demo workspace is read-only."
            : assessment.status === "archived"
              ? "This assessment is archived: its reports can be read and exported, not changed."
              : "Testers, leads and managers of this assessment create reports; reviewers approve them."}
        </p>
      )}
    </div>
  );
}

export function CreateReportDialog({
  assessment,
  catalog,
  onClose,
  onCreated,
}: {
  assessment: Assessment;
  catalog: ReportCatalog;
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const [type, setType] = useState<ReportType>("technical_vapt");
  const [title, setTitle] = useState("");
  const [auto, setAuto] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const spec = catalog.types.find((t) => t.key === type)!;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const d = await reports.create({
        assessment_id: assessment.id,
        report_type: type,
        title: title.trim() || null,
        select_findings: auto,
      });
      onCreated(d.id);
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(0, "unknown", "Could not create the report."));
      setBusy(false);
    }
  }

  return (
    <Dialog open title="New report" onClose={onClose} wide>
      <form onSubmit={submit} className="space-y-4">
        <fieldset>
          <legend className="mb-2 text-xs font-medium text-ink-muted">Report type</legend>
          <div className="grid gap-2 sm:grid-cols-3">
            {catalog.types.map((t) => (
              <label
                key={t.key}
                className={`cursor-pointer rounded-lg border p-2.5 text-sm ${type === t.key ? "border-accent/60 bg-accent/10" : "border-line hover:border-line-strong"}`}
              >
                <input
                  type="radio"
                  name="report-type"
                  value={t.key}
                  checked={type === t.key}
                  onChange={() => setType(t.key)}
                  className="sr-only"
                />
                <span className="block font-medium text-ink">{t.label}</span>
                <span className="mt-0.5 block text-xs text-ink-faint">{t.description}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <Field
          label="Title"
          htmlFor="report-title"
          hint={`Leave empty for “${spec.label} — ${assessment.name}”.`}
          error={error?.fieldErrors.title}
        >
          <TextInput id="report-title" value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <label className="flex items-start gap-2 text-sm text-ink">
          <input type="checkbox" className="mt-1" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
          <span>
            Suggest findings and evidence
            <span className="block text-xs text-ink-faint">
              {spec.selects} Up to three unrestricted pieces of evidence per finding are chosen; change any of it afterwards.
            </span>
          </span>
        </label>
        {error && !error.fieldErrors.title && (
          <p role="alert" className="text-sm text-sev-critical">
            {error.message}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Creating…" : "Create report"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
