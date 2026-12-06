import { CheckCircle2, FileText, FolderLock, Image as ImageIcon, Lock, Upload, X } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { evidence, vulnerabilities } from "../../api/endpoints";
import type { EvidenceKind, EvidenceType } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, EmptyState, ErrorState, Pill, Select, Skeleton } from "../../components/ui";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtNumber, fmtRelative } from "../../lib/format";
import { EVIDENCE_TYPE_LABEL } from "../../lib/labels";
import { formatBytes } from "../imports/guess";
import { UploadDialog } from "./dialogs";
import { useEvidenceLimits } from "./useEvidenceLimits";
import { EVIDENCE_TYPES, formatLimit } from "./evidenceMeta";
import { EvidenceFlags } from "./shared";

const PAGE_SIZE = 25;

function KindIcon({ kind }: { kind: EvidenceKind }) {
  const Icon = kind === "image" ? ImageIcon : FileText;
  return <Icon size={14} className="shrink-0 text-ink-faint" aria-label={kind} />;
}

/** Evidence Library: every piece of evidence in one assessment (Phase 9). */
export function EvidencePage() {
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const { get, set, page } = useUrlState();
  const navigate = useNavigate();
  const assessment = choices.items.find((a) => a.id === get("assessment"));
  const q = get("q");
  const typeRaw = get("type");
  const type = (EVIDENCE_TYPES as string[]).includes(typeRaw) ? (typeRaw as EvidenceType) : undefined;
  const sourceRaw = get("source");
  const source = sourceRaw === "upload" || sourceRaw === "import" ? sourceRaw : undefined;
  const restrictedRaw = get("restricted");
  const restricted = restrictedRaw === "yes" ? true : restrictedRaw === "no" ? false : undefined;
  const findingRaw = get("finding");
  const finding = /^[0-9a-f-]{36}$/i.test(findingRaw) ? findingRaw : undefined;
  const [uploading, setUploading] = useState(false);
  const [flash, setFlash] = useState<string>();
  const [nonce, setNonce] = useState(0);

  const key = assessment
    ? `evidence:${assessment.id}:${q}:${type ?? ""}:${source ?? ""}:${restrictedRaw}:${finding ?? ""}:${page}:${nonce}`
    : null;
  const list = useApi(
    key,
    (s) =>
      evidence.list(
        assessment!.id,
        { q: q || undefined, evidence_type: type, source, restricted, vulnerability_id: finding, page, page_size: PAGE_SIZE },
        s,
      ),
    { keepPrevious: true },
  );
  const limits = useEvidenceLimits(assessment?.id ?? null);
  const findingInfo = useApi(finding ? `ev-filter-finding:${finding}` : null, (s) => vulnerabilities.get(finding!, s));
  const filtered = !!(q || type || source || restricted !== undefined || finding);
  const canUpload = !!assessment?.permissions.manage_evidence;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">Evidence Library</h1>
          <p className="mt-1 max-w-3xl text-sm text-ink-muted">
            Requests, responses, screenshots, logs, notes and documents for one assessment. Uploads are checked by content and stored
            under random names; credentials are masked when shown; every change keeps the previous version.
          </p>
        </div>
        {assessment && canUpload && (
          <Button variant="primary" onClick={() => setUploading(true)}>
            <Upload size={14} /> Add evidence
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
            onChange={(e) => {
              setFlash(undefined);
              set({ assessment: e.target.value || null, q: null, type: null, source: null, restricted: null, finding: null });
            }}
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
              <SearchInput value={q} onChange={(v) => set({ q: v || null })} label="Search evidence" placeholder="Search title, file name or finding ID" />
            </div>
            <Select aria-label="Type" value={type ?? ""} onChange={(e) => set({ type: e.target.value || null })}>
              <option value="">All types</option>
              {EVIDENCE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {EVIDENCE_TYPE_LABEL[t]}
                </option>
              ))}
            </Select>
            <Select aria-label="Source" value={source ?? ""} onChange={(e) => set({ source: e.target.value || null })}>
              <option value="">Uploaded and imported</option>
              <option value="upload">Uploaded</option>
              <option value="import">Imported</option>
            </Select>
            <Select aria-label="Restricted" value={restrictedRaw === "yes" || restrictedRaw === "no" ? restrictedRaw : ""} onChange={(e) => set({ restricted: e.target.value || null })}>
              <option value="">Restricted or not</option>
              <option value="yes">Restricted</option>
              <option value="no">Not restricted</option>
            </Select>
          </>
        )}
      </div>

      {finding && assessment && (
        <p className="flex flex-wrap items-center gap-2 text-sm text-ink-muted">
          Evidence for
          <Link to={`/vulnerabilities/${finding}`} className="text-accent hover:underline">
            {findingInfo.data ? `${findingInfo.data.finding_ref} · ${findingInfo.data.title}` : "one finding"}
          </Link>
          and its merged duplicates
          <button type="button" className="rounded p-0.5 text-ink-faint hover:text-ink" aria-label="Show all evidence" onClick={() => set({ finding: null })}>
            <X size={14} />
          </button>
        </p>
      )}

      {flash && (
        <p role="status" className="flex items-center gap-2 rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink">
          <CheckCircle2 size={15} className="text-accent" /> {flash}
        </p>
      )}
      {choices.error && <ErrorState message={choices.error.message} requestId={choices.error.requestId} onRetry={choices.reload} />}
      {!assessment ? (
        choices.data ? (
          <EmptyState icon={<FolderLock size={22} />} title={get("assessment") ? "Assessment not found" : "Choose an assessment"}>
            Evidence belongs to one assessment and is visible only to people with access to it.
          </EmptyState>
        ) : (
          <Skeleton className="h-40" />
        )
      ) : (
        <>
          {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
          {!list.data && !list.error && <Skeleton className="h-64" />}
          {list.data && list.data.total === 0 && (
            <EmptyState icon={<FolderLock size={22} />} title={filtered ? "No evidence matches" : "No evidence yet"}>
              {filtered
                ? "Change or clear the filters."
                : canUpload
                  ? "Add a request, response, screenshot or note. Evidence imported with scanner results appears here too."
                  : "Evidence uploaded or imported for this assessment will appear here."}
            </EmptyState>
          )}
          {list.data && list.data.total > 0 && (
            <div className="overflow-x-auto rounded-xl border border-line" aria-busy={list.loading}>
              <table className="w-full text-sm">
                <thead className="bg-navy-900 text-left text-xs text-ink-faint">
                  <tr>
                    <th className="px-3 py-2 font-medium">Evidence</th>
                    <th className="px-3 py-2 font-medium">Type</th>
                    <th className="px-3 py-2 font-medium">Finding</th>
                    <th className="px-3 py-2 font-medium">Source</th>
                    <th className="px-3 py-2 text-right font-medium">Size</th>
                    <th className="px-3 py-2 text-right font-medium">Links · notes</th>
                    <th className="px-3 py-2 font-medium">Added</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {list.data.items.map((e) => (
                    <tr key={e.id} className="cursor-pointer hover:bg-navy-850/60" onClick={() => navigate(`/evidence/${e.id}`)}>
                      <td className="max-w-md px-3 py-2">
                        <div className="flex items-center gap-2">
                          <KindIcon kind={e.kind} />
                          <Link to={`/evidence/${e.id}`} className="min-w-0 truncate text-ink hover:text-accent" onClick={(ev) => ev.stopPropagation()}>
                            {e.title}
                          </Link>
                          <EvidenceFlags restricted={e.restricted} sensitive={e.is_sensitive} />
                          {e.version > 1 && <span className="text-[11px] text-ink-faint">v{e.version}</span>}
                        </div>
                        {e.original_filename && <div className="truncate pl-6 text-[11px] text-ink-faint">{e.original_filename}</div>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-ink-muted">{EVIDENCE_TYPE_LABEL[e.evidence_type]}</td>
                      <td className="max-w-[14rem] truncate px-3 py-2 text-ink-muted">
                        {e.finding ? (
                          <Link to={`/vulnerabilities/${e.finding.id}`} className="hover:text-accent" onClick={(ev) => ev.stopPropagation()} title={e.finding.title}>
                            {e.finding.finding_ref}
                          </Link>
                        ) : (
                          <span className="text-ink-faint">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-ink-muted">{e.source === "import" ? "Imported" : "Uploaded"}</td>
                      <td className="whitespace-nowrap px-3 py-2 text-right text-ink-muted">{e.size_bytes != null ? formatBytes(e.size_bytes) : "—"}</td>
                      <td className="px-3 py-2 text-right text-ink-muted">
                        {e.relationships} · {e.comments}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-ink-faint" title={e.created_at}>
                        {fmtRelative(e.created_at)}
                        {e.created_by && <span className="block text-[11px]">{e.created_by}</span>}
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
                {fmtNumber(list.data.total)} item{list.data.total === 1 ? "" : "s"}
                {limits.data && limits.data.quota_bytes > 0 && (
                  <>
                    {" "}
                    · storage {formatBytes(limits.data.used_bytes)} of {formatLimit(limits.data.quota_bytes)}
                  </>
                )}
                {list.data.items.some((e) => e.restricted) && (
                  <span className="ml-2 inline-flex items-center gap-1">
                    <Lock size={11} /> Restricted content opens only for testers, reviewers, leads and managers.
                  </span>
                )}
              </span>
              <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={(p) => set({ page: String(p) })} />
            </div>
          )}
          {uploading && (
            <UploadDialog
              open
              assessmentId={assessment.id}
              finding={findingInfo.data ? { id: findingInfo.data.id, label: `${findingInfo.data.finding_ref} · ${findingInfo.data.title}` } : undefined}
              onClose={() => setUploading(false)}
              onSaved={(d) => {
                setUploading(false);
                setFlash(`Added “${d.title}”.`);
                setNonce((n) => n + 1);
                limits.reload();
              }}
            />
          )}
        </>
      )}
      {assessment && !canUpload && (
        <p className="text-xs text-ink-faint">
          <Pill className="mr-1">Read-only</Pill>
          {current?.is_demo
            ? "The demo workspace is read-only."
            : assessment.status === "archived"
              ? "This assessment is archived."
              : "Your role on this assessment can view evidence but not add it."}
        </p>
      )}
    </div>
  );
}
