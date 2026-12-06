import { FileUp } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { imports as api } from "../../api/endpoints";
import { useWorkspace } from "../../app/WorkspaceContext";
import { EmptyState, ErrorState, Skeleton } from "../../components/ui";
import { Pagination } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { ImportStatusBadge } from "./ImportBadges";

/**
 * Imports of the selected workspace, or of one assessment, newest first.
 * `paginate` pages through all of them; otherwise only the newest are shown
 * with a link to the full list.
 */
export function ImportsTable({
  assessmentId,
  pageSize = 10,
  compact,
  paginate,
}: {
  assessmentId?: string;
  pageSize?: number;
  compact?: boolean;
  paginate?: boolean;
}) {
  const { current } = useWorkspace();
  const [pageState, setPage] = useState({ scope: assessmentId, page: 1 });
  // A new scope starts again at page 1.
  const page = pageState.scope === assessmentId ? pageState.page : 1;
  // Scoped to an assessment, the server uses that assessment's workspace.
  const scope = assessmentId ? { assessment_id: assessmentId } : { workspace_id: current?.id };
  const params = { ...scope, page, page_size: pageSize };
  const res = useApi(assessmentId || current ? `imports:${JSON.stringify(params)}` : null, (s) => api.list(params, s), { keepPrevious: true });
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="h-24" />;
  if (res.data.items.length === 0) return <EmptyState icon={<FileUp size={20} />} title="No imports yet" />;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-faint">
            <th className="px-4 py-2.5 font-medium">File</th>
            <th className="px-3 py-2.5 font-medium">Status</th>
            <th className="px-3 py-2.5 text-right font-medium">New</th>
            <th className="px-3 py-2.5 text-right font-medium">Known</th>
            {!compact && <th className="px-3 py-2.5 font-medium">Assessment</th>}
            <th className="px-4 py-2.5 font-medium">Imported</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {res.data.items.map((j) => (
            <tr key={j.id} className="hover:bg-navy-850/50">
              <td className="px-4 py-2.5">
                <Link to={`/imports/${j.id}`} className="break-all font-medium text-ink hover:text-accent">
                  {j.original_filename}
                </Link>
                <div className="text-xs text-ink-faint">{j.importer_label}</div>
              </td>
              <td className="px-3 py-2.5">
                <ImportStatusBadge status={j.status} />
              </td>
              <td className="tabular px-3 py-2.5 text-right text-ink">{j.findings_created}</td>
              <td className="tabular px-3 py-2.5 text-right text-ink-muted">{j.findings_matched}</td>
              {!compact && <td className="px-3 py-2.5 text-xs text-ink-muted">{j.assessment_name}</td>}
              <td className="whitespace-nowrap px-4 py-2.5 text-xs text-ink-faint">
                {fmtRelative(j.created_at)}
                {j.uploaded_by && <div>{j.uploaded_by}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {paginate ? (
        <div className="px-4 py-3">
          <Pagination page={page} pageSize={pageSize} total={res.data.total} onPage={(p) => setPage({ scope: assessmentId, page: p })} />
        </div>
      ) : (
        res.data.total > res.data.items.length && (
          <p className="px-4 py-2 text-xs text-ink-faint">
            Showing the {res.data.items.length} most recent of {res.data.total}.{" "}
            <Link className="text-accent hover:underline" to={`/vulnerabilities/import${assessmentId ? `?assessment=${assessmentId}` : ""}`}>
              All imports
            </Link>
          </p>
        )
      )}
    </div>
  );
}
