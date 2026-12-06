import clsx from "clsx";
import { ShieldAlert } from "lucide-react";
import { Link } from "react-router";

import { vulnerabilities as api } from "../../api/endpoints";
import type { VulnerabilityListParams, VulnerabilityPage } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { EmptyState, ErrorState, SeverityBadge, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { StatusBadge } from "./FindingBadges";

export function FindingsRows({
  page,
  compact,
  loading,
  selected,
  onSelect,
}: {
  page: VulnerabilityPage;
  compact?: boolean;
  loading?: boolean;
  /** Phase 11: row selection for bulk assignment. */
  selected?: Set<string>;
  onSelect?: (ids: string[], on: boolean) => void;
}) {
  const selectable = !!selected && !!onSelect;
  const allOn = selectable && page.items.length > 0 && page.items.every((v) => selected!.has(v.id));
  return (
    <div className={clsx("overflow-x-auto", loading && "opacity-60")}>
      <table className={clsx("w-full text-sm", !compact && "min-w-[64rem]")}>
        <thead>
          <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-faint">
            {selectable && (
              <th className="w-8 py-3 pl-4">
                <input
                  type="checkbox"
                  aria-label="Select all findings on this page"
                  checked={allOn}
                  onChange={(e) =>
                    onSelect!(
                      page.items.map((v) => v.id),
                      e.target.checked,
                    )
                  }
                />
              </th>
            )}
            <th className="px-4 py-3 font-medium">ID</th>
            <th className="px-3 py-3 font-medium">Finding</th>
            <th className="px-3 py-3 font-medium">Severity</th>
            <th className="px-3 py-3 text-right font-medium">CVSS</th>
            <th className="px-3 py-3 font-medium">Status</th>
            {!compact && <th className="px-3 py-3 font-medium">Asset</th>}
            {!compact && <th className="px-3 py-3 font-medium">Owner · due</th>}
            {!compact && <th className="px-4 py-3 font-medium">Updated</th>}
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {page.items.map((v) => (
            <tr key={v.id} className={clsx("hover:bg-navy-850/50", selected?.has(v.id) && "bg-accent/5")}>
              {selectable && (
                <td className="py-2.5 pl-4">
                  <input
                    type="checkbox"
                    aria-label={`Select ${v.finding_ref}`}
                    checked={selected!.has(v.id)}
                    onChange={(e) => onSelect!([v.id], e.target.checked)}
                  />
                </td>
              )}
              <td className="tabular whitespace-nowrap px-4 py-2.5 font-mono text-xs text-ink-muted">{v.finding_ref}</td>
              <td className="px-3 py-2.5">
                <Link to={`/vulnerabilities/${v.id}`} className="font-medium text-ink hover:text-accent">
                  {v.title}
                </Link>
                <div className="max-w-[28rem] truncate text-xs text-ink-faint">
                  {v.http_method ? `${v.http_method} ` : ""}
                  {v.endpoint ?? v.category ?? ""}
                  {!compact && ` · ${v.assessment_name}`}
                  {v.duplicate_of && ` · merged into ${v.duplicate_of.name.split(" ")[0]}`}
                  {v.merged_duplicates > 0 && ` · ${v.merged_duplicates} duplicate(s) merged in`}
                </div>
              </td>
              <td className="px-3 py-2.5">
                <SeverityBadge severity={v.severity} />
              </td>
              <td className="tabular px-3 py-2.5 text-right text-ink-muted">{v.cvss_score?.toFixed(1) ?? "—"}</td>
              <td className="px-3 py-2.5">
                <StatusBadge status={v.status} />
              </td>
              {!compact && <td className="px-3 py-2.5 text-xs text-ink-muted">{v.asset?.name ?? "—"}</td>}
              {!compact && (
                <td className="px-3 py-2.5 text-xs text-ink-muted">
                  {v.owner?.name ?? "—"}
                  {v.remediation_due_date && (
                    <span
                      className={clsx(
                        "block whitespace-nowrap text-[11px]",
                        v.overdue ? "font-medium text-sev-critical" : "text-ink-faint",
                      )}
                    >
                      {v.overdue ? "Overdue · " : "Due "}
                      {v.remediation_due_date}
                    </span>
                  )}
                </td>
              )}
              {!compact && <td className="whitespace-nowrap px-4 py-2.5 text-xs text-ink-faint">{fmtRelative(v.updated_at)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Self-loading findings table for embedding (asset and assessment pages). */
export function FindingsTable({ params, compact }: { params: VulnerabilityListParams; compact?: boolean }) {
  const { current } = useWorkspace();
  // Scoped to an assessment or asset: the server uses that record's workspace,
  // so a demo asset's findings show even when another workspace is selected.
  const scoped = Boolean(params.assessment_id || params.asset_id);
  const p = scoped ? params : { workspace_id: current?.id, ...params };
  const res = useApi(scoped || current ? `findings:${JSON.stringify(p)}` : null, (s) => api.list(p, s));
  if (res.error) return <ErrorState message={res.error.message} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="h-24" />;
  if (res.data.items.length === 0) return <EmptyState icon={<ShieldAlert size={20} />} title="No active findings" />;
  return (
    <>
      <FindingsRows page={res.data} compact={compact} />
      {res.data.total > res.data.items.length && (
        <p className="mt-2 text-xs text-ink-faint">
          Showing {res.data.items.length} of {res.data.total}.
        </p>
      )}
    </>
  );
}
