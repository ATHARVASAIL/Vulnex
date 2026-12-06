import { CalendarClock } from "lucide-react";
import { Link } from "react-router";

import { remediation } from "../../api/endpoints";
import { Card, ErrorState, SeverityBadge, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";

/** Remediation progress of one assessment (Phase 11): who owns what, what is late. */
export function RemediationCard({ assessmentId }: { assessmentId: string }) {
  const res = useApi(`remediation:${assessmentId}`, (s) => remediation.summary(assessmentId, s));
  const base = `/vulnerabilities?assessment=${assessmentId}`;
  return (
    <Card title="Remediation" subtitle="Open, confirmed and awaiting-retest findings; merged duplicates aren't counted.">
      {res.error && <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />}
      {!res.data && !res.error && <Skeleton className="h-32" />}
      {res.data && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <Stat label="Open" value={res.data.open} to={base} />
            <Stat label="Overdue" value={res.data.overdue} to={`${base}&overdue=1&sort=due`} alert={res.data.overdue > 0} />
            <Stat label="Due in 14 days" value={res.data.due_soon} to={`${base}&sort=due`} />
            <Stat label="No due date" value={res.data.without_due_date} />
            <Stat label="Unassigned" value={res.data.unassigned} to={`${base}&unassigned=1`} />
          </div>
          {res.data.owners.length > 0 && (
            <div>
              <h3 className="mb-1.5 text-xs font-medium text-ink-faint">By owner</h3>
              <ul className="divide-y divide-line/60">
                {res.data.owners.map((o) => (
                  <li key={o.owner_id ?? "none"} className="flex items-center justify-between gap-3 py-1.5 text-sm">
                    {o.owner_id ? (
                      <Link to={`${base}&owner=${o.owner_id}`} className="truncate text-ink hover:text-accent">
                        {o.name}
                      </Link>
                    ) : (
                      <span className="text-ink-muted">{o.name}</span>
                    )}
                    <span className="shrink-0 text-xs text-ink-muted">
                      {o.open} open
                      {o.overdue > 0 && <span className="text-sev-critical"> · {o.overdue} overdue</span>}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {res.data.overdue_items.length > 0 && (
            <div>
              <h3 className="mb-1.5 flex items-center gap-1 text-xs font-medium text-ink-faint">
                <CalendarClock size={12} /> Longest overdue
              </h3>
              <ul className="divide-y divide-line/60">
                {res.data.overdue_items.map((v) => (
                  <li key={v.id} className="flex items-center gap-2 py-1.5 text-sm">
                    <SeverityBadge severity={v.severity} />
                    <Link to={`/vulnerabilities/${v.id}`} className="min-w-0 flex-1 truncate text-ink hover:text-accent">
                      <span className="font-mono text-xs text-ink-faint">{v.finding_ref}</span> {v.title}
                    </Link>
                    <span className="shrink-0 text-xs text-sev-critical">
                      {v.days_overdue} day{v.days_overdue === 1 ? "" : "s"} late
                    </span>
                    <span className="hidden w-32 shrink-0 truncate text-right text-xs text-ink-faint sm:block">
                      {v.owner ?? "Unassigned"}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {res.data.open === 0 && <p className="text-sm text-ink-muted">Nothing is waiting for remediation.</p>}
        </div>
      )}
    </Card>
  );
}

function Stat({ label, value, to, alert }: { label: string; value: number; to?: string; alert?: boolean }) {
  const body = (
    <>
      <div className={`text-xl font-semibold ${alert ? "text-sev-critical" : "text-ink"}`}>{value}</div>
      <div className="text-xs text-ink-faint">{label}</div>
    </>
  );
  return to ? (
    <Link to={to} className="rounded-lg border border-line px-3 py-2 hover:border-line-strong">
      {body}
    </Link>
  ) : (
    <div className="rounded-lg border border-line px-3 py-2">{body}</div>
  );
}
