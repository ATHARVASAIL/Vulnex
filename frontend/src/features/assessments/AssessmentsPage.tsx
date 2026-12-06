import { ChevronLeft, ChevronRight, ClipboardList, Plus, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";

import { assessments as api } from "../../api/endpoints";
import type { AssessmentListParams, AssessmentStatus, AssessmentType } from "../../api/types";
import { useAuth } from "../../app/AuthContext";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";
import { fmtDate } from "../../lib/format";
import { ASSESSMENT_STATUS_LABEL, ASSESSMENT_TYPE_LABEL, MEMBER_ROLE_LABEL } from "../../lib/labels";
import { StatusBadge } from "./StatusBadge";

const PAGE_SIZE = 20;
const SORTS = { updated: "Recently updated", name: "Name", start_date: "Start date", status: "Status" } as const;

export function AssessmentsPage() {
  const { me } = useAuth();
  const { current } = useWorkspace();
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();

  const q = sp.get("q") ?? "";
  const status = (sp.get("status") ?? "") as AssessmentStatus | "";
  const type = (sp.get("type") ?? "") as AssessmentType | "";
  const sort = (sp.get("sort") ?? "updated") as keyof typeof SORTS;
  const page = Math.max(1, Number(sp.get("page")) || 1);

  const set = (patch: Record<string, string>) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [k, v] of Object.entries(patch)) {
          if (v) next.set(k, v);
          else next.delete(k);
        }
        if (!("page" in patch)) next.delete("page");
        return next;
      },
      { replace: true },
    );

  // Debounced search box.
  const [text, setText] = useState(q);
  const [pushed, setPushed] = useState(q);
  if (q !== pushed) {
    setPushed(q);
    setText(q);
  }
  useEffect(() => {
    if (text === pushed) return;
    const t = window.setTimeout(() => {
      setPushed(text);
      set({ q: text.trim() });
    }, 300);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `set` is recreated each render
  }, [text, pushed]);

  const params: AssessmentListParams = useMemo(
    () => ({
      workspace_id: current?.id,
      q: q || undefined,
      status: status ? [status] : undefined,
      assessment_type: type ? [type] : undefined,
      sort: sort in SORTS ? sort : "updated",
      page,
      page_size: PAGE_SIZE,
    }),
    [current?.id, q, status, type, sort, page],
  );
  const list = useApi(current ? `assessments:${JSON.stringify(params)}` : null, (s) => api.list(params, s), { keepPrevious: true });
  const data = list.data;
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;
  const ownWorkspace = current && me && current.id === me.organization.id;
  const canCreate = Boolean(ownWorkspace && me?.permissions.create_assessment);
  const filtered = Boolean(q || status || type);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">Assessments</h1>
          <p className="mt-1 text-sm text-ink-muted">
            {current?.name}
            {current?.is_demo && " · read-only sample data"}
            {me && !me.permissions.view_all_assessments && !current?.is_demo && " · showing assessments you are a member of"}
          </p>
        </div>
        {canCreate && (
          <Button variant="primary" onClick={() => navigate("/assessments/new")}>
            <Plus size={15} /> New assessment
          </Button>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-line bg-navy-900/60 p-3">
        <div className="relative min-w-[14rem] flex-1">
          <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
          <input
            type="search"
            aria-label="Search assessments"
            placeholder="Search name, client or application…"
            value={text}
            maxLength={200}
            onChange={(e) => setText(e.target.value)}
            className="h-9 w-full rounded-lg border border-line bg-navy-850 pl-9 pr-3 text-sm text-ink placeholder:text-ink-faint hover:border-line-strong focus:border-accent/60"
          />
        </div>
        <Select aria-label="Status" value={status} onChange={(e) => set({ status: e.target.value })}>
          <option value="">All statuses</option>
          {Object.entries(ASSESSMENT_STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
        <Select aria-label="Type" value={type} onChange={(e) => set({ type: e.target.value })}>
          <option value="">All types</option>
          {Object.entries(ASSESSMENT_TYPE_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
        <Select aria-label="Sort" value={sort} onChange={(e) => set({ sort: e.target.value === "updated" ? "" : e.target.value })}>
          {Object.entries(SORTS).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
      </div>

      {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}

      <Card bodyClassName="p-0">
        {!data && list.loading ? (
          <div className="space-y-2 p-5" aria-busy="true">
            {Array.from({ length: 5 }, (_, i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : data && data.items.length === 0 ? (
          <EmptyState icon={<ClipboardList size={22} />} title={filtered ? "No assessments match these filters" : "No assessments yet"}>
            {filtered
              ? "Try a different search or clear the filters."
              : canCreate
                ? "Create the first assessment to start tracking assets, findings and evidence."
                : "You'll see assessments here once you are added to one."}
          </EmptyState>
        ) : (
          data && (
            <div className={list.loading ? "overflow-x-auto opacity-60 transition-opacity" : "overflow-x-auto"}>
              <table className="w-full min-w-[56rem] text-sm">
                <thead>
                  <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-faint">
                    <th className="px-5 py-3 font-medium">Assessment</th>
                    <th className="px-3 py-3 font-medium">Type</th>
                    <th className="px-3 py-3 font-medium">Status</th>
                    <th className="px-3 py-3 font-medium">Dates</th>
                    <th className="px-3 py-3 text-right font-medium">Team</th>
                    <th className="px-3 py-3 text-right font-medium">Findings</th>
                    <th className="px-5 py-3 font-medium">Your role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {data.items.map((a) => (
                    <tr key={a.id} className="hover:bg-navy-850/50">
                      <td className="px-5 py-3">
                        <Link to={`/assessments/${a.id}`} className="font-medium text-ink hover:text-accent">
                          {a.name}
                        </Link>
                        <div className="text-xs text-ink-faint">
                          {a.client_name}
                          {a.application_name ? ` · ${a.application_name}` : ""}
                        </div>
                      </td>
                      <td className="px-3 py-3 text-ink-muted">{ASSESSMENT_TYPE_LABEL[a.assessment_type]}</td>
                      <td className="px-3 py-3">
                        <StatusBadge status={a.status} />
                      </td>
                      <td className="tabular px-3 py-3 text-xs text-ink-muted">
                        {a.start_date ? fmtDate(a.start_date, { month: "short", day: "numeric", year: "numeric" }) : "—"}
                        {a.end_date ? ` → ${fmtDate(a.end_date, { month: "short", day: "numeric", year: "numeric" })}` : ""}
                      </td>
                      <td className="tabular px-3 py-3 text-right text-ink-muted">{a.member_count}</td>
                      <td className="tabular px-3 py-3 text-right text-ink-muted">{a.vulnerability_count}</td>
                      <td className="px-5 py-3 text-xs text-ink-muted">{a.my_role ? MEMBER_ROLE_LABEL[a.my_role] : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}
      </Card>

      {data && data.total > PAGE_SIZE && (
        <nav className="flex items-center justify-between text-sm text-ink-muted" aria-label="Pagination">
          <span>
            {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, data.total)} of {data.total}
          </span>
          <div className="flex gap-2">
            <Button size="sm" disabled={page <= 1} onClick={() => set({ page: String(page - 1) })}>
              <ChevronLeft size={14} /> Previous
            </Button>
            <Button size="sm" disabled={page >= pages} onClick={() => set({ page: String(page + 1) })}>
              Next <ChevronRight size={14} />
            </Button>
          </div>
        </nav>
      )}
    </div>
  );
}
