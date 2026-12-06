import { FlaskConical, RefreshCw } from "lucide-react";
import { useMemo } from "react";

import { getAssessmentOptions, getDashboard } from "../../api/endpoints";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import type { Severity } from "../../lib/severity";
import { CvssChart, TrendChart } from "./charts";
import { FilterBar } from "./FilterBar";
import { toApiFilters, useFilterState } from "./filters";
import { ActivityFeed, AppsTable, AssetsTable, AttackPaths, CategoryBars, ContextualRisk, KpiGrid, StatusList } from "./widgets";

function DashboardSkeleton() {
  return (
    <div className="space-y-4" aria-busy="true" aria-label="Loading dashboard">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        {Array.from({ length: 7 }, (_, i) => (
          <Skeleton key={i} className="h-[104px] rounded-xl" />
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Skeleton className="h-80 rounded-xl xl:col-span-2" />
        <Skeleton className="h-80 rounded-xl" />
      </div>
    </div>
  );
}

export function DashboardPage() {
  const { current, workspaces, select, loading: wsLoading, error: wsError, reload: wsReload } = useWorkspace();
  const { state, update, reset } = useFilterState();

  const invalidRange = state.range === "custom" && !!state.from && !!state.to && state.from > state.to;
  const apiFilters = useMemo(() => toApiFilters(state), [state]);
  const wsId = current?.id ?? null;

  const options = useApi(wsId ? `opts:${wsId}` : null, (signal) => getAssessmentOptions(wsId!, signal));

  // An assessment ID in the URL (e.g. a stale shared link) must belong to this
  // workspace. Wait for the option list before querying, and don't query at
  // all if it isn't there.
  const assessmentKnown =
    !state.assessment || (options.data ? options.data.some((a) => a.id === state.assessment) : undefined);
  const canQuery = !!wsId && !invalidRange && assessmentKnown === true;

  const dash = useApi(
    canQuery ? `dash:${wsId}:${JSON.stringify(apiFilters)}` : null,
    (signal) => getDashboard(wsId!, apiFilters, signal),
    { keepPrevious: true },
  );

  if (wsError) return <ErrorState message={wsError.message} requestId={wsError.requestId} onRetry={wsReload} />;
  if (wsLoading && !current) return <DashboardSkeleton />;
  if (!current) {
    return (
      <Card>
        <EmptyState title="No workspace exists yet">
          Run <code className="font-mono text-ink">python -m app.cli bootstrap</code> in the backend to create one, or{" "}
          <code className="font-mono text-ink">python -m app.cli seed-demo</code> for a clearly-labelled demo workspace.
        </EmptyState>
      </Card>
    );
  }

  // keepPrevious smooths filter changes, but never show another workspace's
  // numbers under this workspace's name.
  const d = dash.data?.workspace.id === current.id ? dash.data : undefined;
  const demo = workspaces.find((w) => w.is_demo);
  const toggleSeverity = (s: Severity) =>
    update({ severity: state.severity.includes(s) ? state.severity.filter((x) => x !== s) : [...state.severity, s] });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">Security Overview</h1>
          <p className="mt-1 text-sm text-ink-muted">
            {current.name}
            {d && (
              <>
                {" · "}updated <time dateTime={d.generated_at}>{fmtRelative(d.generated_at)}</time>
              </>
            )}
          </p>
        </div>
        <Button onClick={dash.reload} disabled={dash.loading}>
          <RefreshCw size={14} className={dash.loading ? "animate-spin" : undefined} /> Refresh
        </Button>
      </div>

      {current.is_demo && (
        <div className="flex items-start gap-3 rounded-xl border border-val-ai/30 bg-val-ai/5 p-4 text-sm" role="note">
          <FlaskConical size={18} className="mt-0.5 shrink-0 text-val-ai" />
          <p className="text-ink-muted">
            <span className="font-medium text-ink">Demo workspace.</span> Everything here is generated sample data for
            exploring VULNEX. It is not the result of any real assessment and is never mixed into real workspaces.
          </p>
        </div>
      )}

      <FilterBar state={state} update={update} reset={reset} assessments={options.data ?? []} />

      {assessmentKnown === false && (
        <ErrorState
          message="The assessment in this link isn't part of this workspace."
          onRetry={() => update({ assessment: "" })}
          actionLabel="Show all assessments"
        />
      )}
      {options.error && <ErrorState message={options.error.message} requestId={options.error.requestId} onRetry={options.reload} />}
      {dash.error && <ErrorState message={dash.error.message} requestId={dash.error.requestId} onRetry={dash.reload} />}

      {!d && !dash.error && (dash.loading || assessmentKnown === undefined) && <DashboardSkeleton />}

      {d && !dash.error && assessmentKnown === true && (
        <div className={dash.loading ? "pointer-events-none opacity-60 transition-opacity" : "transition-opacity"}>
          {d.workspace.assessment_count === 0 && (
            <Card className="mb-5">
              <EmptyState title="This workspace has no assessments yet">
                Create an assessment and import scan results to fill it in. Every number on this page is calculated
                from database records, so it stays at zero until real data exists.
                {demo && demo.id !== current.id && (
                  <>
                    {" "}
                    <button type="button" className="font-medium text-accent hover:underline" onClick={() => select(demo.id)}>
                      Open the demo workspace
                    </button>{" "}
                    to explore with sample data.
                  </>
                )}
              </EmptyState>
            </Card>
          )}

          <div className="space-y-5">
            <KpiGrid totals={d.totals} selected={state.severity} onToggleSeverity={toggleSeverity} />

            <div className="grid gap-5 xl:grid-cols-3">
              <Card className="xl:col-span-2" title="Vulnerability trend" subtitle="New findings by first-seen date, stacked by severity">
                <TrendChart data={d.trend} bucket={d.filters.bucket} />
              </Card>
              <Card
                title="Risk score distribution"
                subtitle={
                  <>
                    Official CVSS as imported
                    {d.cvss_distribution.without_score > 0 && ` · ${d.cvss_distribution.without_score} unscored`}
                  </>
                }
              >
                <CvssChart dist={d.cvss_distribution} />
                <div className="mt-4 border-t border-line/70 pt-3">
                  <ContextualRisk data={d.contextual_risk} assessmentId={state.assessment || undefined} />
                </div>
              </Card>
            </div>

            <div className="grid items-start gap-5 xl:grid-cols-3">
              <Card className="xl:col-span-2" title="Potential attack paths" subtitle="Entry points to sensitive resources, from the attack graph">
                <AttackPaths data={d.attack_paths} />
              </Card>
              <Card title="Recent activity" subtitle="From the audit log" bodyClassName="max-h-[28rem] overflow-y-auto">
                <ActivityFeed rows={d.recent_activity} />
              </Card>
            </div>

            <div className="grid items-start gap-5 xl:grid-cols-3">
              <Card title="Most vulnerable assets" className="min-w-0 xl:col-span-2" bodyClassName="overflow-x-auto pt-3">
                <AssetsTable rows={d.most_vulnerable_assets} />
              </Card>
              <Card title="Top affected applications" className="min-w-0" bodyClassName="pt-2">
                <AppsTable rows={d.top_applications} />
              </Card>
            </div>

            <div className="grid items-start gap-5 xl:grid-cols-3">
              <Card title="Most common categories" className="min-w-0">
                <CategoryBars rows={d.top_categories} />
              </Card>
              <Card title="Finding status" subtitle="Across the current filter" className="min-w-0 xl:col-span-2">
                <StatusList rows={d.status_breakdown} />
              </Card>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
