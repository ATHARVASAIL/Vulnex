import clsx from "clsx";
import { Boxes, Map, Plus, Table2 } from "lucide-react";
import { lazy, Suspense } from "react";
import { Link, useNavigate } from "react-router";

import { assets as api } from "../../api/endpoints";
import type { AssetListParams, AssetType, Criticality, Exposure } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { ASSET_TYPE_LABEL, CRITICALITY_LABEL, EXPOSURE_LABEL } from "../../lib/labels";
import { SeverityBar } from "../dashboard/widgets";
import { AssetTypeLabel, CriticalityBadge, ExposureLabel } from "./AssetBadges";

// React Flow is only downloaded when the relationship map is opened.
const AssetGraphView = lazy(() => import("./AssetGraphView").then((m) => ({ default: m.AssetGraphView })));

const PAGE_SIZE = 25;
const SORTS = { name: "Name", findings: "Most findings", criticality: "Criticality", type: "Type", updated: "Recently updated" } as const;

export function AssetsPage() {
  const { current } = useWorkspace();
  const navigate = useNavigate();
  const { get, set, page } = useUrlState();
  const choices = useAssessmentChoices(current?.id);
  const view = get("view") === "map" ? "map" : "table";
  const assessmentId = get("assessment");
  const canAdd = choices.items.some((a) => a.permissions.manage_assets);

  const params: AssetListParams = {
    workspace_id: current?.id,
    assessment_id: assessmentId || undefined,
    q: get("q") || undefined,
    asset_type: get("type") ? [get("type") as AssetType] : undefined,
    criticality: get("criticality") ? [get("criticality") as Criticality] : undefined,
    exposure: get("exposure") ? [get("exposure") as Exposure] : undefined,
    sort: (get("sort") || "name") as AssetListParams["sort"],
    page,
    page_size: PAGE_SIZE,
  };
  const list = useApi(current && view === "table" ? `assets:${JSON.stringify(params)}` : null, (s) => api.list(params, s), {
    keepPrevious: true,
  });
  const data = list.data;
  const filtered = Boolean(params.q || params.asset_type || params.criticality || params.exposure || assessmentId);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">Asset Intelligence</h1>
          <p className="mt-1 text-sm text-ink-muted">
            Assets entered by your team or imported from authorized assessments. VULNEX never scans or discovers assets.
          </p>
        </div>
        <div className="flex gap-2">
          <div className="inline-flex rounded-lg border border-line p-0.5" role="group" aria-label="View">
            {(["table", "map"] as const).map((v) => (
              <button
                key={v}
                type="button"
                aria-pressed={view === v}
                onClick={() => set({ view: v === "table" ? null : v })}
                className={clsx(
                  "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium",
                  view === v ? "bg-navy-800 text-ink" : "text-ink-muted hover:text-ink",
                )}
              >
                {v === "table" ? <Table2 size={14} /> : <Map size={14} />} {v === "table" ? "Table" : "Relationship map"}
              </button>
            ))}
          </div>
          {canAdd && (
            <Button variant="primary" onClick={() => navigate(`/assets/new${assessmentId ? `?assessment=${assessmentId}` : ""}`)}>
              <Plus size={15} /> Add asset
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-line bg-navy-900/60 p-3">
        {view === "table" && <SearchInput label="Search assets" placeholder="Search name, URL, IP…" value={get("q")} onChange={(q) => set({ q })} />}
        <Select aria-label="Assessment" value={assessmentId} onChange={(e) => set({ assessment: e.target.value })} className="max-w-[18rem]">
          <option value="">{view === "map" ? "Choose an assessment…" : "All assessments"}</option>
          {choices.items.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </Select>
        {view === "table" && (
          <>
            <Select aria-label="Asset type" value={get("type")} onChange={(e) => set({ type: e.target.value })}>
              <option value="">All types</option>
              {Object.entries(ASSET_TYPE_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
            <Select aria-label="Criticality" value={get("criticality")} onChange={(e) => set({ criticality: e.target.value })}>
              <option value="">Any criticality</option>
              {Object.entries(CRITICALITY_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
            <Select aria-label="Exposure" value={get("exposure")} onChange={(e) => set({ exposure: e.target.value })}>
              <option value="">Any exposure</option>
              {Object.entries(EXPOSURE_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
            <Select aria-label="Sort" value={get("sort") || "name"} onChange={(e) => set({ sort: e.target.value === "name" ? null : e.target.value })}>
              {Object.entries(SORTS).map(([k, v]) => (
                <option key={k} value={k}>
                  Sort: {v}
                </option>
              ))}
            </Select>
          </>
        )}
      </div>

      {view === "map" ? (
        assessmentId ? (
          <Suspense fallback={<Skeleton className="h-[34rem] rounded-xl" />}>
            <AssetGraphView assessmentId={assessmentId} />
          </Suspense>
        ) : (
          <Card>
            <EmptyState icon={<Map size={22} />} title="Choose an assessment to see its relationship map">
              Relationships are recorded per assessment.
            </EmptyState>
          </Card>
        )
      ) : (
        <>
          {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
          <Card bodyClassName="p-0">
            {!data && list.loading ? (
              <div className="space-y-2 p-5" aria-busy="true">
                {Array.from({ length: 5 }, (_, i) => (
                  <Skeleton key={i} className="h-12" />
                ))}
              </div>
            ) : data && data.items.length === 0 ? (
              <EmptyState icon={<Boxes size={22} />} title={filtered ? "No assets match these filters" : "No assets yet"}>
                {filtered ? "Try different filters." : canAdd ? "Add the domains, hosts, applications and APIs in scope." : "Assets appear here once your team adds them."}
              </EmptyState>
            ) : (
              data && (
                <div className={clsx("overflow-x-auto", list.loading && "opacity-60")}>
                  <table className="w-full min-w-[60rem] text-sm">
                    <thead>
                      <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-faint">
                        <th className="px-5 py-3 font-medium">Asset</th>
                        <th className="px-3 py-3 font-medium">Type</th>
                        <th className="px-3 py-3 font-medium">Criticality</th>
                        <th className="px-3 py-3 font-medium">Exposure</th>
                        <th className="px-3 py-3 font-medium">Open findings</th>
                        <th className="px-5 py-3 font-medium">Assessment</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line/60">
                      {data.items.map((a) => (
                        <tr key={a.id} className="hover:bg-navy-850/50">
                          <td className="px-5 py-3">
                            <Link to={`/assets/${a.id}`} className="font-medium text-ink hover:text-accent">
                              {a.name}
                            </Link>
                            <div className="max-w-[24rem] truncate text-xs text-ink-faint">
                              {a.url ?? a.ip_address ?? ""}
                              {a.technology.length > 0 && ` · ${a.technology.join(", ")}`}
                            </div>
                          </td>
                          <td className="px-3 py-3">
                            <AssetTypeLabel type={a.asset_type} />
                          </td>
                          <td className="px-3 py-3">
                            <CriticalityBadge value={a.business_criticality} />
                          </td>
                          <td className="px-3 py-3">
                            <ExposureLabel value={a.exposure} />
                          </td>
                          <td className="w-40 px-3 py-3">
                            {a.findings_total > 0 ? (
                              <>
                                <SeverityBar counts={a.findings} />
                                <div className="tabular mt-1 text-xs text-ink-muted">{a.findings_total}</div>
                              </>
                            ) : (
                              <span className="text-xs text-ink-faint">None</span>
                            )}
                          </td>
                          <td className="px-5 py-3 text-xs text-ink-muted">{a.assessment_name}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
          </Card>
          {data && <Pagination page={page} pageSize={PAGE_SIZE} total={data.total} onPage={(p) => set({ page: String(p) })} />}
        </>
      )}
    </div>
  );
}
