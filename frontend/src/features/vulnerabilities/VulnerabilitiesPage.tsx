import clsx from "clsx";
import { FileUp, Gauge, GitMerge, Plus, ShieldAlert, UserCheck, X } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router";

import { comments, imports, remediation, vulnerabilities as api } from "../../api/endpoints";
import type { Assessment, FindingSource, VulnerabilityListParams } from "../../api/types";
import { useAuth } from "../../app/AuthContext";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { SOURCE_LABEL } from "../../lib/labels";
import {
  FINDING_STATUSES,
  FINDING_STATUS_LABEL,
  SEVERITIES,
  SEVERITY_CLASS,
  SEVERITY_LABEL,
  type FindingStatus,
  type Severity,
} from "../../lib/severity";
import { FindingsRows } from "./FindingsTable";

const PAGE_SIZE = 25;
const SORTS = {
  severity: "Severity",
  cvss: "CVSS score",
  due: "Due date",
  updated: "Recently updated",
  ref: "Finding ID",
  first_seen: "First seen",
  title: "Title",
} as const;
const ACTIVE: FindingStatus[] = ["open", "confirmed", "retest_required"];

export function VulnerabilitiesPage() {
  const { current } = useWorkspace();
  const navigate = useNavigate();
  const { get, getList, set, page } = useUrlState();
  const choices = useAssessmentChoices(current?.id);
  const canAdd = choices.items.some((a) => a.permissions.write_findings);
  const canImport = choices.items.some((a) => a.permissions.write_findings && a.permissions.manage_assets);
  const importId = get("import");
  const importJob = useApi(importId ? `import:${importId}` : null, (s) => imports.get(importId, s));

  const statusParam = get("status", "active");
  const status: FindingStatus[] | undefined =
    statusParam === "all" ? undefined : statusParam === "active" ? ACTIVE : [statusParam as FindingStatus];
  const severity = getList("severity") as Severity[];
  const params: VulnerabilityListParams = {
    workspace_id: current?.id,
    assessment_id: get("assessment") || undefined,
    asset_id: get("asset") || undefined,
    import_id: importId || undefined,
    q: get("q") || undefined,
    severity: severity.length ? severity : undefined,
    status,
    source: get("source") ? [get("source") as FindingSource] : undefined,
    include_duplicates: get("dups") === "1" || undefined,
    assigned_to_me: get("mine") === "1" || undefined,
    unassigned: get("unassigned") === "1" || undefined,
    owner_id: get("owner") || undefined,
    overdue: get("overdue") === "1" || undefined,
    sort: (get("sort") || "severity") as VulnerabilityListParams["sort"],
    page,
    page_size: PAGE_SIZE,
  };
  const list = useApi(current ? `vulns:${JSON.stringify(params)}` : null, (s) => api.list(params, s), { keepPrevious: true });
  const data = list.data;
  const facets = data?.facets;
  const activeCount = facets ? ACTIVE.reduce((n, s) => n + facets.status[s], 0) : undefined;
  const allCount = facets ? FINDING_STATUSES.reduce((n, s) => n + facets.status[s], 0) : undefined;
  const tabs: [string, string, number | undefined][] = [
    ["active", "Active", activeCount],
    ...FINDING_STATUSES.map((s) => [s, FINDING_STATUS_LABEL[s], facets?.status[s]] as [string, string, number | undefined]),
    ["all", "All", allCount],
  ];
  const toggleSeverity = (s: Severity) => set({ severity: severity.includes(s) ? severity.filter((x) => x !== s) : [...severity, s] });
  const owner = get("mine") === "1" ? "mine" : get("unassigned") === "1" ? "none" : get("owner") ? "person" : "";
  // Bulk assignment (Phase 11): within one assessment you may write findings in.
  const assessment = choices.items.find((a) => a.id === get("assessment"));
  const canAssign = !!assessment?.permissions.write_findings;
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [assigned, setAssigned] = useState<string>();
  const [selectedFor, setSelectedFor] = useState(assessment?.id);
  if (selectedFor !== assessment?.id) {
    setSelectedFor(assessment?.id);
    setSelected(new Set());
  }
  const onSelect = (ids: string[], on: boolean) =>
    setSelected((x) => {
      const next = new Set(x);
      for (const id of ids)
        if (on) next.add(id);
        else next.delete(id);
      return next;
    });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">Vulnerability Management</h1>
          <p className="mt-1 text-sm text-ink-muted">
            VulnIQ — findings across the assessments you can access. Duplicates are hidden unless shown.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => navigate(`/vulnerabilities/duplicates${get("assessment") ? `?assessment=${get("assessment")}` : ""}`)}>
            <GitMerge size={15} /> Duplicates & correlation
          </Button>
          <Button onClick={() => navigate(`/vulnerabilities/risk${get("assessment") ? `?assessment=${get("assessment")}` : ""}`)}>
            <Gauge size={15} /> Risk intelligence
          </Button>
          {canImport && (
            <Button onClick={() => navigate(`/vulnerabilities/import${get("assessment") ? `?assessment=${get("assessment")}` : ""}`)}>
              <FileUp size={15} /> Import scan results
            </Button>
          )}
          {canAdd && (
            <Button
              variant="primary"
              onClick={() => navigate(`/vulnerabilities/new${get("assessment") ? `?assessment=${get("assessment")}` : ""}`)}
            >
              <Plus size={15} /> New finding
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-line" role="tablist" aria-label="Finding status">
        {tabs.map(([key, label, count]) => (
          <button
            key={key}
            role="tab"
            type="button"
            aria-selected={statusParam === key}
            onClick={() => set({ status: key === "active" ? null : key })}
            className={clsx(
              "-mb-px border-b-2 px-3 py-2 text-sm",
              statusParam === key ? "border-accent text-ink" : "border-transparent text-ink-muted hover:text-ink",
            )}
          >
            {label}
            {count !== undefined && <span className="tabular ml-1.5 text-xs text-ink-faint">{count}</span>}
          </button>
        ))}
      </div>

      <div className="space-y-3 rounded-xl border border-line bg-navy-900/60 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchInput
            label="Search findings"
            placeholder="Search ID, title, CWE, endpoint, parameter…"
            value={get("q")}
            onChange={(q) => set({ q })}
          />
          <Select
            aria-label="Assessment"
            value={get("assessment")}
            onChange={(e) => set({ assessment: e.target.value, asset: null, import: null })}
            className="max-w-[18rem]"
          >
            <option value="">All assessments</option>
            {choices.items.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </Select>
          <Select aria-label="Source" value={get("source")} onChange={(e) => set({ source: e.target.value })}>
            <option value="">Any source</option>
            {Object.entries(SOURCE_LABEL).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Sort"
            value={get("sort") || "severity"}
            onChange={(e) => set({ sort: e.target.value === "severity" ? null : e.target.value })}
          >
            {Object.entries(SORTS).map(([k, v]) => (
              <option key={k} value={k}>
                Sort: {v}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Owner"
            value={owner}
            onChange={(e) =>
              set({ mine: e.target.value === "mine" ? "1" : null, unassigned: e.target.value === "none" ? "1" : null, owner: null })
            }
          >
            <option value="">Any owner</option>
            <option value="mine">Assigned to me</option>
            <option value="none">Unassigned</option>
            {owner === "person" && <option value="person">Chosen person</option>}
          </Select>
          <label className="flex items-center gap-1.5 text-xs text-ink-muted">
            <input type="checkbox" checked={get("overdue") === "1"} onChange={(e) => set({ overdue: e.target.checked ? "1" : null })} />{" "}
            Overdue
          </label>
          <label className="flex items-center gap-1.5 text-xs text-ink-muted">
            <input type="checkbox" checked={get("dups") === "1"} onChange={(e) => set({ dups: e.target.checked ? "1" : null })} /> Show
            duplicates
          </label>
          {get("asset") && (
            <Button size="sm" variant="ghost" onClick={() => set({ asset: null })}>
              Clear asset filter
            </Button>
          )}
          {importId && (
            <span className="inline-flex items-center gap-1 rounded-full bg-accent/10 py-0.5 pl-2.5 pr-1 text-xs text-ink ring-1 ring-inset ring-accent/30">
              From import: {importJob.data ? importJob.data.original_filename : importJob.error ? "unavailable" : "…"}
              <button
                type="button"
                aria-label="Clear import filter"
                className="rounded-full p-0.5 text-ink-muted hover:text-ink"
                onClick={() => set({ import: null })}
              >
                <X size={12} />
              </button>
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Severity filter">
          <span className="mr-1 text-xs text-ink-faint">Severity</span>
          {SEVERITIES.map((s) => {
            const on = severity.includes(s);
            const c = SEVERITY_CLASS[s];
            return (
              <button
                key={s}
                type="button"
                aria-pressed={on}
                onClick={() => toggleSeverity(s)}
                className={clsx(
                  "inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset",
                  on ? clsx(c.bg, c.text, c.ring) : "text-ink-muted ring-line hover:text-ink",
                )}
              >
                <span className={clsx("h-1.5 w-1.5 rounded-full", c.dot)} />
                {SEVERITY_LABEL[s]}
                {facets && <span className="tabular opacity-70">{facets.severity[s]}</span>}
              </button>
            );
          })}
        </div>
      </div>

      {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
      {canAssign && selected.size > 0 && (
        <AssignBar
          assessment={assessment!}
          ids={[...selected]}
          onDone={(message) => {
            setSelected(new Set());
            setAssigned(message);
            list.reload();
          }}
          onClear={() => setSelected(new Set())}
        />
      )}
      {assigned && selected.size === 0 && (
        <p role="status" className="rounded-lg border border-sev-low/30 bg-sev-low/5 px-3 py-2 text-sm text-ink">
          {assigned}
        </p>
      )}
      {!canAssign && data && data.total > 0 && !get("assessment") && (
        <p className="text-xs text-ink-faint">Choose an assessment to assign several findings to someone at once.</p>
      )}
      <Card bodyClassName="p-0">
        {!data && list.loading ? (
          <div className="space-y-2 p-5" aria-busy="true">
            {Array.from({ length: 6 }, (_, i) => (
              <Skeleton key={i} className="h-11" />
            ))}
          </div>
        ) : data && data.items.length === 0 ? (
          <EmptyState icon={<ShieldAlert size={22} />} title="No findings match">
            {canAdd ? "Log a finding manually or import scan results." : "Findings appear here once your team logs them."}
          </EmptyState>
        ) : (
          data && (
            <FindingsRows
              page={data}
              loading={list.loading}
              selected={canAssign ? selected : undefined}
              onSelect={canAssign ? onSelect : undefined}
            />
          )
        )}
      </Card>
      {data && <Pagination page={page} pageSize={PAGE_SIZE} total={data.total} onPage={(p) => set({ page: String(p) })} />}
    </div>
  );
}

/** Assign the selected findings to one person (or unassign them). */
function AssignBar({
  assessment,
  ids,
  onDone,
  onClear,
}: {
  assessment: Assessment;
  ids: string[];
  onDone: (message: string) => void;
  onClear: () => void;
}) {
  const { me } = useAuth();
  const people = useApi(`owners:${assessment.id}`, (s) => comments.candidates(assessment.id, s));
  // Owners must be able to work on findings: not observers or read-only viewers.
  const owners = (people.data ?? []).filter((p) => p.role !== "observer" && p.role !== "viewer");
  const [owner, setOwner] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();
  const apply = async () => {
    setPending(true);
    setError(undefined);
    try {
      const r = await remediation.assign(assessment.id, ids, owner === "none" ? null : owner);
      onDone(
        `${r.updated} finding(s) ${owner === "none" ? "unassigned" : "assigned"}${r.unchanged ? `; ${r.unchanged} already were` : ""}.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "The assignment failed.");
    } finally {
      setPending(false);
    }
  };
  return (
    <div
      role="region"
      aria-label="Bulk assignment"
      className="flex flex-wrap items-center gap-2 rounded-xl border border-accent/30 bg-accent/5 px-3 py-2"
    >
      <span className="text-sm text-ink">{ids.length} selected</span>
      <Select aria-label="Assign to" value={owner} onChange={(e) => setOwner(e.target.value)}>
        <option value="">Assign to…</option>
        {me && <option value={me.user.id}>Me ({me.user.full_name})</option>}
        {owners.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
        <option value="none">Nobody (unassign)</option>
      </Select>
      <Button size="sm" variant="primary" disabled={!owner || pending} onClick={apply}>
        <UserCheck size={14} /> {pending ? "Assigning…" : "Assign"}
      </Button>
      <Button size="sm" variant="ghost" onClick={onClear}>
        Clear selection
      </Button>
      {error && (
        <span role="alert" className="text-xs text-sev-critical">
          {error}
        </span>
      )}
    </div>
  );
}
