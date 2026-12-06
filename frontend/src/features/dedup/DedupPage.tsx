import clsx from "clsx";
import { CheckCircle2, GitMerge, Info, Layers } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { dedup, vulnerabilities } from "../../api/endpoints";
import type { CorrelationBy, VulnerabilitySummary } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  Select,
  SeverityBadge,
  Skeleton,
} from "../../components/ui";
import { Pagination } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtRelative } from "../../lib/format";
import { SEVERITIES } from "../../lib/severity";
import { StatusBadge } from "../vulnerabilities/FindingBadges";
import { SuggestionCard } from "./SuggestionCard";
import { UnmergeDialog } from "./UnmergeDialog";

const TABS = [
  { id: "suggestions", label: "Possible duplicates" },
  { id: "dismissed", label: "Not duplicates" },
  { id: "merged", label: "Merged" },
  { id: "groups", label: "Correlation groups" },
] as const;
type Tab = (typeof TABS)[number]["id"];

/** Duplicates & correlation for one assessment (Phase 5). */
export function DedupPage() {
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const { get, set } = useUrlState();
  const assessment = choices.items.find((a) => a.id === get("assessment"));
  const tab: Tab = TABS.find((t) => t.id === get("tab"))?.id ?? "suggestions";
  const [flash, setFlash] = useState<string>();

  return (
    <div className="space-y-5">
      <div>
        <Link
          to="/vulnerabilities"
          className="text-xs text-ink-muted hover:text-ink"
        >
          ← Vulnerability Management
        </Link>
        <h1 className="mt-2 text-xl font-semibold text-ink">
          Duplicates & correlation
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">
          Findings that look like the same issue are suggested with the reasons,
          judged on asset, endpoint, parameter and weakness — never on the title
          alone. Nothing is merged automatically, and every merge can be undone.
        </p>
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
              set({ assessment: e.target.value || null, finding: null });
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
      </div>
      {choices.error && (
        <ErrorState
          message={choices.error.message}
          requestId={choices.error.requestId}
          onRetry={choices.reload}
        />
      )}
      {!assessment ? (
        choices.data ? (
          <EmptyState
            icon={<GitMerge size={22} />}
            title="Choose an assessment"
          >
            Duplicates are found within one assessment.
          </EmptyState>
        ) : (
          <Skeleton className="h-40" />
        )
      ) : (
        <>
          <div
            role="tablist"
            aria-label="Views"
            className="flex flex-wrap gap-1 border-b border-line"
          >
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => {
                  setFlash(undefined);
                  set({
                    tab: t.id === "suggestions" ? null : t.id,
                    finding: null,
                  });
                }}
                className={clsx(
                  "-mb-px border-b-2 px-3 py-2 text-sm",
                  tab === t.id
                    ? "border-accent text-ink"
                    : "border-transparent text-ink-muted hover:text-ink",
                )}
              >
                {t.label}
              </button>
            ))}
          </div>
          {flash && (
            <p
              role="status"
              className="flex items-center gap-2 rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink"
            >
              <CheckCircle2 size={15} className="text-accent" /> {flash}
            </p>
          )}
          {tab === "suggestions" && (
            <SuggestionsTab assessmentId={assessment.id} onFlash={setFlash} />
          )}
          {tab === "dismissed" && (
            <DismissedTab assessmentId={assessment.id} onFlash={setFlash} />
          )}
          {tab === "merged" && (
            <MergedTab
              assessmentId={assessment.id}
              canTriage={assessment.permissions.triage_findings}
              onFlash={setFlash}
            />
          )}
          {tab === "groups" && <GroupsTab assessmentId={assessment.id} />}
        </>
      )}
    </div>
  );
}

// ----------------------------------------------------------- suggestions
function SuggestionsTab({
  assessmentId,
  onFlash,
}: {
  assessmentId: string;
  onFlash: (m: string) => void;
}) {
  const { get, set, page } = useUrlState();
  const strongOnly = get("strong") === "1";
  const focus = get("finding");
  const params = {
    page,
    page_size: 10,
    min_score: strongOnly ? 85 : undefined,
    finding_id: focus || undefined,
  };
  const res = useApi(
    `dup-suggest:${assessmentId}:${JSON.stringify(params)}`,
    (s) => dedup.suggestions(assessmentId, params, s),
    {
      keepPrevious: true,
    },
  );
  const done = (m: string) => {
    onFlash(m);
    res.reload();
  };
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 text-sm">
        {res.data && (
          <span className="text-ink">
            {res.data.total} possible duplicate pair(s)
            {res.data.strong ? `, ${res.data.strong} strong` : ""}
            {res.data.listed < res.data.total && ` · the best ${res.data.listed.toLocaleString()} are listed`}
          </span>
        )}
        <label className="inline-flex items-center gap-1.5 text-ink-muted">
          <input
            type="checkbox"
            checked={strongOnly}
            onChange={(e) => set({ strong: e.target.checked ? "1" : null })}
          />{" "}
          Strong matches only (85+)
        </label>
        {focus && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => set({ finding: null })}
          >
            Show all pairs, not just one finding's
          </Button>
        )}
      </div>
      {res.data?.capped && (
        <p className="flex items-start gap-2 text-xs text-sev-medium">
          <Info size={13} className="mt-0.5 shrink-0" />
          This assessment is large: {res.data.compared.toLocaleString()} pairs
          were compared and the rest were not. Open a finding to check its own
          possible duplicates.
        </p>
      )}
      {res.error && (
        <ErrorState
          message={res.error.message}
          requestId={res.error.requestId}
          onRetry={res.reload}
        />
      )}
      {!res.data && !res.error && <Skeleton className="h-64" />}
      {res.data && res.data.items.length === 0 && (
        <EmptyState
          icon={<GitMerge size={20} />}
          title="No possible duplicates"
        >
          {page > 1 ? (
            <Button size="sm" onClick={() => set({ page: null })}>
              Back to the first page
            </Button>
          ) : (
            "No two findings in this assessment look like the same issue."
          )}
        </EmptyState>
      )}
      {res.data?.items.map((s) => (
        <SuggestionCard
          key={s.key}
          s={s}
          assessmentId={assessmentId}
          canTriage={res.data!.can_triage}
          onDone={done}
        />
      ))}
      {res.data && (
        <Pagination
          page={page}
          pageSize={res.data.page_size}
          total={res.data.listed}
          onPage={(p) => set({ page: String(p) })}
        />
      )}
    </div>
  );
}

// -------------------------------------------------------- not duplicates
function DismissedTab({
  assessmentId,
  onFlash,
}: {
  assessmentId: string;
  onFlash: (m: string) => void;
}) {
  const { set, page } = useUrlState();
  const params = { page, page_size: 25 };
  const res = useApi(
    `dup-dismissed:${assessmentId}:${page}`,
    (s) => dedup.dismissals(assessmentId, params, s),
    { keepPrevious: true },
  );
  const act = useAction();
  if (res.error)
    return (
      <ErrorState
        message={res.error.message}
        requestId={res.error.requestId}
        onRetry={res.reload}
      />
    );
  if (!res.data) return <Skeleton className="h-40" />;
  if (res.data.items.length === 0)
    return (
      <EmptyState
        icon={<Layers size={20} />}
        title="No pairs marked as not duplicates"
      />
    );
  const withdraw = async (id: string, refs: string) => {
    if ((await act.run(() => dedup.withdraw(id).then(() => true))) === true) {
      onFlash(`${refs} may be suggested as duplicates again.`);
      res.reload();
    }
  };
  return (
    <Card bodyClassName="p-0">
      {act.error && (
        <div className="p-4">
          <ErrorState
            message={act.error.message}
            requestId={act.error.requestId}
          />
        </div>
      )}
      <ul className="divide-y divide-line/60">
        {res.data.items.map((d) => {
          const refs = d.findings.map((f) => f.finding_ref).join(" and ");
          return (
            <li
              key={d.id}
              className="flex flex-wrap items-start justify-between gap-3 px-4 py-3 text-sm"
            >
              <div className="min-w-0 space-y-1">
                {d.findings.map((f) => (
                  <div key={f.id}>
                    <Link
                      to={`/vulnerabilities/${f.id}`}
                      className="font-mono text-xs text-accent hover:underline"
                    >
                      {f.finding_ref}
                    </Link>{" "}
                    <span className="text-ink">{f.title}</span>
                  </div>
                ))}
                {d.note && <p className="text-xs text-ink-muted">“{d.note}”</p>}
                <p className="text-xs text-ink-faint">
                  {d.dismissed_by ?? "Someone"} · {fmtRelative(d.created_at)}
                </p>
              </div>
              {res.data!.can_triage && (
                <Button
                  size="sm"
                  disabled={act.pending}
                  onClick={() => withdraw(d.id, refs)}
                >
                  Suggest again
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      <div className="px-4 py-3">
        <Pagination
          page={page}
          pageSize={res.data.page_size}
          total={res.data.total}
          onPage={(p) => set({ page: String(p) })}
        />
      </div>
    </Card>
  );
}

// ------------------------------------------------------------------ merged
function MergedTab({
  assessmentId,
  canTriage,
  onFlash,
}: {
  assessmentId: string;
  canTriage: boolean;
  onFlash: (m: string) => void;
}) {
  const { set, page } = useUrlState();
  const params = {
    assessment_id: assessmentId,
    only_duplicates: true,
    sort: "ref" as const,
    page,
    page_size: 25,
  };
  const res = useApi(
    `dup-merged:${JSON.stringify(params)}`,
    (s) => vulnerabilities.list(params, s),
    { keepPrevious: true },
  );
  const [target, setTarget] = useState<VulnerabilitySummary>();
  if (res.error)
    return (
      <ErrorState
        message={res.error.message}
        requestId={res.error.requestId}
        onRetry={res.reload}
      />
    );
  if (!res.data) return <Skeleton className="h-40" />;
  if (res.data.items.length === 0)
    return (
      <EmptyState icon={<GitMerge size={20} />} title="No merged duplicates" />
    );
  return (
    <Card bodyClassName="p-0">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-faint">
              <th className="px-4 py-2.5 font-medium">Duplicate</th>
              <th className="px-3 py-2.5 font-medium">Merged into</th>
              <th className="px-3 py-2.5 font-medium">Severity</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              {canTriage && <th className="px-4 py-2.5" />}
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {res.data.items.map((v) => (
              <tr key={v.id}>
                <td className="px-4 py-2.5">
                  <Link
                    to={`/vulnerabilities/${v.id}`}
                    className="font-mono text-xs text-accent hover:underline"
                  >
                    {v.finding_ref}
                  </Link>{" "}
                  <span className="text-ink">{v.title}</span>
                </td>
                <td className="px-3 py-2.5 text-xs">
                  {v.duplicate_of && (
                    <Link
                      to={`/vulnerabilities/${v.duplicate_of.id}`}
                      className="text-accent hover:underline"
                    >
                      {v.duplicate_of.name}
                    </Link>
                  )}
                </td>
                <td className="px-3 py-2.5">
                  <SeverityBadge severity={v.severity} />
                </td>
                <td className="px-3 py-2.5">
                  <StatusBadge status={v.status} />
                </td>
                {canTriage && (
                  <td className="px-4 py-2.5 text-right">
                    <Button size="sm" onClick={() => setTarget(v)}>
                      Unmerge
                    </Button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="px-4 py-3">
        <Pagination
          page={page}
          pageSize={res.data.page_size}
          total={res.data.total}
          onPage={(p) => set({ page: String(p) })}
        />
      </div>
      {target && (
        <UnmergeDialog
          open
          duplicate={target}
          keptRef={
            target.duplicate_of?.name.split(" ")[0] ?? "the kept finding"
          }
          onClose={() => setTarget(undefined)}
          onDone={(d) => {
            onFlash(`${d.finding_ref} is a separate finding again.`);
            res.reload();
          }}
        />
      )}
    </Card>
  );
}

// ------------------------------------------------------------ correlation
const BY: { id: CorrelationBy; label: string }[] = [
  { id: "weakness", label: "Same weakness" },
  { id: "endpoint", label: "Same endpoint" },
  { id: "asset", label: "Same asset" },
];

function GroupsTab({ assessmentId }: { assessmentId: string }) {
  const { get, set, page } = useUrlState();
  const by: CorrelationBy =
    BY.find((b) => b.id === get("by"))?.id ?? "weakness";
  const params = { by, page, page_size: 10 };
  const res = useApi(
    `dup-groups:${assessmentId}:${JSON.stringify(params)}`,
    (s) => dedup.correlations(assessmentId, params, s),
    {
      keepPrevious: true,
    },
  );
  // While another grouping loads, the previous groups stay on screen: label
  // them by the grouping they were made with.
  const shown = res.data?.by ?? by;
  const loading = !!res.data && res.data.by !== by;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div
          role="group"
          aria-label="Group by"
          className="inline-flex rounded-lg border border-line p-0.5"
        >
          {BY.map((b) => (
            <button
              key={b.id}
              type="button"
              aria-pressed={by === b.id}
              onClick={() => set({ by: b.id === "weakness" ? null : b.id })}
              className={clsx(
                "rounded-md px-3 py-1 text-sm",
                by === b.id
                  ? "bg-navy-800 text-ink"
                  : "text-ink-muted hover:text-ink",
              )}
            >
              {b.label}
            </button>
          ))}
        </div>
        <p className="text-xs text-ink-faint">
          Open, confirmed and retest-required findings that share an attribute.
          A group shows a shared weakness or hotspot; it doesn't mean the issues
          can be chained.
        </p>
      </div>
      {res.error && (
        <ErrorState
          message={res.error.message}
          requestId={res.error.requestId}
          onRetry={res.reload}
        />
      )}
      {!res.data && !res.error && <Skeleton className="h-64" />}
      {res.data && res.data.items.length === 0 && (
        <EmptyState icon={<Layers size={20} />} title="No groups">
          No two active findings share{" "}
          {shown === "weakness"
            ? "a weakness"
            : shown === "endpoint"
              ? "an endpoint"
              : "an asset"}
          .
        </EmptyState>
      )}
      <div
        className={clsx("space-y-4", loading && "opacity-60")}
        aria-busy={loading}
      >
        {res.data?.items.map((g) => {
          const listLink =
            shown === "asset" && g.asset
              ? `/vulnerabilities?assessment=${assessmentId}&asset=${g.asset.id}`
              : shown === "endpoint" && g.asset
                ? `/vulnerabilities?assessment=${assessmentId}&asset=${g.asset.id}&q=${encodeURIComponent(g.endpoint ?? "")}`
                : `/vulnerabilities?assessment=${assessmentId}&q=${encodeURIComponent(g.cwe ?? g.label)}`;
          return (
            <Card
              key={g.key}
              title={g.label}
              subtitle={[
                `${g.finding_count} findings`,
                shown !== "asset" && `${g.asset_count} asset(s)`,
                shown === "weakness" && `${g.endpoint_count} endpoint(s)`,
                shown !== "weakness" && `${g.weakness_count} weakness(es)`,
              ]
                .filter(Boolean)
                .join(" · ")}
              actions={
                <div className="flex flex-wrap gap-1">
                  {SEVERITIES.filter((s) => g.severity_counts[s] > 0).map(
                    (s) => (
                      <SeverityBadge
                        key={s}
                        severity={s}
                        count={g.severity_counts[s]}
                      />
                    ),
                  )}
                </div>
              }
              bodyClassName="p-0"
            >
              <ul className="divide-y divide-line/50 text-sm">
                {g.findings.map((f) => (
                  <li
                    key={f.id}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 py-2"
                  >
                    <Link
                      to={`/vulnerabilities/${f.id}`}
                      className="font-mono text-xs text-accent hover:underline"
                    >
                      {f.finding_ref}
                    </Link>
                    <span className="min-w-0 flex-1 text-ink">{f.title}</span>
                    <span className="text-xs text-ink-faint">
                      {[
                        f.asset?.name,
                        f.endpoint &&
                          `${f.http_method ? `${f.http_method} ` : ""}${f.endpoint}`,
                        f.parameter && `param ${f.parameter}`,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                    <SeverityBadge severity={f.severity} />
                  </li>
                ))}
              </ul>
              {g.finding_count > g.findings.length && (
                <p className="px-5 py-2 text-xs text-ink-faint">
                  Showing the {g.findings.length} most severe of{" "}
                  {g.finding_count}.{" "}
                  <Link to={listLink} className="text-accent hover:underline">
                    Open in the findings list
                  </Link>
                </p>
              )}
            </Card>
          );
        })}
      </div>
      {res.data && (
        <>
          <Pagination
            page={page}
            pageSize={res.data.page_size}
            total={res.data.total}
            onPage={(p) => set({ page: String(p) })}
          />
          <p className="text-xs text-ink-faint">
            Based on {res.data.findings_considered} active finding(s), excluding
            merged duplicates.
          </p>
        </>
      )}
    </div>
  );
}
