import { AlertTriangle, BrainCircuit, ShieldCheck, X } from "lucide-react";
import { Link, useNavigate } from "react-router";

import { ai } from "../../api/endpoints";
import type { AIAnalysisType, AIStatus } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { Pagination } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtRelative } from "../../lib/format";
import { tokens } from "./aiLabels";
import { AIStatusBadge, UsageLine } from "./aiMeta";
import { RunForm } from "./RunForm";

const PAGE_SIZE = 20;

export function StatusNotice({ status }: { status: AIStatus }) {
  if (!status.configured) {
    return (
      <p className="flex items-start gap-2 rounded-lg border border-sev-medium/40 bg-sev-medium/10 px-3 py-2 text-sm text-ink" role="status">
        <AlertTriangle size={15} className="mt-0.5 shrink-0 text-sev-medium" />
        No AI provider is configured on this server, so new analyses can't be run. An administrator sets ANTHROPIC_API_KEY on the backend (it is
        never sent to the browser). Stored analyses can still be read.
      </p>
    );
  }
  return (
    <p className="flex items-start gap-2 text-xs text-ink-muted">
      <ShieldCheck size={14} className="mt-0.5 shrink-0 text-accent" />
      <UsageLine status={status} />
    </p>
  );
}

/** AI Security Analyst (Phase 7): run analyses grounded in one assessment and read their history. */
export function AIAnalystPage() {
  const navigate = useNavigate();
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const { get, set, page } = useUrlState();
  const status = useApi("ai-status", (s) => ai.status(s));
  const assessment = choices.items.find((a) => a.id === get("assessment"));
  const type = (get("type") || undefined) as AIAnalysisType | undefined;
  const finding = get("finding") || undefined;
  const list = useApi(assessment ? `ai-list:${assessment.id}:${type ?? ""}:${finding ?? ""}:${page}` : null, (s) =>
    ai.list(assessment!.id, { analysis_type: type, finding_id: finding, page, page_size: PAGE_SIZE }, s),
  );

  return (
    <div className="space-y-5">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-ink">
          <BrainCircuit size={20} className="text-accent" /> AI Security Analyst
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">
          Explanations, impact, correlation, attack-path, remediation, validation, prioritisation, executive and retest analyses written by Claude
          from one assessment's own findings and evidence. Every answer is checked before it is stored: facts must cite the findings and evidence
          they rest on, inferences are labelled as hypotheses, and an answer that invents traffic or claims exploitation is rejected.
        </p>
      </div>
      {status.error ? (
        <ErrorState message={status.error.message} requestId={status.error.requestId} onRetry={status.reload} />
      ) : status.data ? (
        <StatusNotice status={status.data} />
      ) : (
        <Skeleton className="h-6" />
      )}
      <label className="block text-xs text-ink-faint">
        Assessment
        <Select
          aria-label="Assessment"
          className="mt-1 block min-w-[16rem]"
          value={assessment?.id ?? ""}
          onChange={(e) => set({ assessment: e.target.value || null })}
        >
          <option value="">Choose…</option>
          {choices.items.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </Select>
      </label>
      {choices.error && <ErrorState message={choices.error.message} requestId={choices.error.requestId} onRetry={choices.reload} />}
      {!assessment ? (
        choices.data ? (
          <EmptyState icon={<BrainCircuit size={22} />} title="Choose an assessment">
            An analysis only ever reads one assessment's data.
          </EmptyState>
        ) : (
          <Skeleton className="h-40" />
        )
      ) : (
        <div className="grid items-start gap-5 xl:grid-cols-5">
          <Card title="New analysis" className="xl:col-span-2">
            {!status.data ? (
              <Skeleton className="h-40" />
            ) : !status.data.configured ? (
              <p className="text-sm text-ink-muted">AI isn't configured on this server.</p>
            ) : list.data && !list.data.permissions.run ? (
              <p className="text-sm text-ink-muted">
                {assessment.status === "archived"
                  ? "This assessment is archived and read-only."
                  : "Leads, testers, reviewers and managers of an active assessment can run analyses. You can read the ones below."}
              </p>
            ) : (
              <RunForm assessmentId={assessment.id} status={status.data} onDone={(a) => navigate(`/ai-analyst/analyses/${a.id}`)} />
            )}
          </Card>
          <Card
            title="Analyses"
            className="xl:col-span-3"
            bodyClassName="p-0"
            actions={
              status.data && (
                <Select aria-label="Type" value={type ?? ""} onChange={(e) => set({ type: e.target.value || null })}>
                  <option value="">All types</option>
                  {status.data.types.map((t) => (
                    <option key={t.analysis_type} value={t.analysis_type}>
                      {t.label}
                    </option>
                  ))}
                </Select>
              )
            }
          >
            {list.error ? (
              <div className="p-4">
                <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />
              </div>
            ) : !list.data ? (
              <Skeleton className="m-4 h-32" />
            ) : list.data.items.length === 0 ? (
              <p className="p-4 text-sm text-ink-faint">No analyses yet{type ? " of this type" : ""}{finding ? " of this finding" : ""}.</p>
            ) : (
              <>
                {finding && (
                  <div className="flex items-center gap-2 border-b border-line px-4 py-2 text-xs text-ink-muted">
                    Only analyses that include one finding.
                    <button type="button" className="inline-flex items-center gap-1 text-accent hover:underline" onClick={() => set({ finding: null })}>
                      <X size={12} /> Show all
                    </button>
                  </div>
                )}
                <ul className="divide-y divide-line">
                  {list.data.items.map((a) => (
                    <li key={a.id}>
                      <Link to={`/ai-analyst/analyses/${a.id}`} className="block px-4 py-3 hover:bg-navy-850">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-ink">{a.label}</span>
                          <AIStatusBadge status={a.status} />
                          <span className="text-xs text-ink-faint">{fmtRelative(a.created_at)}</span>
                        </div>
                        <div className="mt-0.5 truncate text-sm text-ink-muted">{a.subject_label}</div>
                        <div className="mt-0.5 text-xs text-ink-faint">
                          {a.model} · {tokens(a)}
                          {a.created_by && ` · ${a.created_by}`}
                        </div>
                      </Link>
                    </li>
                  ))}
                </ul>
                <div className="px-4 py-2">
                  <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={(p) => set({ page: String(p) })} />
                </div>
              </>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
