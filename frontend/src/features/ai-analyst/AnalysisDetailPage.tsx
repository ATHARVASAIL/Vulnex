import { Info } from "lucide-react";
import { Link, useParams } from "react-router";

import { ai } from "../../api/endpoints";
import { ErrorState, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";
import { fmtDate } from "../../lib/format";
import { tokens } from "./aiLabels";
import { AIStatusBadge, FindingChip } from "./aiMeta";
import { AnalysisView } from "./AnalysisView";

const DATE_TIME: Intl.DateTimeFormatOptions = { dateStyle: "medium", timeStyle: "short" };

export function AnalysisDetailPage() {
  const { id = "" } = useParams();
  const res = useApi(`ai-analysis:${id}`, (s) => ai.get(id, s), { keepPrevious: true });
  if (res.error)
    return (
      <ErrorState
        message={res.error.status === 404 ? "This analysis doesn't exist or you don't have access to it." : res.error.message}
        requestId={res.error.requestId}
        onRetry={res.error.status === 404 ? undefined : res.reload}
      />
    );
  const a = res.data?.id === id ? res.data : undefined;
  if (!a) return <Skeleton className="h-96" />;
  const refs = Object.keys(a.findings);
  return (
    <div className="space-y-5">
      <div>
        <Link to={`/ai-analyst?assessment=${a.assessment_id}`} className="text-xs text-ink-muted hover:text-ink">
          ← AI Security Analyst
        </Link>
        <h1 className="mt-2 flex flex-wrap items-center gap-2 text-xl font-semibold text-ink">
          {a.label} <AIStatusBadge status={a.status} />
        </h1>
        <p className="mt-1 text-sm text-ink-muted">{a.subject_label}</p>
        <p className="mt-1 text-xs text-ink-faint">
          {a.model} · prompt {a.prompt_version} · {tokens(a)} · {fmtDate(a.created_at, DATE_TIME)}
          {a.created_by && ` · ${a.created_by}`}
        </p>
        {refs.length > 0 && (
          <p className="mt-2 flex flex-wrap items-center gap-1 text-xs text-ink-faint">
            Findings given to the AI:
            {refs.slice(0, 30).map((r) => (
              <FindingChip key={r} refId={r} a={a} />
            ))}
            {refs.length > 30 && <span>and {refs.length - 30} more</span>}
          </p>
        )}
        {a.reused && (
          <p className="mt-2 flex items-center gap-1.5 text-xs text-ink-muted" role="status">
            <Info size={13} /> An identical analysis from {fmtDate(a.created_at, DATE_TIME)} was reused; nothing was sent to the AI provider.
          </p>
        )}
      </div>
      <AnalysisView a={a} onChanged={res.reload} />
    </div>
  );
}
