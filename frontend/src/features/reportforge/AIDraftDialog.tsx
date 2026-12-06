import { Bot } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { reports } from "../../api/endpoints";
import type { FindingField, ReportDetail, SectionKey } from "../../api/types";
import { Button, EmptyState, ErrorState, Pill, Skeleton } from "../../components/ui";
import { Dialog } from "../../components/ui/form";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { AI_TYPE_LABEL } from "./reportMeta";

/** Pick a completed AI analysis of this assessment to copy in as a draft. */
export function AIDraftDialog({
  report,
  target,
  label,
  onClose,
  onPick,
}: {
  report: ReportDetail;
  target: { section: SectionKey } | { finding_id: string; field: FindingField };
  label: string;
  onClose: () => void;
  onPick: (analysisId: string) => Promise<boolean>;
}) {
  const key = "section" in target ? `ai-opt:${report.id}:${target.section}` : `ai-opt:${report.id}:${target.finding_id}:${target.field}`;
  const opts = useApi(key, (s) => reports.aiOptions(report.id, target, s));
  const [busy, setBusy] = useState<string>();

  return (
    <Dialog open title={`AI draft for “${label}”`} onClose={onClose} wide>
      <p className="mb-3 text-sm text-ink-muted">
        The analysis is copied into this report as a draft, with its facts, recommendations and open questions. Hypotheses stay marked as
        not verified. Edit it as needed: the report can't be approved as final until you mark every AI draft as reviewed. The analysis
        itself is not changed.
      </p>
      {opts.error && <ErrorState message={opts.error.message} requestId={opts.error.requestId} onRetry={opts.reload} />}
      {!opts.data && !opts.error && <Skeleton className="h-32" />}
      {opts.data && opts.data.length === 0 && (
        <EmptyState icon={<Bot size={20} />} title="No suitable analysis yet">
          Run one in the{" "}
          <Link to="/ai-analyst" className="text-accent hover:underline">
            AI Security Analyst
          </Link>
          {"finding_id" in target ? " for this finding" : ""}, then come back. Only completed analyses of this assessment are offered.
        </EmptyState>
      )}
      {opts.data && opts.data.length > 0 && (
        <ul className="divide-y divide-line rounded-lg border border-line" aria-label="Analyses">
          {opts.data.map((o) => (
            <li key={o.id} className="flex items-start justify-between gap-3 px-3 py-2.5">
              <div className="min-w-0 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Pill>{AI_TYPE_LABEL[o.analysis_type]}</Pill>
                  <span className="text-xs text-ink-faint">
                    {fmtRelative(o.created_at)}
                    {o.created_by && ` · ${o.created_by}`}
                    {o.finding_refs.length > 0 && ` · ${o.finding_refs.slice(0, 6).join(", ")}${o.finding_refs.length > 6 ? "…" : ""}`}
                  </span>
                </div>
                <p className="mt-1 line-clamp-3 text-ink-muted">{o.summary}</p>
                <Link to={`/ai-analyst/analyses/${o.id}`} className="text-xs text-accent hover:underline" target="_blank" rel="noopener">
                  Open the analysis
                </Link>
              </div>
              <Button
                size="sm"
                variant="primary"
                disabled={!!busy}
                onClick={async () => {
                  setBusy(o.id);
                  const ok = await onPick(o.id);
                  setBusy(undefined);
                  if (ok) onClose();
                }}
              >
                {busy === o.id ? "Inserting…" : "Use as draft"}
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}
