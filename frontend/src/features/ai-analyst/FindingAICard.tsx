import { BrainCircuit } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { ai } from "../../api/endpoints";
import type { AIAnalysisType, VulnerabilityDetail } from "../../api/types";
import { Button, Card } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { AIStatusBadge } from "./aiMeta";

const QUICK: { type: AIAnalysisType; label: string }[] = [
  { type: "explanation", label: "Explain" },
  { type: "technical_impact", label: "Technical impact" },
  { type: "business_impact", label: "Business impact" },
  { type: "remediation", label: "Remediation" },
  { type: "validation_tests", label: "Validation tests" },
  { type: "retest", label: "Retest" },
];

/** AI analyses of one finding, and one-click analyses of it. */
export function FindingAICard({ v }: { v: VulnerabilityDetail }) {
  const navigate = useNavigate();
  const status = useApi("ai-status", (s) => ai.status(s));
  const list = useApi(`ai-finding:${v.id}`, (s) => ai.list(v.assessment_id, { finding_id: v.id, page_size: 5 }, s));
  const action = useAction();
  const [running, setRunning] = useState<AIAnalysisType>();
  if (v.duplicate_of) return null; // analyses are run on the finding that was kept
  const canRun = status.data?.configured && list.data?.permissions.run;
  const runOne = async (type: AIAnalysisType) => {
    setRunning(type);
    const out = await action.run(() => ai.run(v.assessment_id, { analysis_type: type, finding_ids: [v.id] }));
    setRunning(undefined);
    if (out) navigate(`/ai-analyst/analyses/${out.id}`);
  };
  return (
    <Card
      title={
        <span className="flex items-center gap-1.5">
          <BrainCircuit size={15} className="text-accent" /> AI analysis
        </span>
      }
    >
      <div className="space-y-3 text-sm">
        {status.data && !status.data.configured && <p className="text-ink-faint">AI isn't configured on this server.</p>}
        {canRun && (
          <div className="flex flex-wrap gap-1.5">
            {QUICK.map((q) => (
              <Button key={q.type} size="sm" disabled={action.pending} onClick={() => runOne(q.type)}>
                {running === q.type ? "Analysing…" : q.label}
              </Button>
            ))}
          </div>
        )}
        {action.error && (
          <p role="alert" className="text-xs text-sev-critical">
            {action.error.message}
          </p>
        )}
        {list.data && list.data.items.length > 0 ? (
          <ul className="space-y-1.5">
            {list.data.items.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-2">
                <Link to={`/ai-analyst/analyses/${a.id}`} className="text-ink hover:text-accent">
                  {a.label}
                </Link>
                <AIStatusBadge status={a.status} />
                <span className="text-xs text-ink-faint">{fmtRelative(a.created_at)}</span>
              </li>
            ))}
            {list.data.total > list.data.items.length && (
              <li>
                <Link to={`/ai-analyst?assessment=${v.assessment_id}&finding=${v.id}`} className="text-xs text-accent hover:underline">
                  All {list.data.total} analyses of this finding
                </Link>
              </li>
            )}
          </ul>
        ) : (
          list.data && <p className="text-xs text-ink-faint">No AI analysis of this finding yet.</p>
        )}
        <p className="text-xs text-ink-faint">AI output is advisory: facts cite their sources and hypotheses are unverified.</p>
      </div>
    </Card>
  );
}
