import { AlertTriangle, ArrowRight, EyeOff, GitBranchPlus, Info, Loader2, Network } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { ai } from "../../api/endpoints";
import type { AIAnalysisDetail } from "../../api/types";
import { Button, Card } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { REL_LABEL } from "../attack-graph/graphMeta";
import { CONFIDENCE_TEXT } from "./aiLabels";
import { Citations, ConfidencePill, FindingChip } from "./aiMeta";

/** The body of one stored analysis: what failed, or the validated output. */
export function AnalysisView({ a, onChanged }: { a: AIAnalysisDetail; onChanged: () => void }) {
  if (a.status === "running") {
    return (
      <Card title="Still running">
        <div className="space-y-3 text-sm">
          <p className="flex items-start gap-2 text-ink">
            <Loader2 size={15} className="mt-0.5 shrink-0 animate-spin text-val-ai" />
            The AI provider has not answered yet. Its tokens are reserved against today's budget until it does.
          </p>
          <Button onClick={onChanged}>Check again</Button>
        </div>
      </Card>
    );
  }
  if (a.status !== "succeeded" || !a.output) {
    return (
      <Card title={a.status === "rejected" ? "Answer rejected" : "Analysis failed"}>
        <div className="space-y-3 text-sm">
          <p className="flex items-start gap-2 text-ink">
            <AlertTriangle size={15} className="mt-0.5 shrink-0 text-sev-high" />
            {a.failure_reason}
          </p>
          {a.problems.length > 0 && (
            <ul className="list-disc space-y-1 pl-5 text-ink-muted">
              {a.problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          )}
          {a.status === "rejected" && (
            <p className="text-xs text-ink-faint">
              The answer is kept for the audit trail but not shown, because VULNEX could not check it against the assessment's data. Running the
              analysis again usually helps.
            </p>
          )}
        </div>
      </Card>
    );
  }
  const o = a.output;
  return (
    <div className="space-y-5">
      <p className="flex items-start gap-2 rounded-lg border border-val-ai/30 bg-val-ai/10 px-3 py-2 text-sm text-ink" role="note">
        <Info size={15} className="mt-0.5 shrink-0 text-val-ai" />
        AI-generated from this assessment's records. Facts cite the findings (VX-…) and evidence (EV-…) they rest on; hypotheses are unverified
        until an analyst confirms them. Nothing here states that an attack was carried out.
      </p>
      {a.masked && (
        <p className="flex items-start gap-2 text-xs text-ink-muted">
          <EyeOff size={13} className="mt-0.5 shrink-0" /> Credential-like values in the answer were masked.
        </p>
      )}
      <Card title="Summary">
        <p className="whitespace-pre-wrap text-sm leading-relaxed text-ink">{o.summary}</p>
      </Card>
      {o.facts.length > 0 && (
        <Card title={`Facts (${o.facts.length})`}>
          <ul className="space-y-2 text-sm text-ink">
            {o.facts.map((f, i) => (
              <li key={i} className="leading-relaxed">
                {f.statement}
                <Citations findings={f.finding_refs} evidence={f.evidence_refs} a={a} />
              </li>
            ))}
          </ul>
        </Card>
      )}
      {o.hypotheses.length > 0 && (
        <Card title={`Hypotheses (${o.hypotheses.length}) — not verified`}>
          <ul className="space-y-3 text-sm">
            {o.hypotheses.map((h, i) => (
              <li key={i} className="rounded-lg border border-dashed border-val-ai/40 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-val-ai">Hypothesis</span>
                  <ConfidencePill value={h.confidence} prefix="Confidence" />
                  <Citations findings={h.finding_refs} evidence={h.evidence_refs} a={a} />
                </div>
                <p className="mt-1 text-ink">{h.statement}</p>
                <p className="mt-1 text-xs text-ink-muted">Reasoning: {h.reasoning}</p>
              </li>
            ))}
          </ul>
        </Card>
      )}
      {o.priorities.length > 0 && (
        <Card title="Priorities" bodyClassName="p-0">
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-ink-faint">
              <tr>
                <th className="px-4 py-2 font-medium">Rank</th>
                <th className="px-4 py-2 font-medium">Finding</th>
                <th className="px-4 py-2 font-medium">Reason</th>
              </tr>
            </thead>
            <tbody>
              {[...o.priorities]
                .sort((x, y) => x.rank - y.rank)
                .map((p) => (
                  <tr key={p.finding_ref} className="border-t border-line align-top">
                    <td className="px-4 py-2 tabular text-ink">{p.rank}</td>
                    <td className="px-4 py-2">
                      <FindingChip refId={p.finding_ref} a={a} />
                      <div className="mt-0.5 text-xs text-ink-faint">{a.findings[p.finding_ref]?.title}</div>
                    </td>
                    <td className="px-4 py-2 text-ink">{p.reason}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          <p className="px-4 py-2 text-xs text-ink-faint">An order of work, not a new score: official CVSS scores are unchanged.</p>
        </Card>
      )}
      {o.recommendations.length > 0 && (
        <Card title={`Recommendations (${o.recommendations.length})`}>
          <ol className="space-y-3 text-sm">
            {o.recommendations.map((r, i) => (
              <li key={i}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-ink">{r.title}</span>
                  <ConfidencePill value={r.priority} prefix="Priority" />
                  <Citations findings={r.finding_refs} a={a} />
                </div>
                <p className="mt-1 whitespace-pre-wrap text-ink-muted">{r.detail}</p>
              </li>
            ))}
          </ol>
        </Card>
      )}
      {o.relationships.length > 0 && <Suggestions a={a} onChanged={onChanged} />}
      {o.missing_information.length > 0 && (
        <Card title="Missing information">
          <ul className="list-disc space-y-1 pl-5 text-sm text-ink">
            {o.missing_information.map((m, i) => (
              <li key={i}>{m}</li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}

function Suggestions({ a, onChanged }: { a: AIAnalysisDetail; onChanged: () => void }) {
  const o = a.output!;
  const add = useAction();
  const [busy, setBusy] = useState<number>();
  const state = (i: number) => a.suggestions.find((s) => s.index === i);
  const graphLink = `/attack-graph?assessment=${a.assessment_id}`;
  const onAdd = async (i: number) => {
    setBusy(i);
    const res = await add.run(() => ai.addSuggestion(a.id, i));
    setBusy(undefined);
    if (res) onChanged();
  };
  return (
    <Card title={`Suggested relationships (${o.relationships.length})`}>
      <p className="mb-3 text-xs text-ink-muted">
        Possible links between findings. Added to the attack graph, a suggestion is drawn dashed and labelled AI-suggested; an analyst validates it
        with their own reason.
      </p>
      {add.error && (
        <p role="alert" className="mb-2 text-sm text-sev-critical">
          {add.error.message}
        </p>
      )}
      <ul className="space-y-3 text-sm">
        {o.relationships.map((r, i) => {
          const st = state(i);
          return (
            <li key={i} className="rounded-lg border border-dashed border-val-ai/40 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <FindingChip refId={r.source_ref} a={a} />
                <span className="flex items-center gap-1 text-xs text-val-ai">
                  {REL_LABEL[r.relationship_type]} <ArrowRight size={12} />
                </span>
                <FindingChip refId={r.target_ref} a={a} />
                <span className="text-xs text-ink-faint">Confidence: {CONFIDENCE_TEXT[r.confidence]}</span>
              </div>
              <p className="mt-1 text-ink-muted">{r.explanation}</p>
              <div className="mt-2">
                {st?.relationship_id ? (
                  <Link to={graphLink} className="inline-flex items-center gap-1 text-xs text-accent hover:underline">
                    <Network size={13} /> In the attack graph
                  </Link>
                ) : st?.blocked ? (
                  <span className="text-xs text-ink-faint">{st.blocked}</span>
                ) : a.permissions.add_to_graph ? (
                  <Button size="sm" disabled={busy !== undefined} onClick={() => onAdd(i)}>
                    <GitBranchPlus size={14} /> {busy === i ? "Adding…" : "Add to attack graph as AI-suggested"}
                  </Button>
                ) : null}
              </div>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
