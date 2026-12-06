import { BrainCircuit, X } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ai, attackGraph, vulnerabilities } from "../../api/endpoints";
import type { AIAnalysisDetail, AIAnalysisType, AIStatus, Severity } from "../../api/types";
import { Button, ErrorState, Select, SeverityBadge, Skeleton } from "../../components/ui";
import { SearchInput } from "../../components/ui/listing";
import { Field } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { ValidationBadge } from "../../components/ui";

interface Picked {
  id: string;
  ref: string;
  title: string;
  severity: Severity;
}

const DEFAULT_NOTE: Partial<Record<AIAnalysisType, string>> = {
  correlation: "Leave empty to use the 25 most severe active findings.",
  prioritization: "Leave empty to use the 60 most severe active findings.",
  retest: "Leave empty to use the findings marked fixed or retest required.",
};

/** Start an analysis. The backend checks every limit again; this form only guides. */
export function RunForm({ assessmentId, status, onDone }: { assessmentId: string; status: AIStatus; onDone: (a: AIAnalysisDetail) => void }) {
  const [kind, setKind] = useState<AIAnalysisType>("explanation");
  const [picked, setPicked] = useState<Picked[]>([]);
  const [path, setPath] = useState("");
  const [q, setQ] = useState("");
  const [force, setForce] = useState(false);
  const [localError, setLocalError] = useState<string>();
  const action = useAction();
  const spec = status.types.find((t) => t.analysis_type === kind)!;
  const needsFindings = spec.subject === "finding" || spec.subject === "findings";
  const single = spec.max_findings === 1;

  const findings = useApi(needsFindings ? `ai-findings:${assessmentId}:${q}` : null, (s) =>
    vulnerabilities.list({ assessment_id: assessmentId, q: q || undefined, sort: "severity", page_size: 50 }, s),
  );
  const paths = useApi(spec.subject === "path" ? `ai-paths:${assessmentId}` : null, (s) => attackGraph.paths(assessmentId, s));

  const toggle = (f: Picked) => {
    setLocalError(undefined);
    setPicked((cur) => {
      if (cur.some((x) => x.id === f.id)) return cur.filter((x) => x.id !== f.id);
      return single ? [f] : [...cur, f].slice(0, spec.max_findings);
    });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const usesDefault = spec.analysis_type in DEFAULT_NOTE && picked.length === 0;
    if (needsFindings && !usesDefault && (picked.length < spec.min_findings || picked.length > spec.max_findings)) {
      setLocalError(
        spec.min_findings === spec.max_findings
          ? `Choose ${spec.min_findings} finding.`
          : `Choose ${spec.min_findings} to ${spec.max_findings} findings.`,
      );
      return;
    }
    const pathItem = paths.data?.items.find((p) => p.relationship_ids.join(",") === path);
    const out = await action.run(() =>
      ai.run(assessmentId, {
        analysis_type: kind,
        finding_ids: needsFindings ? picked.map((p) => p.id) : [],
        path_relationship_ids: pathItem ? pathItem.relationship_ids : [],
        force,
      }),
    );
    if (out) onDone(out);
  };

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      {(action.error || localError) && (
        <ErrorState message={localError ?? action.error!.message} requestId={localError ? undefined : action.error!.requestId} />
      )}
      <Field label="Analysis" htmlFor="ai-type" hint={spec.description}>
        <Select
          id="ai-type"
          className="w-full"
          value={kind}
          onChange={(e) => {
            setKind(e.target.value as AIAnalysisType);
            setPicked([]);
            setPath("");
            setLocalError(undefined);
            action.clearError();
          }}
        >
          {status.types.map((t) => (
            <option key={t.analysis_type} value={t.analysis_type}>
              {t.label}
            </option>
          ))}
        </Select>
      </Field>

      {needsFindings && (
        <div className="space-y-2">
          <div className="text-xs text-ink-faint">
            {single ? "Finding" : `Findings (${spec.min_findings}–${spec.max_findings})`}
            {DEFAULT_NOTE[kind] && <span> · {DEFAULT_NOTE[kind]}</span>}
          </div>
          {picked.length > 0 && (
            <ul className="flex flex-wrap gap-1.5" aria-label="Selected findings">
              {picked.map((p) => (
                <li key={p.id}>
                  <button
                    type="button"
                    onClick={() => toggle(p)}
                    className="inline-flex items-center gap-1 rounded-md bg-navy-800 px-2 py-1 font-mono text-xs text-ink hover:text-sev-critical"
                    aria-label={`Remove ${p.ref}`}
                  >
                    {p.ref} <X size={12} />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <SearchInput value={q} onChange={setQ} label="Search findings" placeholder="Search ID, title, CWE…" />
          {findings.error ? (
            <ErrorState message={findings.error.message} requestId={findings.error.requestId} onRetry={findings.reload} />
          ) : !findings.data ? (
            <Skeleton className="h-24" />
          ) : findings.data.items.length === 0 ? (
            <p className="text-sm text-ink-faint">No findings match.</p>
          ) : (
            <ul className="max-h-64 divide-y divide-line overflow-y-auto rounded-lg border border-line" aria-label="Findings">
              {findings.data.items.map((f) => {
                const on = picked.some((p) => p.id === f.id);
                const full = !on && !single && picked.length >= spec.max_findings;
                return (
                  <li key={f.id}>
                    <label className={`flex cursor-pointer items-center gap-2 px-3 py-2 text-sm ${full ? "opacity-50" : "hover:bg-navy-850"}`}>
                      <input
                        type={single ? "radio" : "checkbox"}
                        name="ai-finding"
                        checked={on}
                        disabled={full}
                        onChange={() => toggle({ id: f.id, ref: f.finding_ref, title: f.title, severity: f.severity })}
                      />
                      <SeverityBadge severity={f.severity} />
                      <span className="shrink-0 whitespace-nowrap font-mono text-xs text-ink-muted">{f.finding_ref}</span>
                      <span className="min-w-0 truncate text-ink">{f.title}</span>
                    </label>
                  </li>
                );
              })}
            </ul>
          )}
          {findings.data && findings.data.total > findings.data.items.length && (
            <p className="text-xs text-ink-faint">Showing the {findings.data.items.length} most severe matches; search to narrow.</p>
          )}
        </div>
      )}

      {spec.subject === "path" && (
        <div className="space-y-2">
          <div className="text-xs text-ink-faint">Potential attack path</div>
          {paths.error ? (
            <ErrorState message={paths.error.message} requestId={paths.error.requestId} onRetry={paths.reload} />
          ) : !paths.data ? (
            <Skeleton className="h-16" />
          ) : paths.data.items.length === 0 ? (
            <p className="text-sm text-ink-faint">This assessment's attack graph has no potential attack paths yet. Build or draw it on the Attack Graph page.</p>
          ) : (
            <ul className="max-h-64 divide-y divide-line overflow-y-auto rounded-lg border border-line" aria-label="Attack paths">
              <li>
                <label className="flex cursor-pointer items-center gap-2 px-3 py-2 text-sm hover:bg-navy-850">
                  <input type="radio" name="ai-path" checked={path === ""} onChange={() => setPath("")} />
                  <span className="text-ink">The strongest {Math.min(3, paths.data.items.length)} potential path(s)</span>
                </label>
              </li>
              {paths.data.items.slice(0, 30).map((p) => {
                const key = p.relationship_ids.join(",");
                return (
                  <li key={key}>
                    <label className="flex cursor-pointer items-center gap-2 px-3 py-2 text-sm hover:bg-navy-850">
                      <input type="radio" name="ai-path" checked={path === key} onChange={() => setPath(key)} />
                      <ValidationBadge status={p.status} />
                      <span className="truncate text-ink">{p.labels.join(" → ")}</span>
                    </label>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}

      {spec.subject === "assessment" && (
        <p className="text-sm text-ink-muted">Covers the whole assessment: VULNEX's totals and its most severe active findings (without evidence).</p>
      )}

      <label className="flex items-center gap-2 text-sm text-ink-muted">
        <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
        Run again even if an identical analysis exists
      </label>
      <p className="text-xs text-ink-faint">
        {status.includes_evidence
          ? "Findings and their evidence are sent to the AI provider (Anthropic). Cookies, tokens, passwords and e-mail addresses are masked; names written inside finding text or evidence are not."
          : "Findings are sent to the AI provider (Anthropic) without evidence (server setting). Credentials and e-mail addresses are masked; names written inside finding text are not."}{" "}
        An analysis can take up to a minute.
      </p>
      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={action.pending}>
          <BrainCircuit size={15} /> {action.pending ? "Analysing…" : "Run analysis"}
        </Button>
      </div>
    </form>
  );
}
