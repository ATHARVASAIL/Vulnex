import clsx from "clsx";
import { Link } from "react-router";

import type { AIAnalysisDetail, AIAnalysisStatus, AIConfidence, AIStatus } from "../../api/types";
import { fmtNumber } from "../../lib/format";
import { AI_STATUS_LABEL, CONFIDENCE_TEXT } from "./aiLabels";

export function AIStatusBadge({ status }: { status: AIAnalysisStatus }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium",
        status === "running" && "border-val-ai/40 bg-val-ai/10 text-val-ai",
        status === "succeeded" && "border-accent/40 bg-accent/10 text-accent",
        status === "failed" && "border-line-strong bg-navy-800 text-ink-muted",
        status === "rejected" && "border-sev-high/40 bg-sev-high/10 text-sev-high",
      )}
    >
      {AI_STATUS_LABEL[status]}
    </span>
  );
}

export function ConfidencePill({ value, prefix }: { value: AIConfidence; prefix: string }) {
  return (
    <span className="rounded border border-line px-1.5 py-0.5 text-[11px] text-ink-muted">
      {prefix}: {CONFIDENCE_TEXT[value]}
    </span>
  );
}

/** Citation chip: a finding reference links to the finding; a deleted one is struck through. */
export function FindingChip({ refId, a }: { refId: string; a: AIAnalysisDetail }) {
  const f = a.findings[refId];
  if (!f) return <span className="font-mono text-xs text-ink-faint">{refId}</span>;
  if (!f.exists)
    return (
      <span className="font-mono text-xs text-ink-faint line-through" title="This finding no longer exists">
        {refId}
      </span>
    );
  return (
    <Link
      to={`/vulnerabilities/${f.id}`}
      title={f.title ?? undefined}
      className="rounded bg-navy-800 px-1.5 py-0.5 font-mono text-xs text-ink hover:text-accent"
    >
      {refId}
    </Link>
  );
}

export function EvidenceChip({ refId, a }: { refId: string; a: AIAnalysisDetail }) {
  const e = a.evidence[refId];
  const finding = e?.finding_ref ? a.findings[e.finding_ref] : undefined;
  const label = (
    <>
      {refId}
      {e?.title && <span className="font-sans text-ink-faint"> · {e.title}</span>}
    </>
  );
  if (!e || !e.exists)
    return <span className="font-mono text-xs text-ink-faint line-through">{refId}</span>;
  return finding?.exists ? (
    <Link
      to={`/vulnerabilities/${finding.id}`}
      className="rounded bg-navy-800 px-1.5 py-0.5 font-mono text-xs text-ink hover:text-accent"
      title="Evidence of this finding (shown masked on its page)"
    >
      {label}
    </Link>
  ) : (
    <span className="rounded bg-navy-800 px-1.5 py-0.5 font-mono text-xs text-ink">{label}</span>
  );
}

export function Citations({ findings = [], evidence = [], a }: { findings?: string[]; evidence?: string[]; a: AIAnalysisDetail }) {
  if (!findings.length && !evidence.length) return null;
  return (
    <span className="ml-1 inline-flex flex-wrap items-center gap-1 align-middle">
      {findings.map((r) => (
        <FindingChip key={r} refId={r} a={a} />
      ))}
      {evidence.map((r) => (
        <EvidenceChip key={r} refId={r} a={a} />
      ))}
    </span>
  );
}

export function UsageLine({ status }: { status: AIStatus }) {
  const budget = status.daily_token_budget;
  return (
    <span>
      Model {status.model} · up to {fmtNumber(status.max_output_tokens)} output tokens per analysis · today{" "}
      {fmtNumber(status.used_today)}
      {budget ? ` of ${fmtNumber(budget)}` : ""} tokens in this workspace
      {status.reuse_hours ? ` · identical analyses reused for ${status.reuse_hours} h` : ""}
    </span>
  );
}
