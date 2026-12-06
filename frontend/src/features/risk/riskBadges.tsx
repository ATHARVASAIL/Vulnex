import clsx from "clsx";

import type { AcceptanceState, RiskBand, RiskBandCode } from "../../api/types";
import { ACCEPTANCE_LABEL } from "./riskLabels";

const BAND_CLASS: Record<RiskBandCode, string> = {
  P1: "border-sev-critical/50 text-sev-critical",
  P2: "border-sev-high/50 text-sev-high",
  P3: "border-sev-medium/50 text-sev-medium",
  P4: "border-sev-low/50 text-sev-low",
};

const ACCEPTANCE_CLASS: Record<AcceptanceState, string> = {
  active: "border-line text-ink-muted",
  expiring: "border-sev-medium/50 text-sev-medium",
  expired: "border-sev-critical/50 text-sev-critical",
};

export function BandBadge({ band }: { band: RiskBand | null }) {
  if (!band) return <span className="text-xs text-ink-faint">Not scored</span>;
  return (
    <span
      title={`Business priority ${band.code}: ${band.label}`}
      className={clsx(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-xs font-medium",
        BAND_CLASS[band.code],
      )}
    >
      <span className="font-mono">{band.code}</span> {band.label}
    </span>
  );
}

/** The contextual score, always labelled so it can't be mistaken for CVSS. */
export function ContextualScore({ score, className }: { score: number | null; className?: string }) {
  if (score == null) return <span className={clsx("text-ink-faint", className)}>—</span>;
  return (
    <span className={clsx("tabular font-semibold text-ink", className)} title="VULNEX contextual risk (0–100), not CVSS">
      {score.toFixed(1)}
      <span className="ml-0.5 text-[10px] font-normal text-ink-faint">/100</span>
    </span>
  );
}

export function AcceptanceBadge({ state, daysLeft }: { state: AcceptanceState; daysLeft?: number | null }) {
  return (
    <span className={clsx("inline-flex items-center whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] font-medium", ACCEPTANCE_CLASS[state])}>
      {ACCEPTANCE_LABEL[state]}
      {state === "expiring" && daysLeft != null && ` · ${daysLeft} day${daysLeft === 1 ? "" : "s"}`}
    </span>
  );
}
