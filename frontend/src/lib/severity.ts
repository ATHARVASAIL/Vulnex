/** Single source of truth for severity and validation-status presentation. */

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Informational",
};

/** Raw hex for chart libraries; mirrors the CSS variables in styles/index.css. */
export const SEVERITY_HEX: Record<Severity, string> = {
  critical: "#EF4444",
  high: "#F97316",
  medium: "#EAB308",
  low: "#22C55E",
  info: "#3B82F6",
};

/** Tailwind classes (static strings so the JIT can see them). */
export const SEVERITY_CLASS: Record<Severity, { text: string; bg: string; ring: string; dot: string }> = {
  critical: { text: "text-sev-critical", bg: "bg-sev-critical/10", ring: "ring-sev-critical/30", dot: "bg-sev-critical" },
  high: { text: "text-sev-high", bg: "bg-sev-high/10", ring: "ring-sev-high/30", dot: "bg-sev-high" },
  medium: { text: "text-sev-medium", bg: "bg-sev-medium/10", ring: "ring-sev-medium/30", dot: "bg-sev-medium" },
  low: { text: "text-sev-low", bg: "bg-sev-low/10", ring: "ring-sev-low/30", dot: "bg-sev-low" },
  info: { text: "text-sev-info", bg: "bg-sev-info/10", ring: "ring-sev-info/30", dot: "bg-sev-info" },
};

export const VALIDATION_STATUSES = [
  "evidence_confirmed",
  "analyst_validated",
  "ai_suggested",
  "unverified",
] as const;
export type ValidationStatus = (typeof VALIDATION_STATUSES)[number];

export const VALIDATION_META: Record<
  ValidationStatus,
  { label: string; hint: string; text: string; dot: string; border: string }
> = {
  evidence_confirmed: {
    label: "Evidence-confirmed",
    hint: "Every hop is backed by linked evidence.",
    text: "text-val-confirmed",
    dot: "bg-val-confirmed",
    border: "border-val-confirmed/40",
  },
  analyst_validated: {
    label: "Analyst-validated",
    hint: "Weakest hop was validated by an analyst.",
    text: "text-val-analyst",
    dot: "bg-val-analyst",
    border: "border-val-analyst/40",
  },
  ai_suggested: {
    label: "AI-suggested",
    hint: "At least one hop is an AI hypothesis. Not validated.",
    text: "text-val-ai",
    dot: "bg-val-ai",
    border: "border-val-ai/50 border-dashed",
  },
  unverified: {
    label: "Unverified",
    hint: "At least one hop has not been verified.",
    text: "text-val-unverified",
    dot: "bg-val-unverified",
    border: "border-val-unverified/40 border-dashed",
  },
};

export const FINDING_STATUSES = [
  "open",
  "confirmed",
  "false_positive",
  "accepted_risk",
  "fixed",
  "retest_required",
  "closed",
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const FINDING_STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open",
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  fixed: "Fixed",
  retest_required: "Retest required",
  closed: "Closed",
};

/** True when `a` is rated more severe than `b`. */
export function moreSevere(a: Severity, b: Severity): boolean {
  return SEVERITIES.indexOf(a) < SEVERITIES.indexOf(b);
}

/** Characters of reason the server needs to merge a more severe finding away. */
export const MERGE_REASON_MIN = 10;
