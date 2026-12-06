import type { AIAnalysisStatus, AIConfidence } from "../../api/types";
import { fmtNumber } from "../../lib/format";

export const AI_STATUS_LABEL: Record<AIAnalysisStatus, string> = {
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  rejected: "Rejected",
};

export const CONFIDENCE_TEXT: Record<AIConfidence, string> = { high: "High", medium: "Medium", low: "Low" };

export function tokens(a: { input_tokens: number; output_tokens: number; cost_estimate: number | null }) {
  const t = `${fmtNumber(a.input_tokens)} in · ${fmtNumber(a.output_tokens)} out`;
  return a.cost_estimate != null ? `${t} · ≈ $${a.cost_estimate.toFixed(4)}` : t;
}
