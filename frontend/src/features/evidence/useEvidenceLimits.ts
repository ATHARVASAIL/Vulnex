import { evidence } from "../../api/endpoints";
import { useApi } from "../../hooks/useApi";

/** Upload limits and this assessment's storage use. */
export function useEvidenceLimits(assessmentId: string | null, enabled = true) {
  return useApi(enabled && assessmentId ? `evidence-limits:${assessmentId}` : null, (s) => evidence.limits(assessmentId!, s));
}
