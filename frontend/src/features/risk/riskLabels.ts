import type {
  AcceptanceState,
  AuthRequirement,
  BusinessImpactLevel,
  DataSensitivity,
  ExploitMaturity,
  RiskBandCode,
  RiskFactorKey,
} from "../../api/types";

/** Business priority bands: a position in the work queue, not a severity. */
export const BAND_ORDER: RiskBandCode[] = ["P1", "P2", "P3", "P4"];
export const BAND_LABEL: Record<RiskBandCode, string> = {
  P1: "Immediate",
  P2: "High",
  P3: "Medium",
  P4: "Low",
};
export const BAND_BAR: Record<RiskBandCode, string> = {
  P1: "bg-sev-critical",
  P2: "bg-sev-high",
  P3: "bg-sev-medium",
  P4: "bg-sev-low",
};

export const SENSITIVITY_LABEL: Record<DataSensitivity, string> = {
  none: "None",
  internal: "Internal",
  confidential: "Confidential",
  regulated: "Regulated (personal, payment, health)",
};
export const MATURITY_LABEL: Record<ExploitMaturity, string> = {
  none: "None known",
  proof_of_concept: "Proof of concept",
  functional: "Functional exploit",
  weaponised: "Weaponised / used in attacks",
};
export const IMPACT_LABEL: Record<BusinessImpactLevel, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};
export const AUTH_LABEL: Record<AuthRequirement, string> = {
  none: "No login needed",
  user: "Any signed-in user",
  admin: "Administrator / privileged",
};

export const SOURCE_LABEL: Record<string, string> = {
  official_cvss: "Official CVSS",
  severity: "Severity band",
  asset: "Asset record",
  analyst: "Analyst",
  cvss_vector: "CVSS vector",
  evidence: "Evidence, status",
  graph: "Attack graph",
  none: "Not recorded",
};

export const ACCEPTANCE_LABEL: Record<AcceptanceState, string> = {
  active: "Active",
  expiring: "Expires soon",
  expired: "Expired — review",
};

/** YYYY-MM-DD for a date `days` from today (UTC), for date inputs. */
export function isoDay(days: number): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

/** The model's factors with their maximum points and where the input comes from.
 * Mirrors MAX_POINTS in backend/app/services/risk/model.py (vulnex-risk-1). */
export const MODEL_FACTORS: [string, number, string][] = [
  ["Technical severity", 40, "official CVSS, else the severity band"],
  ["Asset criticality", 12, "the asset record"],
  ["Exploitability", 12, "exploit maturity, evidence, confirmation"],
  ["Exposure", 10, "the asset record"],
  ["Business impact", 8, "analyst"],
  ["Authentication required", 6, "CVSS vector or analyst"],
  ["Sensitive data", 6, "analyst"],
  ["Potential attack path", 6, "attack graph"],
];

/** What is missing when a factor has no recorded input (the risk page's list). */
export const MISSING_INPUT_LABEL: Record<RiskFactorKey, string> = {
  severity: "Severity",
  criticality: "Linked asset",
  exposure: "Asset exposure",
  exploitability: "Exploit maturity",
  authentication: "Login required",
  sensitive_data: "Data sensitivity",
  business_impact: "Business impact",
  attack_path: "Place in the attack graph",
};
