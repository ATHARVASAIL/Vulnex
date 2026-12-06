/** CVSS v3.x base score — mirrors backend/app/services/cvss.py for live previews.
 *  The server remains authoritative and re-validates every vector. */
import type { Severity } from "./severity";

const W: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const BASE = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
// Temporal/environmental v3 metrics: allowed, but must be well-formed (V3_OPTIONAL on the server).
const V3_OPT: Record<string, string> = {
  E: "XUPFH", RL: "XOTWU", RC: "XURC", CR: "XLMH", IR: "XLMH", AR: "XLMH", MAV: "XNALP", MAC: "XLH",
  MPR: "XNLH", MUI: "XNR", MS: "XUC", MC: "XNLH", MI: "XNLH", MA: "XNLH",
};

function roundup31(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export interface CvssPreview {
  version: "3.0" | "3.1" | "4.0" | "2.0";
  score: number | null;
}

// v4.0 and v2 metric tables — same as V4_METRICS / V2_METRICS on the server.
const HLN = ["H", "L", "N"];
const V4: Record<string, string[]> = {
  AV: ["N", "A", "L", "P"], AC: ["L", "H"], AT: ["N", "P"], PR: ["N", "L", "H"], UI: ["N", "P", "A"],
  VC: HLN, VI: HLN, VA: HLN, SC: HLN, SI: HLN, SA: HLN,
  E: ["X", "A", "P", "U"],
  CR: ["X", "H", "M", "L"], IR: ["X", "H", "M", "L"], AR: ["X", "H", "M", "L"],
  MAV: ["X", "N", "A", "L", "P"], MAC: ["X", "L", "H"], MAT: ["X", "N", "P"], MPR: ["X", "N", "L", "H"], MUI: ["X", "N", "P", "A"],
  MVC: ["X", ...HLN], MVI: ["X", ...HLN], MVA: ["X", ...HLN], MSC: ["X", ...HLN], MSI: ["X", "S", ...HLN], MSA: ["X", "S", ...HLN],
  S: ["X", "N", "P"], AU: ["X", "N", "Y"], R: ["X", "A", "U", "I"], V: ["X", "D", "C"], RE: ["X", "L", "M", "H"],
  U: ["X", "CLEAR", "GREEN", "AMBER", "RED"],
};
const V4_BASE = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];
const V2: Record<string, string[]> = {
  AV: ["L", "A", "N"], AC: ["H", "M", "L"], AU: ["M", "S", "N"], C: ["N", "P", "C"], I: ["N", "P", "C"], A: ["N", "P", "C"],
  E: ["U", "POC", "F", "H", "ND"], RL: ["OF", "TF", "W", "U", "ND"], RC: ["UC", "UR", "C", "ND"],
  CDP: ["N", "L", "LM", "MH", "H", "ND"], TD: ["N", "L", "M", "H", "ND"],
  CR: ["L", "M", "H", "ND"], IR: ["L", "M", "H", "ND"], AR: ["L", "M", "H", "ND"],
};
const V2_BASE = ["AV", "AC", "AU", "C", "I", "A"];

/** Case-insensitive metric check against a table; every base metric required, no repeats. */
function validTabled(body: string, table: Record<string, string[]>, base: string[]): boolean {
  const seen = new Set<string>();
  for (const part of body.split("/")) {
    const i = part.indexOf(":");
    if (i < 0) return false;
    const k = part.slice(0, i).trim().toUpperCase();
    const val = part.slice(i + 1).trim().toUpperCase();
    if (!table[k] || seen.has(k) || !table[k].includes(val)) return false;
    seen.add(k);
  }
  return base.every((k) => seen.has(k));
}

/** Returns null when the text isn't a valid vector. */
export function previewVector(vector: string): CvssPreview | null {
  const v = vector.trim();
  const v4 = /^CVSS:4\.0\/(.+)$/i.exec(v);
  if (v4) return validTabled(v4[1]!, V4, V4_BASE) ? { version: "4.0", score: null } : null;
  const v2 = /^(?:CVSS:2\.0\/)?\(?(AV:.+?)\)?$/i.exec(v);
  if (v2 && /(^|\/)AU:/i.test(v2[1]!)) return validTabled(v2[1]!, V2, V2_BASE) ? { version: "2.0", score: null } : null;
  const m = /^(?:CVSS:)?(3\.[01])\/(.+)$/i.exec(v);
  if (!m) return null;
  const metrics: Record<string, string> = {};
  for (const part of m[2]!.split("/")) {
    const bits = part.toUpperCase().split(":");
    const [k, val] = bits;
    if (bits.length !== 2 || !k || !val || k in metrics) return null;
    if (!BASE.includes(k) && !(V3_OPT[k]?.includes(val) && val.length === 1)) return null;
    metrics[k] = val;
  }
  if (!BASE.every((k) => k in metrics)) return null;
  const changed = metrics.S === "C";
  if (metrics.S !== "U" && !changed) return null;
  const get = (k: string) => W[k]?.[metrics[k]!];
  const pr = (changed ? PR_C : PR_U)[metrics.PR!];
  const parts = [get("AV"), get("AC"), get("UI"), get("C"), get("I"), get("A"), pr];
  if (parts.some((p) => p === undefined)) return null;
  const [av, ac, ui, c, i, a] = parts as number[];
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const expl = 8.22 * av! * ac! * pr! * ui!;
  const round = m[1] === "3.1" ? roundup31 : (x: number) => Math.ceil(x * 10) / 10;
  const score = impact <= 0 ? 0 : round(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
  return { version: m[1] as "3.0" | "3.1", score };
}

/** Qualitative band — mirrors severity_for_score() on the server (v2 has its own bands). */
export function severityForScore(score: number, version?: string | null): Severity {
  if (version === "2.0") return score >= 7 ? "high" : score >= 4 ? "medium" : "low";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score >= 0.1) return "low";
  return "info";
}

export const OWASP_SUGGESTIONS = [
  "A01:2021 Broken Access Control",
  "A02:2021 Cryptographic Failures",
  "A03:2021 Injection",
  "A04:2021 Insecure Design",
  "A05:2021 Security Misconfiguration",
  "A06:2021 Vulnerable and Outdated Components",
  "A07:2021 Identification and Authentication Failures",
  "A08:2021 Software and Data Integrity Failures",
  "A09:2021 Security Logging and Monitoring Failures",
  "A10:2021 Server-Side Request Forgery",
  "API1:2023 Broken Object Level Authorization",
  "API2:2023 Broken Authentication",
  "API3:2023 Broken Object Property Level Authorization",
  "API4:2023 Unrestricted Resource Consumption",
  "API5:2023 Broken Function Level Authorization",
  "API6:2023 Unrestricted Access to Sensitive Business Flows",
  "API7:2023 Server Side Request Forgery",
  "API8:2023 Security Misconfiguration",
  "API9:2023 Improper Inventory Management",
  "API10:2023 Unsafe Consumption of APIs",
];
