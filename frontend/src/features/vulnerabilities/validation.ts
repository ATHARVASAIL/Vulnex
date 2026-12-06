import type { CvssVersion, Severity, VulnerabilityDetail, VulnerabilityInput } from "../../api/types";
import { previewVector } from "../../lib/cvss";
import { mapListErrors } from "../../lib/formErrors";

export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"] as const;

export interface VulnFormState {
  assessment_id: string;
  title: string;
  category: string;
  asset_id: string;
  endpoint: string;
  http_method: string;
  parameter: string;
  /** "" means "derive from the CVSS score". */
  severity: Severity | "";
  cvss_version: CvssVersion | "";
  cvss_score: string;
  cvss_vector: string;
  cwe: string;
  owasp_category: string;
  description: string;
  reproduction_steps: string;
  business_impact: string;
  remediation: string;
  /** One reference per line. */
  references: string;
  owner_id: string;
  /** YYYY-MM-DD or "". */
  remediation_due_date: string;
  status: "open" | "confirmed";
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x1F\x7F]/;
const SINGLE_LINE: (keyof VulnFormState)[] = ["title", "category", "endpoint", "parameter", "cvss_vector", "cwe", "owasp_category"];
const LIMITS: Partial<Record<keyof VulnFormState, number>> = {
  title: 512,
  category: 200,
  endpoint: 2048,
  parameter: 512,
  cvss_vector: 256,
  cwe: 16,
  owasp_category: 128,
  description: 50_000,
  reproduction_steps: 50_000,
  business_impact: 50_000,
  remediation: 50_000,
};

export function toFormState(v?: VulnerabilityDetail, assessmentId = "", assetId = ""): VulnFormState {
  return {
    assessment_id: v?.assessment_id ?? assessmentId,
    title: v?.title ?? "",
    category: v?.category ?? "",
    asset_id: v?.asset?.id ?? assetId,
    endpoint: v?.endpoint ?? "",
    http_method: v?.http_method ?? "",
    parameter: v?.parameter ?? "",
    // Severity that already agrees with the CVSS score keeps tracking it; an override stays fixed.
    severity: v && v.severity_matches_cvss !== true ? v.severity : "",
    cvss_version: (v?.cvss_version as CvssVersion | null) ?? "",
    cvss_score: v?.cvss_score != null ? String(v.cvss_score) : "",
    cvss_vector: v?.cvss_vector ?? "",
    cwe: v?.cwe ?? "",
    owasp_category: v?.owasp_category ?? "",
    description: v?.description ?? "",
    reproduction_steps: v?.reproduction_steps ?? "",
    business_impact: v?.business_impact ?? "",
    remediation: v?.remediation ?? "",
    references: (v?.references ?? []).join("\n"),
    owner_id: v?.owner?.id ?? "",
    remediation_due_date: v?.remediation_due_date ?? "",
    status: "open",
  };
}

export function referenceLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

/** Client-side checks mirror the server; the server stays authoritative. */
export function validateVulnerability(f: VulnFormState, isNew: boolean): Record<string, string> {
  const e: Record<string, string> = {};
  if (isNew && !f.assessment_id) e.assessment_id = "Choose an assessment.";
  if (!f.title.trim()) e.title = "Title is required.";
  for (const k of SINGLE_LINE) {
    if (!e[k] && CONTROL.test(f[k] as string)) e[k] = "Must be a single line of text.";
  }
  for (const [k, max] of Object.entries(LIMITS) as [keyof VulnFormState, number][]) {
    if (!e[k] && (f[k] as string).trim().length > max) e[k] = `At most ${max.toLocaleString()} characters.`;
  }

  const vector = f.cvss_vector.trim();
  const preview = vector ? previewVector(vector) : null;
  if (vector && !preview) e.cvss_vector = "Not a recognised CVSS v2, v3.0, v3.1 or v4.0 vector.";
  if (preview && f.cvss_version && f.cvss_version !== preview.version) e.cvss_version = `The vector is CVSS ${preview.version}.`;

  const scoreText = f.cvss_score.trim();
  const score = scoreText ? Number(scoreText) : null;
  if (scoreText && (!Number.isFinite(score) || score! < 0 || score! > 10)) e.cvss_score = "Enter a score between 0.0 and 10.0.";
  else if (score !== null && preview?.score != null && Math.abs(score - preview.score) > 0.05)
    e.cvss_score = `Score ${score} does not match the vector (base score ${preview.score}).`;
  else if (preview && preview.score === null && score === null)
    e.cvss_score = `Enter the score for CVSS ${preview.version} vectors (not computed).`;
  if (score !== null && !vector && !f.cvss_version && !e.cvss_score) e.cvss_version = "Specify the CVSS version for this score.";
  const derivable = score !== null || (preview?.score ?? null) !== null;
  if (!f.severity && !derivable) e.severity = "Choose a severity or provide a CVSS score.";

  if (f.cwe.trim() && !/^(CWE-)?\d{1,5}$/i.test(f.cwe.trim())) e.cwe = "Use the form CWE-79 or 79.";
  if (f.remediation_due_date && (!/^\d{4}-\d{2}-\d{2}$/.test(f.remediation_due_date) || f.remediation_due_date < "2000-01-01"))
    e.remediation_due_date = "Choose a date from 2000 onwards.";

  const refs = referenceLines(f.references);
  if (refs.length > 25) e.references = "At most 25 references.";
  const bad = refs.findIndex((r) => r.length > 2048 || isUnsafeReference(r));
  if (!e.references && bad >= 0) e.references = `Line ${bad + 1}: use an http(s) link or a plain identifier such as CVE-2021-44228.`;
  return e;
}

export function toInput(f: VulnFormState): VulnerabilityInput {
  const opt = (s: string) => s.trim() || null;
  return {
    title: f.title.trim(),
    category: opt(f.category),
    asset_id: f.asset_id || null,
    endpoint: opt(f.endpoint),
    http_method: f.http_method || null,
    parameter: opt(f.parameter),
    severity: f.severity || null,
    cvss_version: f.cvss_version || null,
    cvss_score: f.cvss_score.trim() ? Number(f.cvss_score) : null,
    cvss_vector: opt(f.cvss_vector),
    cwe: opt(f.cwe),
    owasp_category: opt(f.owasp_category),
    description: opt(f.description),
    reproduction_steps: opt(f.reproduction_steps),
    business_impact: opt(f.business_impact),
    remediation: opt(f.remediation),
    references: referenceLines(f.references),
    owner_id: f.owner_id || null,
    remediation_due_date: f.remediation_due_date || null,
  };
}

/** PATCH body: only the fields that differ from the stored finding. */
export function changedFields(before: VulnerabilityInput, after: VulnerabilityInput): Partial<VulnerabilityInput> {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(after) as (keyof VulnerabilityInput)[]) {
    if (JSON.stringify(before[k]) !== JSON.stringify(after[k])) out[k] = after[k];
  }
  // "Derive from CVSS" must be sent explicitly when the score changes, or the server keeps the old severity.
  if (after.severity === null && ("cvss_score" in out || "cvss_vector" in out || "cvss_version" in out)) out.severity = null;
  return out as Partial<VulnerabilityInput>;
}

/** Map server field errors (list items are keyed by index) back onto form fields. */
export function mapServerErrors(server: Record<string, string>): Record<string, string> {
  return mapListErrors(server, "references", "Line");
}

// Same rule as _is_unsafe_reference() on the server: only http(s) URLs are
// links; plain identifiers (CVE-…, A03:2021-…) are fine; anything a browser or
// report would treat as another kind of link is refused, even when obfuscated.
const LINK_SCHEMES = new Set(
  "javascript vbscript data file blob filesystem about mailto tel sms ftp ftps sftp ssh ws wss smb ldap gopher news nntp irc jar intent chrome view-source".split(
    " ",
  ),
);

function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (m, code: string) => {
    if (code[0] !== "#")
      return { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", colon: ":", sol: "/", tab: "\t", newline: "\n" }[code.toLowerCase()] ?? m;
    const n = code[1]?.toLowerCase() === "x" ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
    return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : m;
  });
}

export function isUnsafeReference(ref: string): boolean {
  const probe = decodeEntities(ref)
    // eslint-disable-next-line no-control-regex -- control characters are exactly what is removed
    .replace(/[\s\x00-\x1f]+/g, "")
    .toLowerCase();
  if (probe.startsWith("http://") || probe.startsWith("https://")) return false;
  if (probe.startsWith("//") || probe.startsWith("\\\\") || probe.includes("://")) return true;
  const m = /^([a-z][a-z0-9+.-]*):/.exec(probe);
  return !!m && LINK_SCHEMES.has(m[1]!);
}
