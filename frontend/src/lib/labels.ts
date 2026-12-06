import type {
  AssessmentStatus,
  AssessmentType,
  AssetRelationshipType,
  AssetType,
  Criticality,
  EnvironmentName,
  Exposure,
  FindingSource,
  ImportStatus,
  MemberRole,
  UserRole,
} from "../api/types";

export const ASSESSMENT_TYPE_LABEL: Record<AssessmentType, string> = {
  web_application: "Web Application VAPT",
  api: "API Security Assessment",
  network: "Network VAPT",
  mobile: "Mobile Application VAPT",
  cloud: "Cloud Security Assessment",
  internal: "Internal Security Assessment",
  external: "External Security Assessment",
  custom: "Custom Assessment",
};

export const ASSESSMENT_STATUS_LABEL: Record<AssessmentStatus, string> = {
  planned: "Planned",
  in_progress: "In progress",
  reporting: "Reporting",
  completed: "Completed",
  archived: "Archived",
};

export const ASSESSMENT_STATUS_CLASS: Record<AssessmentStatus, string> = {
  planned: "text-ink-muted ring-line-strong",
  in_progress: "text-accent ring-accent/40 bg-accent/10",
  reporting: "text-val-ai ring-val-ai/40 bg-val-ai/10",
  completed: "text-sev-low ring-sev-low/40 bg-sev-low/10",
  archived: "text-ink-faint ring-line",
};

export const ENVIRONMENT_LABEL: Record<EnvironmentName, string> = {
  production: "Production",
  staging: "Staging",
  uat: "UAT",
  development: "Development",
  other: "Other",
};

export const MEMBER_ROLE_LABEL: Record<MemberRole, string> = {
  lead: "Lead",
  tester: "Tester",
  reviewer: "Reviewer",
  observer: "Observer",
};

export const USER_ROLE_LABEL: Record<UserRole, string> = {
  administrator: "Administrator",
  security_manager: "Security Manager",
  security_analyst: "Security Analyst",
  viewer: "Read-only Viewer",
};

// ---------------------------------------------------------------- Phase 3

export const ASSET_TYPE_LABEL: Record<AssetType, string> = {
  domain: "Domain",
  subdomain: "Subdomain",
  ip_address: "IP address",
  host: "Host",
  web_application: "Web application",
  api: "API",
  endpoint: "Endpoint",
  mobile_application: "Mobile application",
  cloud_resource: "Cloud resource",
};

export const CRITICALITY_LABEL: Record<Criticality, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
export const CRITICALITY_CLASS: Record<Criticality, string> = {
  critical: "text-sev-critical ring-sev-critical/30 bg-sev-critical/10",
  high: "text-sev-high ring-sev-high/30 bg-sev-high/10",
  medium: "text-sev-medium ring-sev-medium/30 bg-sev-medium/10",
  low: "text-sev-low ring-sev-low/30 bg-sev-low/10",
};

export const EXPOSURE_LABEL: Record<Exposure, string> = {
  internet: "Internet-facing",
  partner: "Partner",
  internal: "Internal",
  unknown: "Unknown",
};

export const RELATIONSHIP_LABEL: Record<AssetRelationshipType, string> = {
  hosts: "hosts",
  exposes: "exposes",
  resolves_to: "resolves to",
  depends_on: "depends on",
  trusts: "trusts",
};

export const SOURCE_LABEL: Record<FindingSource, string> = {
  manual: "Manual",
  burp: "Burp Suite",
  nmap: "Nmap",
  nuclei: "Nuclei",
  openapi: "OpenAPI",
  csv: "CSV",
  demo: "Demo data",
};

export const IMPORT_STATUS_LABEL: Record<ImportStatus, string> = {
  pending: "Pending",
  succeeded: "Imported",
  partial: "Imported with skipped records",
  failed: "Failed",
};

export const IMPORT_STATUS_CLASS: Record<ImportStatus, string> = {
  pending: "text-ink-muted ring-line-strong",
  succeeded: "text-sev-low ring-sev-low/40 bg-sev-low/10",
  partial: "text-sev-medium ring-sev-medium/40 bg-sev-medium/10",
  failed: "text-sev-critical ring-sev-critical/40 bg-sev-critical/10",
};

export const EVIDENCE_TYPE_LABEL: Record<string, string> = {
  http_request: "HTTP request",
  http_response: "HTTP response",
  screenshot: "Screenshot",
  note: "Note",
  log: "Log",
  scanner_output: "Scanner output",
  reproduction_steps: "Reproduction steps",
  document: "Document",
};

