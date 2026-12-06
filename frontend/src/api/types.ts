/** API contracts — mirror backend/app/schemas/dashboard.py. */
import type { FindingStatus, Severity, ValidationStatus } from "../lib/severity";

export type { FindingStatus, Severity };

export interface Workspace {
  id: string;
  name: string;
  slug: string;
  is_demo: boolean;
  assessment_count: number;
}

export type AssessmentStatus = "planned" | "in_progress" | "reporting" | "completed" | "archived";

export interface AssessmentOption {
  id: string;
  name: string;
  client_name: string;
  application_name: string | null;
  status: AssessmentStatus;
}

export type SeverityCounts = Record<Severity, number>;
export type Bucket = "day" | "week" | "month";

export interface DashboardFilters {
  assessment_id?: string;
  severity?: Severity[];
  status?: FindingStatus[];
  q?: string;
  date_from?: string;
  date_to?: string;
  bucket?: Bucket;
}

export interface TrendPoint extends SeverityCounts {
  period_start: string;
  total: number;
}

export interface AssetRisk {
  asset_id: string;
  name: string;
  asset_type: string;
  assessment_name: string;
  severity: SeverityCounts;
  total: number;
  weighted_score: number;
}

export interface ApplicationRisk {
  application_name: string;
  assessments: number;
  total: number;
  critical: number;
  high: number;
}

export interface ActivityItem {
  id: string;
  created_at: string;
  action: string;
  summary: string;
  actor_name: string | null;
  assessment_id: string | null;
  assessment_name: string | null;
}

export interface AttackPathExample {
  assessment_id: string;
  assessment_name: string;
  node_labels: string[];
  validation_status: ValidationStatus;
  hops: number;
}

export interface Dashboard {
  workspace: Workspace;
  filters: Required<Omit<DashboardFilters, "assessment_id" | "q" | "date_from" | "date_to">> & {
    assessment_id: string | null;
    q: string | null;
    date_from: string | null;
    date_to: string | null;
  };
  generated_at: string;
  totals: {
    assessments: number;
    assets: number;
    vulnerabilities: number;
    active_vulnerabilities: number;
    severity: SeverityCounts;
  };
  cvss_distribution: {
    kind: "official_cvss";
    bins: { label: string; lower: number; upper: number; count: number }[];
    without_score: number;
  };
  contextual_risk: {
    kind: "contextual_risk";
    model_version: string;
    by_band: Record<RiskBandCode, number>;
    not_calculated: number;
    stale_model: number;
    last_calculated_at: string | null;
  };
  trend: TrendPoint[];
  most_vulnerable_assets: AssetRisk[];
  top_applications: ApplicationRisk[];
  top_categories: { category: string; count: number }[];
  status_breakdown: { status: FindingStatus; count: number }[];
  recent_activity: ActivityItem[];
  attack_paths: {
    total: number;
    capped: boolean;
    by_status: Record<ValidationStatus, number>;
    entry_points: number;
    sensitive_resources: number;
    examples: AttackPathExample[];
  };
}

// ---------------------------------------------------------------- Phase 2
export type UserRole = "administrator" | "security_manager" | "security_analyst" | "viewer";
export type MemberRole = "lead" | "tester" | "reviewer" | "observer";
export type AssessmentType = "web_application" | "api" | "network" | "mobile" | "cloud" | "internal" | "external" | "custom";
export type EnvironmentName = "production" | "staging" | "uat" | "development" | "other";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  last_login_at: string | null;
}

export interface Me {
  user: User;
  organization: { id: string; name: string; slug: string; is_demo: boolean };
  permissions: {
    create_assessment: boolean;
    manage_users: boolean;
    view_all_assessments: boolean;
    /** Phase 11: the team pages and the audit log (administrators and managers). */
    view_team?: boolean;
    view_audit_log?: boolean;
  };
  session_expires_at: string;
  /** An administrator set a temporary password: change it before anything else. */
  must_change_password?: boolean;
  /** Phase 12: two-step sign-in is on; the workspace requires it and it isn't set up yet. */
  mfa_enabled?: boolean;
  mfa_setup_required?: boolean;
}

/** Phase 12: the password was right; finish with a code. */
export interface MfaChallenge {
  mfa_required: true;
  challenge: string;
  expires_in_seconds: number;
}

export interface MfaStatus {
  enabled: boolean;
  enabled_at: string | null;
  recovery_codes_left: number;
  required_by_workspace: boolean;
  available: boolean;
}

export interface MfaSetup {
  secret: string;
  otpauth_uri: string;
  qr_svg_data_uri: string;
}

export interface WorkspaceSecurity {
  require_mfa: boolean;
  people_without_mfa: number;
  mfa_available: boolean;
  can_manage: boolean;
}

export interface SessionInfo {
  id: string;
  created_at: string;
  last_seen_at: string;
  ip_address: string | null;
  user_agent: string | null;
  current: boolean;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface AssessmentInput {
  name: string;
  client_name: string;
  application_name: string | null;
  assessment_type: AssessmentType;
  environment: EnvironmentName;
  scope: string | null;
  start_date: string | null;
  end_date: string | null;
  status: AssessmentStatus;
  description: string | null;
}

export interface Assessment extends AssessmentInput {
  id: string;
  organization_id: string;
  created_at: string;
  updated_at: string;
  created_by_name: string | null;
  member_count: number;
  asset_count: number;
  vulnerability_count: number;
  my_role: MemberRole | null;
  permissions: {
    edit: boolean;
    delete: boolean;
    manage_members: boolean;
    manage_assets: boolean;
    delete_assets: boolean;
    write_findings: boolean;
    triage_findings: boolean;
    delete_findings: boolean;
    /** Phase 9: upload and edit evidence. */
    manage_evidence: boolean;
    /** Phase 9: unmasked text, restricted evidence and scanner records. */
    reveal_evidence: boolean;
    /** Phase 10: create and edit report drafts. */
    write_reports: boolean;
  };
}

export interface Member {
  user_id: string;
  full_name: string;
  email: string;
  user_role: UserRole;
  role: MemberRole;
  is_active: boolean;
  added_at: string;
}

export interface AssessmentDetail extends Assessment {
  members: Member[];
}

export interface AssessmentListParams {
  workspace_id?: string;
  q?: string;
  status?: AssessmentStatus[];
  assessment_type?: AssessmentType[];
  sort?: "updated" | "name" | "start_date" | "status";
  page?: number;
  page_size?: number;
}

// ---------------------------------------------------------------- Phase 3
export type AssetType =
  "domain" | "subdomain" | "ip_address" | "host" | "web_application" | "api" | "endpoint" | "mobile_application" | "cloud_resource";
export type Criticality = "low" | "medium" | "high" | "critical";
export type Exposure = "internet" | "partner" | "internal" | "unknown";
export type AssetRelationshipType = "hosts" | "exposes" | "resolves_to" | "depends_on" | "trusts";
export type FindingSource = "manual" | "burp" | "nmap" | "nuclei" | "openapi" | "csv" | "demo";

export interface AssetInput {
  name: string;
  asset_type: AssetType;
  environment: EnvironmentName | null;
  ip_address: string | null;
  url: string | null;
  technology: string[];
  business_criticality: Criticality;
  exposure: Exposure;
  description: string | null;
}

export interface Asset extends AssetInput {
  id: string;
  assessment_id: string;
  assessment_name: string;
  source: FindingSource;
  created_at: string;
  updated_at: string;
  findings: SeverityCounts;
  findings_total: number;
  relationship_count: number;
  permissions: { edit: boolean; delete: boolean };
}

export interface AssetRelationship {
  id: string;
  relationship_type: AssetRelationshipType;
  direction: "outgoing" | "incoming";
  other: { id: string; name: string; asset_type: AssetType };
}

export interface AssetDetail extends Asset {
  relationships: AssetRelationship[];
}

export interface AssetGraph {
  assessment_id: string;
  nodes: {
    id: string;
    name: string;
    asset_type: AssetType;
    business_criticality: Criticality;
    exposure: Exposure;
    findings: SeverityCounts;
    findings_total: number;
  }[];
  edges: { id: string; source: string; target: string; relationship_type: AssetRelationshipType }[];
  truncated: boolean;
  can_edit: boolean;
}

export interface AssetListParams {
  workspace_id?: string;
  assessment_id?: string;
  q?: string;
  asset_type?: AssetType[];
  criticality?: Criticality[];
  exposure?: Exposure[];
  sort?: "name" | "criticality" | "findings" | "updated" | "type";
  page?: number;
  page_size?: number;
}

export type CvssVersion = "2.0" | "3.0" | "3.1" | "4.0";

export interface VulnerabilityInput {
  title: string;
  category: string | null;
  asset_id: string | null;
  endpoint: string | null;
  http_method: string | null;
  parameter: string | null;
  severity: Severity | null;
  cvss_version: CvssVersion | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  cwe: string | null;
  owasp_category: string | null;
  description: string | null;
  reproduction_steps: string | null;
  business_impact: string | null;
  remediation: string | null;
  references: string[];
  owner_id: string | null;
  /** Phase 11: when the owner should have it fixed by (YYYY-MM-DD). */
  remediation_due_date?: string | null;
}

export interface Ref {
  id: string;
  name: string;
}

export interface VulnerabilitySummary {
  id: string;
  assessment_id: string;
  assessment_name: string;
  finding_ref: string;
  title: string;
  category: string | null;
  severity: Severity;
  cvss_score: number | null;
  cvss_version: string | null;
  status: FindingStatus;
  asset: Ref | null;
  endpoint: string | null;
  http_method: string | null;
  owner: Ref | null;
  source: FindingSource;
  first_seen_at: string;
  updated_at: string;
  is_duplicate: boolean;
  /** The finding this one was merged into ("VX-0001 Title"). */
  duplicate_of: Ref | null;
  /** How many findings were merged into this one. */
  merged_duplicates: number;
  /** Phase 11: remediation due date (UTC day) and whether it has passed while still open. */
  remediation_due_date?: string | null;
  overdue?: boolean;
}

export interface MergedDuplicate {
  id: string;
  finding_ref: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  source: FindingSource;
  merged_at: string | null;
  merged_by: string | null;
}

export interface VulnerabilityDetail extends VulnerabilitySummary {
  parameter: string | null;
  cvss_vector: string | null;
  cwe: string | null;
  owasp_category: string | null;
  description: string | null;
  reproduction_steps: string | null;
  business_impact: string | null;
  remediation: string | null;
  references: string[];
  contextual_risk_score: number | null;
  severity_matches_cvss: boolean | null;
  fingerprint: string | null;
  duplicate_marked_at: string | null;
  duplicate_marked_by: string | null;
  duplicates: MergedDuplicate[];
  created_at: string;
  last_seen_at: string;
  permissions: {
    edit: boolean;
    triage: boolean;
    delete: boolean;
    add_evidence: boolean;
    reveal_evidence: boolean;
    /** Phase 11: comment on the finding. */
    comment?: boolean;
  };
  allowed_transitions: FindingStatus[];
  notes_required_for: FindingStatus[];
  risk_acceptance: {
    justification: string;
    accepted_by: string | null;
    accepted_at: string;
    expires_at: string | null;
    state: AcceptanceState;
    days_left: number | null;
  } | null;
  source_count: number;
  evidence_count: number;
  sources: FindingSourceRef[];
  evidence: EvidenceItem[];
  history: { created_at: string; action: string; summary: string; actor_name: string | null; details: Record<string, unknown> }[];
}

export interface VulnerabilityPage extends Page<VulnerabilitySummary> {
  facets: { status: Record<FindingStatus, number>; severity: Record<Severity, number> };
}

export interface VulnerabilityListParams {
  workspace_id?: string;
  assessment_id?: string;
  asset_id?: string;
  import_id?: string;
  q?: string;
  severity?: Severity[];
  status?: FindingStatus[];
  source?: FindingSource[];
  owner_id?: string;
  assigned_to_me?: boolean;
  unassigned?: boolean;
  overdue?: boolean;
  include_duplicates?: boolean;
  only_duplicates?: boolean;
  sort?: "severity" | "cvss" | "updated" | "ref" | "first_seen" | "title" | "due";
  page?: number;
  page_size?: number;
}

// ------------------------------------------------------------ Phase 4: imports
export type ImporterKind = "burp_xml" | "burp_json" | "nmap_xml" | "nuclei_json" | "openapi" | "csv";
export type ImportStatus = "pending" | "succeeded" | "partial" | "failed";

export interface Importer {
  kind: ImporterKind;
  label: string;
  scanner: FindingSource;
  extensions: string[];
  creates: string;
  instructions: string[];
  mode: "file_import";
  /** null: no size limit (the default since 1.0.1). */
  max_bytes: number | null;
  /** Phase 11: an administrator may turn a tool's imports off for the workspace. */
  enabled?: boolean;
}

export interface ImportIssue {
  record: number | null;
  message: string;
}

export interface ImportStats {
  records: number;
  findings_created: number;
  findings_matched: number;
  findings_merged: number;
  assets_created: number;
  assets_matched: number;
  relationships_created: number;
  evidence_items: number;
  skipped: number;
  error_count: number;
  warning_count: number;
  errors: ImportIssue[];
  warnings: ImportIssue[];
  reappeared: { finding_ref: string; status: string }[];
}

export interface ImportSummary {
  id: string;
  assessment_id: string;
  assessment_name: string;
  importer: ImporterKind;
  importer_label: string;
  original_filename: string;
  size_bytes: number;
  sha256: string;
  status: ImportStatus;
  error_message: string | null;
  uploaded_by: string | null;
  created_at: string;
  findings_created: number;
  findings_matched: number;
  assets_created: number;
  error_count: number;
  warning_count: number;
}

export interface ImportDetail extends ImportSummary {
  stats: ImportStats;
  can_undo: boolean;
  already_imported: boolean;
}

export interface UndoResult {
  findings_removed: number;
  assets_removed: number;
  evidence_removed: number;
}

export interface FindingSourceRef {
  id: string;
  scanner: FindingSource;
  scanner_ref: string | null;
  import_id: string | null;
  file_name: string | null;
  imported_at: string;
  /** Reported on a duplicate merged into this finding. */
  via_finding_ref?: string | null;
  /** The scanner's own record is kept (masked view, Phase 9). */
  has_record: boolean;
}

export interface EvidenceItem {
  id: string;
  evidence_type: string;
  title: string;
  content: string | null;
  masked: boolean;
  truncated: boolean;
  size_bytes: number | null;
  import_id: string | null;
  created_at: string;
  via_finding_ref?: string | null;
  /** Phase 9: restricted by an analyst; content only for people who may reveal it. */
  restricted: boolean;
  /** Restricted and this user can't reveal it: no content was sent. */
  hidden: boolean;
  kind: EvidenceKind;
  has_file: boolean;
}

// ---------------------------------------------------------------- Phase 5
export interface FindingBrief {
  id: string;
  finding_ref: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  cvss_score: number | null;
  cvss_version: string | null;
  category: string | null;
  cwe: string | null;
  asset: Ref | null;
  endpoint: string | null;
  http_method: string | null;
  parameter: string | null;
  source: FindingSource;
  scanners: FindingSource[];
  first_seen_at: string;
  merged_duplicates: number;
}

export interface MatchReason {
  code: string;
  label: string;
  points: number;
}

export interface DuplicateSuggestion {
  key: string;
  score: number;
  strength: "strong" | "likely";
  reasons: MatchReason[];
  warnings: string[];
  keep_id: string;
  keep_reason: string;
  /** The two findings, suggested keep first. */
  findings: FindingBrief[];
}

export interface SuggestionPage extends Page<DuplicateSuggestion> {
  /** How many of `total` can be paged through: the best ones, up to a server limit. */
  listed: number;
  strong: number;
  compared: number;
  capped: boolean;
  min_score: number;
  can_triage: boolean;
}

export interface Dismissal {
  id: string;
  assessment_id: string;
  findings: FindingBrief[];
  note: string | null;
  dismissed_by: string | null;
  created_at: string;
}

export interface DismissalPage extends Page<Dismissal> {
  can_triage: boolean;
}

export type CorrelationBy = "weakness" | "endpoint" | "asset";

export interface GroupFinding {
  id: string;
  finding_ref: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  cwe: string | null;
  asset: Ref | null;
  endpoint: string | null;
  http_method: string | null;
  parameter: string | null;
}

export interface CorrelationGroup {
  key: string;
  label: string;
  cwe: string | null;
  asset: Ref | null;
  endpoint: string | null;
  finding_count: number;
  asset_count: number;
  endpoint_count: number;
  weakness_count: number;
  max_severity: Severity;
  severity_counts: Record<Severity, number>;
  findings: GroupFinding[];
}

export interface CorrelationPage extends Page<CorrelationGroup> {
  by: CorrelationBy;
  findings_considered: number;
}

export interface RelatedFindings {
  possible_duplicates: DuplicateSuggestion[];
  same_endpoint: GroupFinding[];
  same_endpoint_total: number;
  same_weakness: GroupFinding[];
  same_weakness_total: number;
}

// ---------------------------------------------------------------- Phase 6
export type GraphNodeType =
  | "entry_point"
  | "asset"
  | "host"
  | "domain"
  | "api"
  | "endpoint"
  | "user_role"
  | "vulnerability"
  | "sensitive_resource"
  | "auth_boundary"
  | "trust_boundary"
  | "impact";
export type GraphRelationshipType =
  | "reaches"
  | "authenticates_as"
  | "exploits"
  | "escalates_to"
  | "exposes"
  | "grants_access_to"
  | "trusts"
  | "crosses_boundary"
  | "leads_to";
export type Confidence = "high" | "medium" | "low";
export type RelationshipOrigin = "importer" | "analyst" | "ai" | "rule";
export type HistoryEntry = {
  created_at: string;
  action: string;
  summary: string;
  actor_name: string | null;
  details: Record<string, unknown>;
};

export interface GraphNode {
  id: string;
  node_type: GraphNodeType;
  label: string;
  description: string | null;
  /** In the graph listing long descriptions are shortened; the node detail has all. */
  description_truncated?: boolean;
  asset: { id: string; name: string; asset_type: AssetType; business_criticality: Criticality; exposure: Exposure } | null;
  finding: {
    id: string;
    finding_ref: string;
    title: string;
    severity: Severity;
    status: FindingStatus;
    /** False positive, fixed and closed findings are left out of paths. */
    live: boolean;
    duplicate_of_ref: string | null;
    asset_id: string | null;
  } | null;
  is_entry_point: boolean;
  is_sensitive_resource: boolean;
  made_by_builder: boolean;
  created_at: string;
  updated_at: string;
}

export interface GraphRelationship {
  id: string;
  source: string;
  target: string;
  relationship_type: GraphRelationshipType;
  explanation: string;
  /** In the graph listing long explanations are shortened; the detail has all. */
  explanation_truncated?: boolean;
  confidence: Confidence;
  validation_status: ValidationStatus;
  /** What paths use: evidence-confirmed without evidence counts as analyst-validated. */
  effective_status: ValidationStatus;
  origin: RelationshipOrigin;
  evidence_count: number;
  created_by: string | null;
  validated_by: string | null;
  validated_at: string | null;
  ai_analysis_id: string | null;
  made_by_builder: boolean;
  created_at: string;
  updated_at: string;
}

export interface AttackGraph {
  assessment_id: string;
  assessment_name: string;
  nodes: GraphNode[];
  relationships: GraphRelationship[];
  by_status: Record<ValidationStatus, number>;
  permissions: { edit: boolean; validate: boolean };
  node_limit: number;
  relationship_limit: number;
  suppressed: number;
}

export interface LinkedEvidence extends EvidenceItem {
  finding_ref: string | null;
  note: string | null;
  linked_by: string | null;
  linked_at: string | null;
}

export interface RelationshipDetail extends GraphRelationship {
  source_label: string;
  target_label: string;
  evidence: LinkedEvidence[];
  history: HistoryEntry[];
}

export interface NodeDetail extends GraphNode {
  relationships_in: number;
  relationships_out: number;
  finding_evidence: EvidenceItem[];
  finding_evidence_total: number;
  history: HistoryEntry[];
}

export interface EvidenceOption {
  id: string;
  title: string;
  evidence_type: string;
  finding_ref: string | null;
  vulnerability_id: string | null;
  created_at: string;
  related: boolean;
  linked: boolean;
}

export interface AttackPath {
  node_ids: string[];
  relationship_ids: string[];
  labels: string[];
  status: ValidationStatus;
  hops: number;
  max_severity: Severity | null;
  findings: number;
}

export interface AttackPathPage {
  items: AttackPath[];
  total: number;
  listed: number;
  capped: boolean;
  by_status: Record<ValidationStatus, number>;
  entry_points: number;
  sensitive_resources: number;
  left_out: number;
  max_depth: number;
}

export interface BuildResult {
  nodes_created: number;
  nodes_updated: number;
  relationships_created: number;
  nodes_removed: number;
  relationships_removed: number;
  skipped_removed_by_analyst: number;
  findings_drawn: number;
  findings_not_drawn: number;
  findings_without_asset: number;
  findings_below_medium: number;
  restored: number;
  limit_reached: boolean;
}

export interface GraphNodeInput {
  node_type: GraphNodeType;
  label: string;
  description?: string | null;
  asset_id?: string | null;
  vulnerability_id?: string | null;
  is_entry_point?: boolean;
  is_sensitive_resource?: boolean;
}

export type SettableValidation = "unverified" | "analyst_validated" | "evidence_confirmed";

export interface GraphRelationshipInput {
  source_node_id: string;
  target_node_id: string;
  relationship_type: GraphRelationshipType;
  explanation: string;
  confidence: Confidence;
  validation_status: SettableValidation;
  evidence_ids: string[];
  note?: string | null;
}

// ------------------------------------------------------------ Phase 7: AI analyst
export type AIAnalysisType =
  | "explanation"
  | "technical_impact"
  | "business_impact"
  | "correlation"
  | "attack_path"
  | "remediation"
  | "validation_tests"
  | "prioritization"
  | "executive_summary"
  | "retest";
export type AIAnalysisStatus = "running" | "succeeded" | "failed" | "rejected";
export type AIConfidence = "high" | "medium" | "low";

export interface AITypeInfo {
  analysis_type: AIAnalysisType;
  label: string;
  description: string;
  subject: "finding" | "findings" | "assessment" | "path";
  min_findings: number;
  max_findings: number;
}

export interface AIStatus {
  configured: boolean;
  provider: string;
  model: string | null;
  max_output_tokens: number;
  /** 0 = no limit */
  daily_token_budget: number;
  used_today: number;
  reuse_hours: number;
  includes_evidence: boolean;
  cost_estimates: boolean;
  types: AITypeInfo[];
}

export interface AIFact {
  statement: string;
  finding_refs: string[];
  evidence_refs: string[];
}
export interface AIHypothesis {
  statement: string;
  reasoning: string;
  confidence: AIConfidence;
  finding_refs: string[];
  evidence_refs: string[];
}
export interface AIRecommendation {
  title: string;
  detail: string;
  priority: AIConfidence;
  finding_refs: string[];
}
export interface AIRelationshipSuggestion {
  source_ref: string;
  target_ref: string;
  relationship_type: GraphRelationshipType;
  explanation: string;
  confidence: AIConfidence;
  evidence_refs: string[];
}
export interface AIPriority {
  finding_ref: string;
  rank: number;
  reason: string;
}
export interface AIOutput {
  summary: string;
  facts: AIFact[];
  hypotheses: AIHypothesis[];
  missing_information: string[];
  recommendations: AIRecommendation[];
  relationships: AIRelationshipSuggestion[];
  priorities: AIPriority[];
}

export interface AIPermissions {
  run: boolean;
  add_to_graph: boolean;
}

export interface AIAnalysisSummary {
  id: string;
  assessment_id: string;
  analysis_type: AIAnalysisType;
  label: string;
  status: AIAnalysisStatus;
  subject_type: string;
  subject_label: string;
  finding_refs: string[];
  model: string;
  input_tokens: number;
  output_tokens: number;
  cost_estimate: number | null;
  created_by: string | null;
  created_at: string;
}

export interface AIFindingRef {
  id: string;
  finding_ref: string;
  title: string | null;
  severity: Severity | null;
  status: FindingStatus | null;
  exists: boolean;
}
export interface AIEvidenceRef {
  id: string;
  title: string | null;
  finding_ref: string | null;
  exists: boolean;
}
export interface AISuggestionState {
  index: number;
  relationship_id: string | null;
  blocked: string | null;
}

export interface AIAnalysisDetail extends AIAnalysisSummary {
  prompt_version: string;
  failure_reason: string | null;
  problems: string[];
  masked: boolean;
  output: AIOutput | null;
  findings: Record<string, AIFindingRef>;
  evidence: Record<string, AIEvidenceRef>;
  suggestions: AISuggestionState[];
  permissions: AIPermissions;
  reused: boolean;
}

export interface AIAnalysisPage extends Page<AIAnalysisSummary> {
  permissions: AIPermissions;
}

export interface AIAnalysisRequest {
  analysis_type: AIAnalysisType;
  finding_ids?: string[];
  path_relationship_ids?: string[];
  force?: boolean;
}

// ---------------------------------------------------------------- Phase 8: risk
export type RiskBandCode = "P1" | "P2" | "P3" | "P4";
export type AcceptanceState = "active" | "expiring" | "expired";
export type DataSensitivity = "none" | "internal" | "confidential" | "regulated";
export type ExploitMaturity = "none" | "proof_of_concept" | "functional" | "weaponised";
export type BusinessImpactLevel = "low" | "medium" | "high" | "critical";
export type AuthRequirement = "none" | "user" | "admin";
export type RiskFactorKey =
  "severity" | "criticality" | "exposure" | "exploitability" | "authentication" | "sensitive_data" | "business_impact" | "attack_path";

export interface RiskBand {
  code: RiskBandCode;
  label: string;
}

export interface RiskFactor {
  key: RiskFactorKey;
  label: string;
  points: number;
  max_points: number;
  recorded: boolean;
  source: string;
  detail: string;
}

export interface RiskContext {
  data_sensitivity: DataSensitivity | null;
  exploit_maturity: ExploitMaturity | null;
  business_impact: BusinessImpactLevel | null;
  authentication: AuthRequirement | null;
  note: string | null;
}

export interface RiskAcceptanceRecord {
  id: string;
  justification: string;
  accepted_by: string | null;
  accepted_at: string;
  expires_at: string | null;
  state: AcceptanceState | null;
  days_left: number | null;
  ended_at: string | null;
  ended_by: string | null;
  ended_reason: string | null;
}

export interface FindingRisk {
  finding_id: string;
  finding_ref: string;
  title: string;
  status: FindingStatus;
  live: boolean;
  score: number | null;
  band: RiskBand | null;
  factors: RiskFactor[];
  recorded: number;
  total: number;
  note: string | null;
  model_version: string;
  official: {
    score: number | null;
    version: string | null;
    vector: string | null;
    severity: Severity;
    severity_matches_cvss: boolean;
  };
  stored: { score: number | null; model_version: string | null; calculated_at: string | null; stale: boolean };
  context: RiskContext & { updated_by: string | null; updated_at: string | null };
  acceptance: RiskAcceptanceRecord | null;
  can_edit: boolean;
}

export interface RiskRow {
  finding_id: string;
  finding_ref: string;
  title: string;
  status: FindingStatus;
  severity: Severity;
  asset: string | null;
  official_cvss: number | null;
  cvss_version: string | null;
  score: number | null;
  band: RiskBand | null;
  recorded: number;
  stored_score: number | null;
  acceptance_state: AcceptanceState | null;
}

export interface RiskSummary {
  model_version: string;
  findings: number;
  scored: number;
  not_live: number;
  by_band: Record<RiskBandCode, number>;
  distribution: { label: string; count: number }[];
  unrecorded: Record<RiskFactorKey, number>;
  stale: number;
  last_calculated_at: string | null;
  acceptances: Record<AcceptanceState, number>;
  paths: Record<RiskBandCode | "total", number>;
  paths_capped: boolean;
  can_recalculate: boolean;
}

export interface PathRisk {
  relationship_ids: string[];
  labels: string[];
  status: ValidationStatus;
  hops: number;
  score: number | null;
  band: RiskBand | null;
  weight: number;
  findings: { finding_id: string; finding_ref: string; title: string; score: number | null }[];
}

export interface PathRiskPage {
  items: PathRisk[];
  total: number;
  capped: boolean;
  listed: number;
}

export interface RecalcResult {
  model_version: string;
  scored: number;
  not_live: number;
  changed: number;
  calculated_at: string;
}

export interface AcceptanceRow {
  acceptance_id: string;
  finding_id: string;
  finding_ref: string;
  title: string;
  severity: Severity;
  justification: string;
  accepted_by: string | null;
  accepted_at: string;
  expires_at: string | null;
  state: AcceptanceState;
  days_left: number | null;
}

export type AcceptancePage = Page<AcceptanceRow> & { counts: Record<AcceptanceState, number> };

// ---------------------------------------------------------------- Phase 9
export type EvidenceType =
  "http_request" | "http_response" | "screenshot" | "note" | "log" | "scanner_output" | "reproduction_steps" | "document";
export type EvidenceKind = "text" | "image" | "pdf";

export interface EvidenceFindingRef {
  id: string;
  finding_ref: string;
  title: string;
}

export interface EvidenceSummary {
  id: string;
  assessment_id: string;
  evidence_type: EvidenceType;
  title: string;
  kind: EvidenceKind;
  finding: EvidenceFindingRef | null;
  source: "upload" | "import";
  import_id: string | null;
  original_filename: string | null;
  mime_type: string | null;
  size_bytes: number | null;
  has_file: boolean;
  /** Credential-like values were found; they are masked on read. */
  is_sensitive: boolean;
  restricted: boolean;
  version: number;
  captured_at: string | null;
  created_at: string;
  updated_at: string;
  created_by: string | null;
  relationships: number;
  comments: number;
}

export interface EvidencePreview {
  text: string | null;
  chars: number;
  masked: boolean;
  truncated: boolean;
  hidden: boolean;
}

export interface EvidencePermissions {
  edit: boolean;
  replace_content: boolean;
  delete: boolean;
  reveal: boolean;
  comment: boolean;
  link_graph: boolean;
}

export interface EvidenceLinkedRelationship {
  id: string;
  label: string;
  validation_status: ValidationStatus;
  linked_at: string | null;
  linked_by: string | null;
}

export interface EvidenceRevision {
  version: number;
  changed_at: string;
  changed_by: string | null;
  change_note: string | null;
  title: string | null;
  evidence_type: EvidenceType | null;
  kind: EvidenceKind | null;
  finding_ref: string | null;
  original_filename: string | null;
  size_bytes: number | null;
  has_file: boolean;
  has_text: boolean;
  restricted: boolean | null;
}

export interface EvidenceComment {
  id: string;
  author: string | null;
  body: string;
  created_at: string;
  can_delete: boolean;
}

export interface EvidenceDetail extends EvidenceSummary {
  assessment_name: string;
  description: string | null;
  import_file_name: string | null;
  sha256: string | null;
  updated_by: string | null;
  preview: EvidencePreview;
  permissions: EvidencePermissions;
  linked_relationships: EvidenceLinkedRelationship[];
  revisions: EvidenceRevision[];
  comments_list: EvidenceComment[];
}

export interface EvidencePatch {
  title?: string;
  description?: string | null;
  evidence_type?: EvidenceType;
  vulnerability_id?: string | null;
  restricted?: boolean;
  captured_at?: string | null;
  change_note?: string | null;
}

export interface EvidenceListParams {
  q?: string;
  evidence_type?: EvidenceType;
  vulnerability_id?: string;
  source?: "upload" | "import";
  restricted?: boolean;
  page?: number;
  page_size?: number;
}

export interface EvidenceLimits {
  max_bytes: number;
  max_text_chars: number;
  extensions: string[];
  quota_bytes: number;
  used_bytes: number;
  type_kinds: Record<string, EvidenceKind[]>;
  kind_extensions: Record<EvidenceKind, string[]>;
}

export interface RevealedText {
  text: string;
  version: number;
}

export interface ScannerRecord {
  scanner: string;
  scanner_ref: string | null;
  text: string;
  masked: boolean;
  truncated: boolean;
}

export interface RelationshipOption {
  id: string;
  label: string;
  validation_status: ValidationStatus;
  linked: boolean;
}

// ------------------------------------------------------------------ ReportForge (Phase 10)
/** Mirrors backend/app/schemas/report.py. */
export type ReportType =
  | "executive_summary"
  | "technical_vapt"
  | "web_application"
  | "api_security"
  | "network"
  | "mobile"
  | "retest"
  | "vulnerability_summary"
  | "custom";
export type ReportStatus = "draft" | "in_review" | "final";
export type ReportFormat = "pdf" | "docx" | "xlsx";
export type SectionKey =
  | "cover"
  | "confidentiality"
  | "executive_summary"
  | "scope"
  | "methodology"
  | "limitations"
  | "assets"
  | "statistics"
  | "risk_distribution"
  | "findings_summary"
  | "findings"
  | "evidence"
  | "reproduction"
  | "business_impact"
  | "remediation"
  | "attack_paths"
  | "retest_results"
  | "conclusion";
export type FindingField = "description" | "reproduction_steps" | "business_impact" | "remediation";
export type ContentSource = "template" | "analyst" | "ai";

export interface ReportSettings {
  client_name: string;
  prepared_by: string | null;
  prepared_for: string | null;
  classification: string;
  report_date: string;
  document_version: string;
  include_images: boolean;
  evidence_chars: number;
  assets_scope: "findings" | "all";
}

export interface ReportSection {
  key: SectionKey;
  title: string;
  default_title: string;
  kind: string;
  help: string;
  enabled: boolean;
  body: string | null;
  default_body: string | null;
  source: ContentSource | null;
  ai_analysis_id: string | null;
  ai_reviewed: boolean | null;
  ai_types: AIAnalysisType[];
}

export interface SectionInput {
  key: SectionKey;
  enabled: boolean;
  title?: string | null;
  body?: string | null;
  ai_reviewed?: boolean | null;
}

export interface ReportOverride {
  text: string;
  source: "analyst" | "ai";
  ai_analysis_id: string | null;
  reviewed: boolean;
}

export interface ReportEvidence {
  id: string;
  title: string;
  evidence_type: EvidenceType;
  kind: string;
  restricted: boolean;
  selected: boolean;
  via_finding_ref: string | null;
}

export interface ReportFinding {
  id: string;
  finding_ref: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  cvss_score: number | null;
  asset_name: string | null;
  position: number;
  excluded: string | null;
  overrides: Partial<Record<FindingField, ReportOverride>>;
  evidence: ReportEvidence[];
  evidence_total: number;
}

export interface ReportPermissions {
  edit: boolean;
  finalize: boolean;
  reopen: boolean;
  delete: boolean;
  /** Preview and download (also everyone in the demo workspace). */
  export: boolean;
  /** Keep files as records (never in the demo workspace). */
  issue: boolean;
  restricted: boolean;
}

export interface ReportSummary {
  id: string;
  assessment_id: string;
  assessment_name: string;
  report_type: ReportType;
  type_label: string;
  title: string;
  status: ReportStatus;
  version: number;
  findings_count: number;
  artifacts_count: number;
  created_at: string;
  created_by: string | null;
  updated_at: string;
  updated_by: string | null;
  finalized_at: string | null;
  finalized_by: string | null;
}

export interface ReportDetail extends ReportSummary {
  settings: ReportSettings;
  sections: ReportSection[];
  findings: ReportFinding[];
  permissions: ReportPermissions;
  warnings: string[];
  blockers: string[];
  unreviewed_ai: number;
  contains_restricted: boolean;
  assessment_findings: number;
  /** A final report whose findings or evidence changed after it was approved. */
  changed_since_final: boolean;
}

export interface ReportListParams {
  q?: string;
  status?: ReportStatus;
  report_type?: ReportType;
  page?: number;
  page_size?: number;
}

export interface ReportFindingOption {
  id: string;
  finding_ref: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  asset_name: string | null;
  in_report: boolean;
  blocked: string | null;
}

export interface ReportAIOption {
  id: string;
  analysis_type: AIAnalysisType;
  created_at: string;
  created_by: string | null;
  summary: string;
  finding_refs: string[];
}

export interface ReportArtifact {
  id: string;
  report_id: string;
  format: ReportFormat;
  filename: string;
  size_bytes: number;
  sha256: string;
  report_version: number;
  report_status: ReportStatus;
  findings_count: number;
  contains_restricted: boolean;
  generated_at: string;
  generated_by: string | null;
  can_download: boolean;
  can_delete: boolean;
}

export interface ReportTypeInfo {
  key: ReportType;
  label: string;
  description: string;
  sections: SectionKey[];
  selects: string;
}

export interface ReportCatalog {
  types: ReportTypeInfo[];
  sections: { key: SectionKey; title: string; kind: string; help: string; ai_types: AIAnalysisType[] }[];
  finding_fields: Record<FindingField, string>;
  formats: ReportFormat[];
  limits: Record<string, number>;
}

export interface PreviewBlock {
  kind: "p" | "li";
  text: string;
}

export interface PreviewEvidence {
  id: string;
  title: string;
  type_label: string;
  kind: "text" | "image" | "pdf";
  restricted: boolean;
  via_ref: string | null;
  text: string | null;
  truncated: boolean;
  chars: number;
  note: string | null;
  filename: string | null;
  captured_at: string | null;
}

export interface PreviewFinding {
  id: string;
  ref: string;
  title: string;
  severity: string;
  severity_key: Severity;
  status: string;
  status_key: FindingStatus;
  cvss_version: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  severity_override: boolean;
  cwe: string | null;
  owasp: string | null;
  category: string | null;
  asset: string | null;
  endpoint: string | null;
  method: string | null;
  parameter: string | null;
  description: PreviewBlock[];
  reproduction: PreviewBlock[];
  impact: PreviewBlock[];
  remediation: PreviewBlock[];
  references: string[];
  sources: string[];
  priority: string | null;
  first_seen: string;
  last_seen: string;
  merged: string[];
  owner: string | null;
  evidence: PreviewEvidence[];
  ai_fields: string[];
}

export interface PreviewPath {
  labels: string[];
  steps: string[];
  status: string;
  max_severity: string | null;
}

export interface ReportPreview {
  meta: {
    title: string;
    type_label: string;
    status_label: string;
    classification: string;
    client: string;
    report_date: string;
    document_version: string;
    watermark: boolean;
    /** Set for a final report whose content no longer matches what was approved. */
    changed_since_final?: boolean;
    status_note?: string | null;
    [key: string]: unknown;
  };
  sections: { key: SectionKey; title: string; kind: string; blocks: PreviewBlock[]; ai: boolean }[];
  parts: string[];
  findings: PreviewFinding[];
  excluded: string[];
  stats: {
    total: number;
    by_severity: Record<Severity, number>;
    severity_labels: Record<Severity, string>;
    [key: string]: unknown;
  };
  risk: { by_priority: Record<string, number>; note: string; [key: string]: unknown };
  assets: { name: string; type: string; address: string; criticality: string; exposure: string; findings: number }[];
  paths: { items: PreviewPath[]; total: number; capped: boolean };
  remediation: { rank: number; ref: string; title: string; severity: string; priority: string | null; remediation: string }[];
  retest: {
    ref: string;
    title: string;
    severity: string;
    status: string;
    changed: string | null;
    by: string | null;
    previous: string | null;
    note: string;
  }[];
  key_figures: string;
  conclusion_figures: string;
  ai_note: string | null;
  contains_restricted: boolean;
  warnings: string[];
}

// ------------------------------------------------- Phase 11: collaboration
export interface TeamUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
  must_change_password: boolean;
  temporary_password_expired?: boolean;
  mfa_enabled?: boolean;
  locked: boolean;
  assessments: number;
  open_findings: number;
}

export interface TeamMembership {
  assessment_id: string;
  assessment_name: string;
  client_name: string | null;
  status: AssessmentStatus;
  role: MemberRole;
  can_manage: boolean;
}

export interface TeamUserDetail extends TeamUser {
  password_changed_at: string | null;
  active_sessions: number;
  memberships: TeamMembership[];
  overdue_findings: number;
  permissions: { edit: boolean; deactivate: boolean; reset_password: boolean; sign_out: boolean; assign: boolean; reset_mfa?: boolean };
}

export interface CreatedUser extends TeamUser {
  temporary_password: string | null;
}

export interface AssignableAssessment {
  id: string;
  name: string;
  client_name: string | null;
  status: AssessmentStatus;
}

export interface FindingComment {
  id: string;
  author: { id: string; name: string } | null;
  body: string;
  masked: boolean;
  created_at: string;
  edited_at: string | null;
  can_edit: boolean;
  can_delete: boolean;
}

export interface CommentPage extends Page<FindingComment> {
  can_comment: boolean;
}

export interface MentionCandidate {
  id: string;
  name: string;
  role: string;
}

export interface OwnerLoad {
  owner_id: string | null;
  name: string;
  open: number;
  overdue: number;
}

export interface RemediationSummary {
  by_status: Record<FindingStatus, number>;
  open: number;
  overdue: number;
  due_soon: number;
  without_due_date: number;
  unassigned: number;
  owners: OwnerLoad[];
  overdue_items: {
    id: string;
    finding_ref: string;
    title: string;
    severity: Severity;
    status: FindingStatus;
    owner: string | null;
    due: string;
    days_overdue: number;
  }[];
  today: string;
}

export type NotificationKind = "finding_assigned" | "comment" | "mention" | "assessment_assigned" | "report_review" | "report_approved";

export interface AppNotification {
  id: string;
  kind: NotificationKind;
  title: string;
  entity_type: string;
  entity_id: string | null;
  assessment_id: string | null;
  assessment_name: string | null;
  actor: string | null;
  created_at: string;
  read: boolean;
}

export interface NotificationPage extends Page<AppNotification> {
  unread: number;
}

export interface AuditEntry {
  id: string;
  created_at: string;
  actor: { id: string; name: string; email: string } | null;
  action: string;
  entity_type: string;
  entity_id: string | null;
  assessment_id: string | null;
  assessment_name: string | null;
  summary: string;
  details: Record<string, unknown>;
  ip_address: string | null;
}

export interface AuditFilters {
  q?: string;
  action?: string;
  entity_type?: string;
  actor_id?: string;
  system_only?: boolean;
  assessment_id?: string;
  date_from?: string;
  date_to?: string;
}

export interface AuditFacets {
  actions: { value: string; count: number }[];
  entity_types: { value: string; count: number }[];
}

export interface IntegrationFormat {
  importer: ImporterKind;
  label: string;
  extensions: string[];
  steps: string[];
  notes: string[];
}

export interface Integration {
  key: string;
  name: string;
  vendor: string;
  summary: string;
  mode: "file_import" | "api";
  /** Always false today: VULNEX never connects to a tool. */
  live: false;
  enabled: boolean;
  formats: IntegrationFormat[];
  stats: { imports: number; failed: number; last_import_at: string | null; findings_created: number };
}

export interface IntegrationList {
  items: Integration[];
  can_manage: boolean;
  workspace_id: string;
}
