import { apiDelete, apiDownload, apiGet, apiPatch, apiPost, apiPut, apiUpload, apiUrl } from "./client";
import type {
  FindingField,
  ReportAIOption,
  ReportArtifact,
  ReportCatalog,
  ReportDetail,
  ReportFindingOption,
  ReportFormat,
  ReportListParams,
  ReportPreview,
  ReportSettings,
  ReportStatus,
  ReportSummary,
  ReportType,
  SectionInput,
  SectionKey,
  EvidenceDetail,
  EvidenceLimits,
  EvidenceListParams,
  EvidencePatch,
  EvidenceSummary,
  RelationshipOption,
  RevealedText,
  ScannerRecord,
  EvidencePreview,
  EvidenceComment,
  AcceptancePage,
  AcceptanceState,
  FindingRisk,
  PathRiskPage,
  RecalcResult,
  RiskAcceptanceRecord,
  RiskBandCode,
  RiskContext,
  RiskRow,
  RiskSummary,
  ActivityItem,
  AssessmentOption,
  Dashboard,
  DashboardFilters,
  Workspace,
  AssessmentDetail,
  AssessmentInput,
  AssessmentListParams,
  Assessment,
  Me,
  Member,
  MemberRole,
  Page,
  SessionInfo,
  User,
  Asset,
  AssetDetail,
  AssetGraph,
  AssetInput,
  AssetListParams,
  AssetRelationshipType,
  FindingStatus,
  VulnerabilityDetail,
  VulnerabilityInput,
  VulnerabilityListParams,
  VulnerabilityPage,
  ImportDetail,
  Importer,
  ImporterKind,
  ImportSummary,
  UndoResult,
  CorrelationBy,
  CorrelationPage,
  Dismissal,
  DismissalPage,
  RelatedFindings,
  SuggestionPage,
  AttackGraph,
  AttackPathPage,
  BuildResult,
  EvidenceOption,
  GraphNode,
  GraphNodeInput,
  GraphRelationshipInput,
  NodeDetail,
  RelationshipDetail,
  AIAnalysisDetail,
  AIAnalysisPage,
  AIAnalysisRequest,
  AIAnalysisType,
  AIStatus,
  AssignableAssessment,
  AuditEntry,
  AuditFacets,
  AuditFilters,
  CommentPage,
  CreatedUser,
  FindingComment,
  Integration,
  IntegrationList,
  MentionCandidate,
  NotificationPage,
  RemediationSummary,
  TeamUser,
  TeamUserDetail,
  UserRole,
  MfaChallenge,
  MfaSetup,
  MfaStatus,
  WorkspaceSecurity,
} from "./types";

export const getWorkspaces = (signal?: AbortSignal) => apiGet<Workspace[]>("/workspaces", {}, signal);

export const getAssessmentOptions = (workspaceId: string, signal?: AbortSignal) =>
  apiGet<AssessmentOption[]>(`/workspaces/${encodeURIComponent(workspaceId)}/assessments`, {}, signal);

export const getDashboard = (workspaceId: string, filters: DashboardFilters, signal?: AbortSignal) =>
  apiGet<Dashboard>(
    `/workspaces/${encodeURIComponent(workspaceId)}/dashboard`,
    {
      assessment_id: filters.assessment_id,
      severity: filters.severity,
      status: filters.status,
      q: filters.q,
      date_from: filters.date_from,
      date_to: filters.date_to,
      bucket: filters.bucket,
    },
    signal,
  );

// ---------------------------------------------------------------- Phase 2

export const auth = {
  me: (signal?: AbortSignal) => apiGet<Me>("/auth/me", {}, signal),
  login: (email: string, password: string) => apiPost<Me | MfaChallenge>("/auth/login", { email, password }),
  loginMfa: (challenge: string, code: string) => apiPost<Me>("/auth/login/mfa", { challenge, code }),
  mfa: {
    status: (signal?: AbortSignal) => apiGet<MfaStatus>("/auth/mfa", {}, signal),
    setup: (password: string) => apiPost<MfaSetup>("/auth/mfa/setup", { password }),
    enable: (code: string) => apiPost<{ recovery_codes: string[] }>("/auth/mfa/enable", { code }),
    disable: (password: string, code: string) => apiPost<void>("/auth/mfa/disable", { password, code }),
    recoveryCodes: (password: string, code: string) =>
      apiPost<{ recovery_codes: string[] }>("/auth/mfa/recovery-codes", { password, code }),
  },
  logout: () => apiPost<void>("/auth/logout"),
  changePassword: (current_password: string, new_password: string) =>
    apiPost<void>("/auth/change-password", { current_password, new_password }),
  sessions: (signal?: AbortSignal) => apiGet<SessionInfo[]>("/auth/sessions", {}, signal),
  revokeOthers: () => apiPost<void>("/auth/sessions/revoke-others"),
};

const A = (id: string) => `/assessments/${encodeURIComponent(id)}`;

export const assessments = {
  list: (p: AssessmentListParams, signal?: AbortSignal) => apiGet<Page<Assessment>>("/assessments", { ...p }, signal),
  get: (id: string, signal?: AbortSignal) => apiGet<AssessmentDetail>(A(id), {}, signal),
  create: (body: AssessmentInput) => apiPost<AssessmentDetail>("/assessments", body),
  update: (id: string, body: Partial<AssessmentInput>) => apiPatch<AssessmentDetail>(A(id), body),
  remove: (id: string) => apiDelete<void>(A(id)),
  addMember: (id: string, user_id: string, role: MemberRole) => apiPost<Member[]>(`${A(id)}/members`, { user_id, role }),
  updateMember: (id: string, userId: string, role: MemberRole) =>
    apiPatch<Member[]>(`${A(id)}/members/${encodeURIComponent(userId)}`, { role }),
  removeMember: (id: string, userId: string) => apiDelete<Member[]>(`${A(id)}/members/${encodeURIComponent(userId)}`),
  activity: (id: string, page: number, signal?: AbortSignal) =>
    apiGet<Page<ActivityItem>>(`${A(id)}/activity`, { page, page_size: 20 }, signal),
};

export const users = {
  list: (signal?: AbortSignal) => apiGet<User[]>("/users", {}, signal),
};

// ---------------------------------------------------------------- Phase 3
const AS = (id: string) => `/assets/${encodeURIComponent(id)}`;
const VU = (id: string) => `/vulnerabilities/${encodeURIComponent(id)}`;

export const assets = {
  list: (p: AssetListParams, signal?: AbortSignal) => apiGet<Page<Asset>>("/assets", { ...p }, signal),
  get: (id: string, signal?: AbortSignal) => apiGet<AssetDetail>(AS(id), {}, signal),
  create: (assessment_id: string, body: AssetInput) => apiPost<AssetDetail>("/assets", { assessment_id, ...body }),
  update: (id: string, body: Partial<AssetInput>) => apiPatch<AssetDetail>(AS(id), body),
  remove: (id: string, detach = false) => apiDelete<void>(`${AS(id)}${detach ? "?detach=true" : ""}`),
  relate: (source_asset_id: string, target_asset_id: string, relationship_type: AssetRelationshipType) =>
    apiPost<AssetDetail>("/asset-relationships", { source_asset_id, target_asset_id, relationship_type }),
  unrelate: (relationshipId: string) => apiDelete<void>(`/asset-relationships/${encodeURIComponent(relationshipId)}`),
  graph: (assessmentId: string, signal?: AbortSignal) =>
    apiGet<AssetGraph>(`/assessments/${encodeURIComponent(assessmentId)}/asset-graph`, {}, signal),
};

export const vulnerabilities = {
  list: (p: VulnerabilityListParams, signal?: AbortSignal) => apiGet<VulnerabilityPage>("/vulnerabilities", { ...p }, signal),
  get: (id: string, signal?: AbortSignal) => apiGet<VulnerabilityDetail>(VU(id), {}, signal),
  create: (assessment_id: string, body: VulnerabilityInput, status: "open" | "confirmed" = "open") =>
    apiPost<VulnerabilityDetail>("/vulnerabilities", { assessment_id, status, ...body }),
  update: (id: string, body: Partial<VulnerabilityInput>) => apiPatch<VulnerabilityDetail>(VU(id), body),
  setStatus: (id: string, status: FindingStatus, note?: string, expiresOn?: string) =>
    apiPost<VulnerabilityDetail>(`${VU(id)}/status`, {
      status,
      note: note || null,
      ...(expiresOn ? { expires_on: expiresOn } : {}),
    }),
  remove: (id: string) => apiDelete<void>(VU(id)),
  merge: (keepId: string, duplicate_ids: string[], note?: string) =>
    apiPost<VulnerabilityDetail>(`${VU(keepId)}/merge`, { duplicate_ids, note: note || null }),
  unmerge: (id: string, dismiss: boolean, note?: string) =>
    apiPost<VulnerabilityDetail>(`${VU(id)}/unmerge`, { dismiss, note: note || null }),
  related: (id: string, signal?: AbortSignal) => apiGet<RelatedFindings>(`${VU(id)}/related`, {}, signal),
};

const AN = (id: string) => `/assessments/${encodeURIComponent(id)}`;

export const dedup = {
  suggestions: (
    assessmentId: string,
    p: { page?: number; page_size?: number; min_score?: number; finding_id?: string },
    signal?: AbortSignal,
  ) => apiGet<SuggestionPage>(`${AN(assessmentId)}/duplicate-suggestions`, { ...p }, signal),
  dismissals: (assessmentId: string, p: { page?: number; page_size?: number }, signal?: AbortSignal) =>
    apiGet<DismissalPage>(`${AN(assessmentId)}/duplicate-dismissals`, { ...p }, signal),
  dismiss: (assessmentId: string, finding_ids: [string, string], note?: string) =>
    apiPost<Dismissal>(`${AN(assessmentId)}/duplicate-dismissals`, { finding_ids, note: note || null }),
  withdraw: (dismissalId: string) => apiDelete<void>(`/duplicate-dismissals/${encodeURIComponent(dismissalId)}`),
  correlations: (assessmentId: string, p: { by: CorrelationBy; page?: number; page_size?: number }, signal?: AbortSignal) =>
    apiGet<CorrelationPage>(`${AN(assessmentId)}/correlations`, { ...p }, signal),
};

export const imports = {
  importers: (signal?: AbortSignal) => apiGet<Importer[]>("/importers", {}, signal),
  templateUrl: apiUrl("/importers/csv/template"),
  list: (p: { workspace_id?: string; assessment_id?: string; page?: number; page_size?: number }, signal?: AbortSignal) =>
    apiGet<Page<ImportSummary>>("/imports", { ...p }, signal),
  get: (id: string, signal?: AbortSignal) => apiGet<ImportDetail>(`/imports/${encodeURIComponent(id)}`, {}, signal),
  upload: (assessment_id: string, importer: ImporterKind, file: File) => {
    const form = new FormData();
    form.append("assessment_id", assessment_id);
    form.append("importer", importer);
    form.append("file", file, file.name);
    return apiUpload<ImportDetail>("/imports", form);
  },
  undo: (id: string) => apiDelete<UndoResult>(`/imports/${encodeURIComponent(id)}`),
};

const GN = (id: string) => `/graph/nodes/${encodeURIComponent(id)}`;
const GR = (id: string) => `/graph/relationships/${encodeURIComponent(id)}`;

export const attackGraph = {
  get: (assessmentId: string, signal?: AbortSignal) => apiGet<AttackGraph>(`${AN(assessmentId)}/graph`, {}, signal),
  paths: (assessmentId: string, signal?: AbortSignal) => apiGet<AttackPathPage>(`${AN(assessmentId)}/attack-paths`, {}, signal),
  build: (assessmentId: string, restoreRemoved = false) =>
    apiPost<BuildResult>(`${AN(assessmentId)}/graph/build`, { restore_removed: restoreRemoved }),
  evidenceOptions: (
    assessmentId: string,
    p: { relationship_id?: string; q?: string; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => apiGet<Page<EvidenceOption>>(`${AN(assessmentId)}/graph/evidence`, { ...p }, signal),
  createNode: (assessmentId: string, body: GraphNodeInput) => apiPost<GraphNode>(`${AN(assessmentId)}/graph/nodes`, body),
  node: (id: string, signal?: AbortSignal) => apiGet<NodeDetail>(GN(id), {}, signal),
  updateNode: (id: string, body: Partial<GraphNodeInput>) => apiPatch<GraphNode>(GN(id), body),
  deleteNode: (id: string, cascade = false) => apiDelete<void>(`${GN(id)}${cascade ? "?cascade=true" : ""}`),
  createRelationship: (assessmentId: string, body: GraphRelationshipInput) =>
    apiPost<RelationshipDetail>(`${AN(assessmentId)}/graph/relationships`, body),
  relationship: (id: string, signal?: AbortSignal) => apiGet<RelationshipDetail>(GR(id), {}, signal),
  updateRelationship: (id: string, body: Partial<Pick<GraphRelationshipInput, "relationship_type" | "explanation" | "confidence">>) =>
    apiPatch<RelationshipDetail>(GR(id), body),
  deleteRelationship: (id: string) => apiDelete<void>(GR(id)),
  setValidation: (id: string, status: string, note?: string) =>
    apiPost<RelationshipDetail>(`${GR(id)}/validation`, { status, note: note || null }),
  linkEvidence: (id: string, evidenceIds: string[], note?: string) =>
    apiPost<RelationshipDetail>(`${GR(id)}/evidence`, { evidence_ids: evidenceIds, note: note || null }),
  unlinkEvidence: (id: string, evidenceId: string) => apiDelete<RelationshipDetail>(`${GR(id)}/evidence/${encodeURIComponent(evidenceId)}`),
};

const AI = (id: string) => `/ai/analyses/${encodeURIComponent(id)}`;

export const ai = {
  status: (signal?: AbortSignal) => apiGet<AIStatus>("/ai/status", {}, signal),
  list: (
    assessmentId: string,
    p: { analysis_type?: AIAnalysisType; finding_id?: string; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => apiGet<AIAnalysisPage>(`${AN(assessmentId)}/ai/analyses`, { ...p }, signal),
  get: (id: string, signal?: AbortSignal) => apiGet<AIAnalysisDetail>(AI(id), {}, signal),
  run: (assessmentId: string, body: AIAnalysisRequest) => apiPost<AIAnalysisDetail>(`${AN(assessmentId)}/ai/analyses`, body),
  addSuggestion: (id: string, index: number) => apiPost<RelationshipDetail>(`${AI(id)}/graph-suggestions`, { index }),
};

export const risk = {
  summary: (assessmentId: string, signal?: AbortSignal) => apiGet<RiskSummary>(`${AN(assessmentId)}/risk/summary`, {}, signal),
  findings: (
    assessmentId: string,
    p: { q?: string; band?: RiskBandCode; include_not_live?: boolean; sort?: "score" | "cvss" | "ref"; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => apiGet<Page<RiskRow>>(`${AN(assessmentId)}/risk/findings`, { ...p }, signal),
  paths: (assessmentId: string, signal?: AbortSignal) => apiGet<PathRiskPage>(`${AN(assessmentId)}/risk/paths`, {}, signal),
  recalculate: (assessmentId: string) => apiPost<RecalcResult>(`${AN(assessmentId)}/risk/recalculate`),
  acceptances: (assessmentId: string, p: { state?: AcceptanceState; page?: number; page_size?: number }, signal?: AbortSignal) =>
    apiGet<AcceptancePage>(`${AN(assessmentId)}/risk/acceptances`, { ...p }, signal),
  finding: (id: string, signal?: AbortSignal) => apiGet<FindingRisk>(`${VU(id)}/risk`, {}, signal),
  setContext: (id: string, body: RiskContext) => apiPut<FindingRisk>(`${VU(id)}/risk/context`, body),
  history: (id: string, signal?: AbortSignal) =>
    apiGet<{ items: RiskAcceptanceRecord[]; total: number }>(`${VU(id)}/risk/acceptances`, {}, signal),
  renew: (id: string, justification: string, expiresOn?: string) =>
    apiPost<FindingRisk>(`${VU(id)}/risk/acceptance/renew`, {
      justification,
      ...(expiresOn ? { expires_on: expiresOn } : {}),
    }),
};

const EV = (id: string) => `/evidence/${encodeURIComponent(id)}`;
const SRC = (id: string) => `/vulnerability-sources/${encodeURIComponent(id)}`;
const versionQuery = (version?: number) => (version ? `?version=${version}` : "");

/** Evidence Library (Phase 9). Uploads are multipart; everything else JSON. */
export const evidence = {
  limits: (assessmentId: string, signal?: AbortSignal) =>
    apiGet<EvidenceLimits>("/evidence/limits", { assessment_id: assessmentId }, signal),
  list: (assessmentId: string, p: EvidenceListParams, signal?: AbortSignal) =>
    apiGet<Page<EvidenceSummary>>(`${AN(assessmentId)}/evidence`, { ...p }, signal),
  create: (form: FormData) => apiUpload<EvidenceDetail>("/evidence", form),
  get: (id: string, signal?: AbortSignal) => apiGet<EvidenceDetail>(EV(id), {}, signal),
  update: (id: string, body: EvidencePatch) => apiPatch<EvidenceDetail>(EV(id), body),
  replaceContent: (id: string, form: FormData) => apiUpload<EvidenceDetail>(`${EV(id)}/content`, form),
  remove: (id: string) => apiDelete<void>(EV(id)),
  preview: (id: string, version?: number, signal?: AbortSignal) => apiGet<EvidencePreview>(`${EV(id)}/preview`, { version }, signal),
  reveal: (id: string, version?: number) => apiPost<RevealedText>(`${EV(id)}/reveal`, version ? { version } : {}),
  /** Masked text as a download. */
  textUrl: (id: string, version?: number) => apiUrl(`${EV(id)}/text${versionQuery(version)}`),
  /** The stored file. Inline is honoured for images only; everything else downloads. */
  fileUrl: (id: string, version?: number, inline = false) => apiUrl(`${EV(id)}/file${buildFileQuery(version, inline)}`),
  addComment: (id: string, body: string) => apiPost<EvidenceComment>(`${EV(id)}/comments`, { body }),
  deleteComment: (commentId: string) => apiDelete<void>(`/evidence-comments/${encodeURIComponent(commentId)}`),
  relationshipOptions: (
    assessmentId: string,
    p: { q?: string; evidence_id?: string; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => apiGet<Page<RelationshipOption>>(`${AN(assessmentId)}/graph/relationship-options`, { ...p }, signal),
  sourceRecord: (sourceId: string, signal?: AbortSignal) => apiGet<ScannerRecord>(`${SRC(sourceId)}/record`, {}, signal),
  revealSourceRecord: (sourceId: string) => apiPost<{ text: string }>(`${SRC(sourceId)}/reveal`),
};

function buildFileQuery(version: number | undefined, inline: boolean): string {
  const sp = new URLSearchParams();
  if (version) sp.set("version", String(version));
  if (inline) sp.set("inline", "true");
  const q = sp.toString();
  return q ? `?${q}` : "";
}

const RP = (id: string) => `/reports/${encodeURIComponent(id)}`;

/** ReportForge (Phase 10). Every change sends the version it was based on. */
export const reports = {
  catalog: (signal?: AbortSignal) => apiGet<ReportCatalog>("/reportforge/catalog", {}, signal),
  list: (assessmentId: string, p: ReportListParams, signal?: AbortSignal) =>
    apiGet<Page<ReportSummary>>(`/assessments/${encodeURIComponent(assessmentId)}/reports`, { ...p }, signal),
  create: (body: { assessment_id: string; report_type: ReportType; title?: string | null; select_findings?: boolean }) =>
    apiPost<ReportDetail>("/reports", body),
  get: (id: string, signal?: AbortSignal) => apiGet<ReportDetail>(RP(id), {}, signal),
  update: (id: string, body: { base_version: number; title?: string; settings?: ReportSettings; sections?: SectionInput[] }) =>
    apiPatch<ReportDetail>(RP(id), body),
  setStatus: (id: string, body: { base_version: number; status: ReportStatus; note?: string }) =>
    apiPost<ReportDetail>(`${RP(id)}/status`, body),
  remove: (id: string) => apiDelete<void>(RP(id)),
  changeFindings: (id: string, body: { base_version: number; add?: string[]; remove?: string[]; order?: string[] }) =>
    apiPost<ReportDetail>(`${RP(id)}/findings`, body),
  findingOptions: (id: string, p: { q?: string; page?: number; page_size?: number }, signal?: AbortSignal) =>
    apiGet<Page<ReportFindingOption>>(`${RP(id)}/finding-options`, { ...p }, signal),
  setOverride: (
    id: string,
    findingId: string,
    field: FindingField,
    body: { base_version: number; text?: string | null; reviewed?: boolean | null },
  ) => apiPut<ReportDetail>(`${RP(id)}/findings/${encodeURIComponent(findingId)}/overrides/${field}`, body),
  changeEvidence: (id: string, findingId: string, body: { base_version: number; add?: string[]; remove?: string[] }) =>
    apiPost<ReportDetail>(`${RP(id)}/findings/${encodeURIComponent(findingId)}/evidence`, body),
  aiOptions: (id: string, p: { section?: SectionKey; finding_id?: string; field?: FindingField }, signal?: AbortSignal) =>
    apiGet<ReportAIOption[]>(`${RP(id)}/ai-options`, { ...p }, signal),
  aiDraft: (
    id: string,
    body: { base_version: number; analysis_id: string; section?: SectionKey; finding_id?: string; field?: FindingField },
  ) => apiPost<ReportDetail>(`${RP(id)}/ai-draft`, body),
  preview: (id: string, signal?: AbortSignal) => apiGet<ReportPreview>(`${RP(id)}/preview`, {}, signal),
  render: (id: string, format: ReportFormat) => apiDownload(`${RP(id)}/render`, { format }),
  artifacts: (id: string, signal?: AbortSignal) => apiGet<ReportArtifact[]>(`${RP(id)}/artifacts`, {}, signal),
  issue: (id: string, format: ReportFormat) => apiPost<ReportArtifact>(`${RP(id)}/artifacts`, { format }),
  download: (artifactId: string) => apiDownload(`/report-artifacts/${encodeURIComponent(artifactId)}/download`),
  removeArtifact: (artifactId: string) => apiDelete<void>(`/report-artifacts/${encodeURIComponent(artifactId)}`),
};

// ---------------------------------------------------------------- Phase 11
const TU = (id: string) => `/team/users/${encodeURIComponent(id)}`;

export const team = {
  list: (
    p: { q?: string; role?: UserRole; status?: "active" | "inactive" | "all"; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => apiGet<Page<TeamUser>>("/team/users", { ...p }, signal),
  get: (id: string, signal?: AbortSignal) => apiGet<TeamUserDetail>(TU(id), {}, signal),
  create: (body: { email: string; full_name: string; role: UserRole; password?: string }) => apiPost<CreatedUser>("/users", body),
  update: (id: string, body: { full_name?: string; role?: UserRole; is_active?: boolean }) =>
    apiPatch<User>(`/users/${encodeURIComponent(id)}`, body),
  resetPassword: (id: string) => apiPost<{ temporary_password: string; sessions_revoked: number }>(`${TU(id)}/reset-password`),
  signOut: (id: string) => apiPost<{ sessions_revoked: number }>(`${TU(id)}/sign-out`),
  assignable: (id: string, signal?: AbortSignal) => apiGet<AssignableAssessment[]>(`${TU(id)}/assignable-assessments`, {}, signal),
  resetMfa: (id: string) => apiPost<{ sessions_revoked: number }>(`${TU(id)}/reset-mfa`),
  security: (signal?: AbortSignal) => apiGet<WorkspaceSecurity>("/team/security", {}, signal),
  setSecurity: (require_mfa: boolean) => apiPatch<WorkspaceSecurity>("/team/security", { require_mfa }),
};

export const comments = {
  list: (findingId: string, page: number, signal?: AbortSignal) =>
    apiGet<CommentPage>(`${VU(findingId)}/comments`, { page, page_size: 50 }, signal),
  add: (findingId: string, body: string, notify: string[]) => apiPost<FindingComment>(`${VU(findingId)}/comments`, { body, notify }),
  edit: (id: string, body: string) => apiPatch<FindingComment>(`/finding-comments/${encodeURIComponent(id)}`, { body }),
  remove: (id: string) => apiDelete<void>(`/finding-comments/${encodeURIComponent(id)}`),
  candidates: (assessmentId: string, signal?: AbortSignal) =>
    apiGet<MentionCandidate[]>(`${AN(assessmentId)}/mention-candidates`, {}, signal),
};

export const remediation = {
  summary: (assessmentId: string, signal?: AbortSignal) => apiGet<RemediationSummary>(`${AN(assessmentId)}/remediation`, {}, signal),
  assign: (assessmentId: string, finding_ids: string[], owner_id: string | null) =>
    apiPost<{ updated: number; unchanged: number }>(`${AN(assessmentId)}/findings/assign`, { finding_ids, owner_id }),
};

export const notifications = {
  list: (p: { unread_only?: boolean; page?: number; page_size?: number }, signal?: AbortSignal) =>
    apiGet<NotificationPage>("/notifications", { ...p }, signal),
  unread: (signal?: AbortSignal) => apiGet<{ unread: number }>("/notifications/unread-count", {}, signal),
  markRead: (ids: string[]) => apiPost<{ marked: number; unread: number }>("/notifications/read", { ids }),
  markAll: () => apiPost<{ marked: number; unread: number }>("/notifications/read", { all: true }),
};

const auditQuery = (f: AuditFilters) => ({
  q: f.q,
  action: f.action,
  entity_type: f.entity_type,
  actor_id: f.actor_id,
  system_only: f.system_only || undefined,
  assessment_id: f.assessment_id,
  date_from: f.date_from,
  date_to: f.date_to,
});

export const auditLog = {
  list: (f: AuditFilters, page: number, signal?: AbortSignal) =>
    apiGet<Page<AuditEntry>>("/audit-logs", { ...auditQuery(f), page, page_size: 50 }, signal),
  facets: (signal?: AbortSignal) => apiGet<AuditFacets>("/audit-logs/facets", {}, signal),
  exportCsv: (f: AuditFilters) => apiDownload("/audit-logs/export", auditQuery(f)),
};

export const integrations = {
  list: (workspaceId: string, signal?: AbortSignal) => apiGet<IntegrationList>("/integrations", { workspace_id: workspaceId }, signal),
  setEnabled: (key: string, enabled: boolean) => apiPatch<Integration>(`/integrations/${encodeURIComponent(key)}`, { enabled }),
};
