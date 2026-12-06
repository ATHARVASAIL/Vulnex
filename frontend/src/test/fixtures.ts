import type { AssessmentDetail, AssessmentOption, Dashboard, Me, Workspace } from "../api/types";

export const REAL: Workspace = { id: "ws-real", name: "Acme Security", slug: "acme", is_demo: false, assessment_count: 2 };
export const DEMO: Workspace = { id: "ws-demo", name: "Demo Workspace (sample data)", slug: "demo", is_demo: true, assessment_count: 3 };

export const OPTIONS: AssessmentOption[] = [
  { id: "a-1", name: "Portal Web VAPT", client_name: "Acme", application_name: "Portal", status: "in_progress" },
];

const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

export function dashboard(over: Partial<Dashboard> = {}, ws: Workspace = REAL): Dashboard {
  return {
    workspace: ws,
    filters: { assessment_id: null, severity: [], status: [], q: null, date_from: null, date_to: null, bucket: "week" },
    generated_at: new Date().toISOString(),
    totals: {
      assessments: 2,
      assets: 7,
      vulnerabilities: 23,
      active_vulnerabilities: 19,
      severity: { critical: 3, high: 8, medium: 6, low: 4, info: 2 },
    },
    cvss_distribution: {
      kind: "official_cvss",
      bins: Array.from({ length: 10 }, (_, i) => ({ label: `${i}–${i + 1}`, lower: i, upper: i + 1, count: i === 9 ? 3 : 1 })),
      without_score: 2,
    },
    contextual_risk: {
      kind: "contextual_risk",
      model_version: "vulnex-risk-1",
      by_band: { P1: 2, P2: 3, P3: 4, P4: 1 },
      not_calculated: 1,
      stale_model: 0,
      last_calculated_at: "2026-11-30T10:00:00Z",
    },
    trend: [{ period_start: "2026-11-23", ...zero, high: 2, total: 2 }],
    most_vulnerable_assets: [
      {
        asset_id: "as-1",
        name: "portal.acme.test",
        asset_type: "web_application",
        assessment_name: "Portal Web VAPT",
        severity: { ...zero, critical: 2, high: 1 },
        total: 3,
        weighted_score: 25,
      },
    ],
    top_applications: [{ application_name: "Portal", assessments: 1, total: 12, critical: 2, high: 4 }],
    top_categories: [{ category: "Injection", count: 5 }],
    status_breakdown: [
      { status: "open", count: 10 },
      { status: "confirmed", count: 9 },
      { status: "false_positive", count: 0 },
      { status: "accepted_risk", count: 1 },
      { status: "fixed", count: 3 },
      { status: "retest_required", count: 0 },
      { status: "closed", count: 0 },
    ],
    recent_activity: [
      {
        id: "l-1",
        created_at: new Date().toISOString(),
        action: "vulnerability.created",
        summary: "Logged VX-0001 “SQL injection”",
        actor_name: "Tess",
        assessment_id: "a-1",
        assessment_name: "Portal Web VAPT",
      },
    ],
    attack_paths: {
      total: 2,
      capped: false,
      by_status: { evidence_confirmed: 0, analyst_validated: 1, ai_suggested: 1, unverified: 0 },
      entry_points: 2,
      sensitive_resources: 1,
      examples: [
        {
          assessment_id: "a-1",
          assessment_name: "Portal Web VAPT",
          node_labels: ["Login", "Customer", "Docs API"],
          validation_status: "ai_suggested",
          hops: 2,
        },
      ],
    },
    ...over,
  };
}

export const ME: Me = {
  user: { id: "u-admin", email: "ada@acme.test", full_name: "Ada Admin", role: "administrator", is_active: true, last_login_at: null },
  organization: { id: "ws-real", name: "Acme Security", slug: "acme", is_demo: false },
  permissions: { create_assessment: true, manage_users: true, view_all_assessments: true, view_team: true, view_audit_log: true },
  session_expires_at: new Date(Date.now() + 3600_000).toISOString(),
};

export const ANALYST_ME: Me = {
  ...ME,
  user: { ...ME.user, id: "u-ana", full_name: "Ana Analyst", role: "security_analyst" },
  permissions: { create_assessment: false, manage_users: false, view_all_assessments: false, view_team: false, view_audit_log: false },
};

export const ALL_PERMS = {
  edit: true,
  delete: true,
  manage_members: true,
  manage_assets: true,
  delete_assets: true,
  write_findings: true,
  triage_findings: true,
  delete_findings: true,
  manage_evidence: true,
  reveal_evidence: true,
  write_reports: true,
};
export const NO_PERMS = Object.fromEntries(Object.keys(ALL_PERMS).map((k) => [k, false])) as typeof ALL_PERMS;

export function assessmentDetail(over: Partial<AssessmentDetail> = {}): AssessmentDetail {
  return {
    id: "a-1",
    organization_id: "ws-real",
    name: "Portal Web VAPT",
    client_name: "Acme Bank",
    application_name: "Customer Portal",
    assessment_type: "web_application",
    environment: "production",
    scope: "https://portal.acme.test",
    start_date: "2026-12-01",
    end_date: "2026-12-20",
    status: "in_progress",
    description: null,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    created_by_name: "Ada Admin",
    member_count: 1,
    asset_count: 2,
    vulnerability_count: 5,
    my_role: "lead",
    permissions: ALL_PERMS,
    members: [
      {
        user_id: "u-admin",
        full_name: "Ada Admin",
        email: "ada@acme.test",
        user_role: "administrator",
        role: "lead",
        is_active: true,
        added_at: new Date().toISOString(),
      },
    ],
    ...over,
  };
}

type Handler = (url: URL, init?: RequestInit) => { status?: number; body: unknown };

export interface Call {
  url: URL;
  method: string;
  body: unknown;
  headers: Record<string, string>;
}

/** Installs a fetch mock routed by "METHOD path-suffix" or "path-suffix".
 *  `/auth/me` answers as ME unless overridden. Returns requested URLs (and
 *  full call records on `.calls`). */
export function mockApi(routes: Record<string, Handler>) {
  const calls: URL[] & { records?: Call[] } = [];
  calls.records = [];
  const all: Record<string, Handler> = { "/auth/me": () => ({ body: ME }), ...routes };
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push(url);
    calls.records!.push({
      url,
      method,
      body: init?.body instanceof FormData ? init.body : init?.body ? JSON.parse(String(init.body)) : undefined,
      headers: (init?.headers ?? {}) as Record<string, string>,
    });
    const matches = (k: string) => {
      const [m, p] = k.includes(" ") ? k.split(" ", 2) : [undefined, k];
      return (!m || m === method) && (url.pathname === p || url.pathname.endsWith(p!));
    };
    const key = Object.keys(all).find((k) => k.includes(" ") && matches(k)) ?? Object.keys(all).find((k) => !k.includes(" ") && matches(k));
    if (!key) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body } = all[key]!(url, init);
    if (status === 204) return new Response(null, { status });
    return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
  return calls;
}
