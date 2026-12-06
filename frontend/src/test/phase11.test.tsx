import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type {
  AppNotification,
  AuditEntry,
  CommentPage,
  Integration,
  RemediationSummary,
  TeamUser,
  TeamUserDetail,
  VulnerabilityDetail,
  VulnerabilitySummary,
} from "../api/types";
import { App } from "../app/App";
import { Dialog } from "../components/ui/form";
import { BUILT_PHASE } from "../app/modules";
import { ANALYST_ME, ME, OPTIONS, REAL, assessmentDetail, dashboard, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();
const page = <T,>(items: T[], extra: object = {}) => ({ items, total: items.length, page: 1, page_size: 25, ...extra });
const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /workspaces/ws-real/assessments": () => ({ body: OPTIONS }),
  "GET /notifications/unread-count": () => ({ body: { unread: 0 } }),
  "GET /assessments": () => ({ body: page([assessmentDetail()]) }),
};

function teamUser(over: Partial<TeamUser> = {}): TeamUser {
  return {
    id: "u-tom",
    email: "tom@acme.test",
    full_name: "Tom Tester",
    role: "security_analyst",
    is_active: true,
    last_login_at: now,
    created_at: now,
    must_change_password: false,
    locked: false,
    assessments: 1,
    open_findings: 2,
    ...over,
  };
}

function userDetail(over: Partial<TeamUserDetail> = {}): TeamUserDetail {
  return {
    ...teamUser(),
    password_changed_at: now,
    active_sessions: 2,
    memberships: [
      {
        assessment_id: "a-1",
        assessment_name: "Portal Web VAPT",
        client_name: "Acme Bank",
        status: "in_progress",
        role: "tester",
        can_manage: true,
      },
    ],
    overdue_findings: 1,
    permissions: { edit: true, deactivate: true, reset_password: true, sign_out: true, assign: true },
    ...over,
  };
}

function vuln(over: Partial<VulnerabilityDetail> = {}): VulnerabilityDetail {
  return {
    id: "v-1",
    assessment_id: "a-1",
    assessment_name: "Portal Web VAPT",
    finding_ref: "VX-0001",
    title: "IDOR on orders",
    category: null,
    severity: "high",
    cvss_score: 8.1,
    cvss_version: "3.1",
    status: "open",
    asset: null,
    endpoint: "/api/orders/{id}",
    http_method: "GET",
    owner: { id: "u-tom", name: "Tom Tester" },
    source: "manual",
    first_seen_at: now,
    updated_at: now,
    is_duplicate: false,
    duplicate_of: null,
    merged_duplicates: 0,
    remediation_due_date: "2026-11-01",
    overdue: true,
    parameter: null,
    cvss_vector: null,
    cwe: "CWE-639",
    owasp_category: null,
    description: "Any order can be read.",
    reproduction_steps: null,
    business_impact: null,
    remediation: null,
    references: [],
    contextual_risk_score: null,
    severity_matches_cvss: true,
    fingerprint: "x",
    duplicate_marked_at: null,
    duplicate_marked_by: null,
    duplicates: [],
    created_at: now,
    last_seen_at: now,
    permissions: { edit: true, triage: true, delete: true, add_evidence: true, reveal_evidence: true, comment: true },
    allowed_transitions: ["confirmed"],
    notes_required_for: ["accepted_risk", "false_positive"],
    risk_acceptance: null,
    source_count: 0,
    evidence_count: 0,
    sources: [],
    evidence: [],
    history: [],
    ...over,
  } as unknown as VulnerabilityDetail;
}

const findingRoutes = {
  ...base,
  "GET /vulnerabilities/v-1/related": () => ({
    body: { possible_duplicates: [], same_endpoint: [], same_endpoint_total: 0, same_weakness: [], same_weakness_total: 0 },
  }),
  "GET /ai/status": () => ({ body: { configured: false, types: [] } }),
  "GET /assessments/a-1/ai/analyses": () => ({ body: { items: [], total: 0, page: 1, page_size: 5 } }),
  "GET /vulnerabilities/v-1/risk": () => ({ status: 404, body: { error: { code: "not_found", message: "n/a" } } }),
};

describe("Phase 11 — collaboration, integrations and audit", () => {
  it("is the built phase, with Team Management and Integrations no longer placeholders", async () => {
    expect(BUILT_PHASE).toBeGreaterThanOrEqual(11);
    mockApi({ ...base, "GET /team/users": () => ({ body: page([teamUser()]) }) });
    renderAt("/team");
    expect(await screen.findByRole("heading", { name: "Team Management" })).toBeInTheDocument();
    expect(screen.queryByText(/Arrives in Phase/)).not.toBeInTheDocument();
  });

  it("asks for a new password before anything else when the password is temporary", async () => {
    let temporary = true;
    const calls = mockApi({
      "/auth/me": () => ({ body: { ...ME, must_change_password: temporary } }),
      "POST /auth/change-password": () => {
        temporary = false;
        return { status: 204, body: null };
      },
      ...base,
      "GET /workspaces/ws-real/dashboard": () => ({ body: dashboard() }),
    });
    renderAt("/");
    expect(await screen.findByRole("heading", { name: "Choose your own password" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    expect(calls.some((u) => u.pathname.endsWith("/workspaces"))).toBe(false); // nothing else is asked
    await userEvent.type(screen.getByLabelText("Temporary password"), "Abcde-Fghij-Kmnop-Qrstu");
    await userEvent.type(screen.getByLabelText("New password"), "my own long passphrase");
    await userEvent.type(screen.getByLabelText("Confirm new password"), "my own long passphrase");
    await userEvent.click(screen.getByRole("button", { name: /Update password/ }));
    expect(await screen.findByRole("heading", { name: "Security Overview" }, { timeout: 3000 })).toBeInTheDocument();
  });

  it("lists people and creates an account with a temporary password shown once", async () => {
    const calls = mockApi({
      ...base,
      "GET /team/users": () => ({ body: page([teamUser(), teamUser({ id: "u-ned", full_name: "Ned Old", is_active: false })]) }),
      "POST /api/v1/users": () => ({
        status: 201,
        body: { ...teamUser({ id: "u-new", full_name: "New Person" }), temporary_password: "Abcde-Fghij-Kmnop-Qrstu" },
      }),
      "GET /team/users/u-new": () => ({
        body: userDetail({ id: "u-new", full_name: "New Person", must_change_password: true, memberships: [] }),
      }),
      "GET /audit-logs": () => ({ body: page([]) }),
    });
    renderAt("/team");
    expect(await screen.findByRole("link", { name: "Tom Tester" })).toBeInTheDocument();
    expect(within(screen.getByRole("table")).getByText("Deactivated")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /New user/ }));
    const dialog = screen.getByRole("dialog", { name: "New user" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Create user" }));
    expect(within(dialog).getByText("Enter a valid e-mail address.")).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText(/E-mail/), "new@acme.test");
    await userEvent.type(within(dialog).getByLabelText(/Full name/), "New Person");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create user" }));
    const shown = await screen.findByRole("dialog", { name: "Temporary password" });
    expect(within(shown).getByLabelText("Temporary password")).toHaveTextContent("Abcde-Fghij-Kmnop-Qrstu");
    const post = calls.records!.find((r) => r.method === "POST" && r.url.pathname.endsWith("/users"))!;
    expect(post.body).toEqual({ email: "new@acme.test", full_name: "New Person", role: "security_analyst" }); // no password: the server generates it
    await userEvent.click(within(shown).getByRole("button", { name: "Done" }));
    expect(await screen.findByRole("heading", { name: "New Person" })).toBeInTheDocument();
    expect(screen.getByText("Temporary password")).toBeInTheDocument();
  });

  it("shows only their own work to people who don't manage the team", async () => {
    mockApi({
      ...base,
      "/auth/me": () => ({ body: ANALYST_ME }),
      "GET /vulnerabilities": () => ({
        body: { ...page([vuln() as unknown as VulnerabilitySummary]), facets: { status: {}, severity: {} } },
      }),
    });
    renderAt("/team");
    expect(await screen.findByRole("tab", { name: /My work/ })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /People/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /Audit log/ })).not.toBeInTheDocument();
    expect(await screen.findByText(/Overdue · 2026-11-01/)).toBeInTheDocument();
  });

  it("resets a password, assigns a person to an assessment and changes their role there", async () => {
    const calls = mockApi({
      ...base,
      "GET /team/users/u-tom": () => ({ body: userDetail() }),
      "GET /team/users/u-tom/assignable-assessments": () => ({
        body: [{ id: "a-2", name: "Mobile app", client_name: null, status: "planned" }],
      }),
      "POST /team/users/u-tom/reset-password": () => ({ body: { temporary_password: "Zzzzz-Yyyyy-Xxxxx-Wwwww", sessions_revoked: 2 } }),
      "POST /assessments/a-2/members": () => ({ body: [] }),
      "PATCH /assessments/a-1/members/u-tom": () => ({ body: [] }),
      "GET /audit-logs": () => ({ body: page([]) }),
    });
    renderAt("/team/users/u-tom");
    expect(await screen.findByRole("heading", { name: "Tom Tester" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Reset password/ }));
    await userEvent.click(
      within(screen.getByRole("dialog", { name: "Reset password" })).getByRole("button", { name: "Set a temporary password" }),
    );
    const shown = await screen.findByRole("dialog", { name: "Temporary password" });
    expect(within(shown).getByLabelText("Temporary password")).toHaveTextContent("Zzzzz-Yyyyy-Xxxxx-Wwwww");
    await userEvent.click(within(shown).getByRole("button", { name: "Done" }));
    expect(screen.getByRole("status")).toHaveTextContent("2 session(s) ended");

    await userEvent.click(screen.getByRole("button", { name: /Assign to assessment/ }));
    const assign = screen.getByRole("dialog", { name: /Assign Tom Tester/ });
    await userEvent.selectOptions(await within(assign).findByLabelText("Assessment"), "a-2");
    await userEvent.selectOptions(within(assign).getByLabelText("Role on the assessment"), "reviewer");
    await userEvent.click(within(assign).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(calls.records!.some((r) => r.method === "POST" && r.url.pathname.endsWith("/assessments/a-2/members"))).toBe(true),
    );
    expect(calls.records!.find((r) => r.url.pathname.endsWith("/assessments/a-2/members"))!.body).toEqual({
      user_id: "u-tom",
      role: "reviewer",
    });

    await userEvent.selectOptions(screen.getByLabelText("Role on Portal Web VAPT"), "lead");
    await waitFor(() => expect(calls.records!.some((r) => r.method === "PATCH")).toBe(true));
  });

  it("filters and exports the audit log", async () => {
    const entry: AuditEntry = {
      id: "l-1",
      created_at: "2026-12-05T10:00:00Z",
      actor: { id: "u-tom", name: "Tom Tester", email: "tom@acme.test" },
      action: "vulnerability.commented",
      entity_type: "vulnerability",
      entity_id: "v-1",
      assessment_id: "a-1",
      assessment_name: "Portal Web VAPT",
      summary: "<b>Commented</b> on VX-0001",
      details: { comment_id: "c-1" },
      ip_address: "10.0.0.5",
    };
    const calls = mockApi({
      ...base,
      "GET /audit-logs/facets": () => ({ body: { actions: [{ value: "vulnerability.commented", count: 1 }], entity_types: [] } }),
      "GET /audit-logs": () => ({ body: { ...page([entry]), page_size: 50 } }),
      "GET /team/users": () => ({ body: page([teamUser()]) }),
    });
    const created: Blob[] = [];
    URL.createObjectURL = vi.fn((b: Blob) => (created.push(b), "blob:x"));
    URL.revokeObjectURL = vi.fn();
    renderAt("/team?tab=audit");
    expect(await screen.findByText("<b>Commented</b> on VX-0001")).toBeInTheDocument(); // text, not markup
    await userEvent.click(screen.getByRole("button", { name: "Show details" }));
    expect(screen.getByText(/"comment_id": "c-1"/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Action"), "vulnerability.");
    await waitFor(() =>
      expect(calls.some((u) => u.pathname.endsWith("/audit-logs") && u.searchParams.get("action") === "vulnerability.")).toBe(true),
    );
    await userEvent.selectOptions(screen.getByLabelText("Person"), "system");
    await waitFor(() => expect(calls.some((u) => u.searchParams.get("system_only") === "true")).toBe(true));
    await userEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() =>
      expect(calls.some((u) => u.pathname.endsWith("/audit-logs/export") && u.searchParams.get("action") === "vulnerability.")).toBe(true),
    );
  });

  it("presents integrations as file imports and lets administrators turn one off", async () => {
    const burp: Integration = {
      key: "burp",
      name: "Burp Suite",
      vendor: "PortSwigger",
      summary: "Scanner issues.",
      mode: "file_import",
      live: false,
      enabled: true,
      formats: [
        { importer: "burp_xml", label: "Burp Suite XML", extensions: [".xml"], steps: ["Report selected issues as XML."], notes: [] },
      ],
      stats: { imports: 3, failed: 1, last_import_at: now, findings_created: 12 },
    };
    const calls = mockApi({
      ...base,
      "GET /integrations": () => ({ body: { items: [burp], can_manage: true, workspace_id: "ws-real" } }),
      "PATCH /integrations/burp": () => ({ body: { ...burp, enabled: false } }),
    });
    renderAt("/integrations");
    expect(await screen.findByText("Burp Suite")).toBeInTheDocument();
    expect(screen.getByText("File import")).toBeInTheDocument();
    expect(screen.getByText(/Live integrations: none/)).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /How to export/ }));
    expect(screen.getByText("Report selected issues as XML.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Import a file/ })).toHaveAttribute("href", "/vulnerabilities/import?importer=burp_xml");
    await userEvent.click(screen.getByRole("button", { name: /Turn off imports/ }));
    expect(await screen.findByText("Turned off")).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "PATCH")!.body).toEqual({ enabled: false });
    expect(screen.queryByRole("link", { name: /Import a file/ })).not.toBeInTheDocument();
  });

  it("hides the switch from people who can't change integrations", async () => {
    mockApi({
      ...base,
      "/auth/me": () => ({ body: ANALYST_ME }),
      "GET /integrations": () => ({
        body: {
          items: [
            {
              key: "csv",
              name: "CSV",
              vendor: "Any",
              summary: "x",
              mode: "file_import",
              live: false,
              enabled: true,
              formats: [],
              stats: { imports: 0, failed: 0, last_import_at: null, findings_created: 0 },
            },
          ],
          can_manage: false,
          workspace_id: "ws-real",
        },
      }),
    });
    renderAt("/integrations");
    expect(await screen.findByText("CSV")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Turn off imports/ })).not.toBeInTheDocument();
  });

  it("discusses a finding: comments, notifying someone, editing and deleting", async () => {
    let list: CommentPage = {
      items: [
        {
          id: "c-1",
          author: { id: "u-rae", name: "Rae Reviewer" },
          body: "Seen on staging too.",
          masked: false,
          created_at: now,
          edited_at: null,
          can_edit: false,
          can_delete: true,
        },
        {
          id: "c-2",
          author: { id: "u-admin", name: "Ada Admin" },
          body: "Let's fix the shared check.",
          masked: false,
          created_at: now,
          edited_at: null,
          can_edit: true,
          can_delete: true,
        },
      ],
      total: 2,
      page: 1,
      page_size: 50,
      can_comment: true,
    };
    const calls = mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: vuln() }),
      "GET /vulnerabilities/v-1/comments": () => ({ body: list }),
      "GET /assessments/a-1/mention-candidates": () => ({ body: [{ id: "u-rae", name: "Rae Reviewer", role: "reviewer" }] }),
      "POST /vulnerabilities/v-1/comments": () => {
        list = {
          ...list,
          items: [
            {
              id: "c-3",
              author: { id: "u-admin", name: "Ada Admin" },
              body: "Please retest.",
              masked: false,
              created_at: now,
              edited_at: null,
              can_edit: true,
              can_delete: true,
            },
            ...list.items,
          ],
          total: 3,
        };
        return { status: 201, body: list.items[0] };
      },
      "PATCH /finding-comments/c-2": () => ({ body: { ...list.items[1], body: "Edited." } }),
      "DELETE /finding-comments/c-1": () => ({ status: 204, body: null }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByText("Seen on staging too.")).toBeInTheDocument();
    expect(screen.getByText(/2026-11-01 — overdue/)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("New comment"), "Please retest.");
    await userEvent.click(screen.getByRole("button", { name: "Notify someone" }));
    await userEvent.click(await screen.findByRole("checkbox", { name: "Rae Reviewer" }));
    await userEvent.click(screen.getByRole("button", { name: "Comment" }));
    expect(await screen.findByText("Please retest.")).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "POST" && r.url.pathname.endsWith("/comments"))!.body).toEqual({
      body: "Please retest.",
      notify: ["u-rae"],
    });
    // Only one's own comments can be edited.
    expect(screen.getAllByRole("button", { name: "Edit comment" })).toHaveLength(2);
    await userEvent.click(screen.getAllByRole("button", { name: "Delete comment" })[2]!);
    expect(screen.getByText("Delete this comment?")).toBeInTheDocument();
    await userEvent.click(within(screen.getByText("Delete this comment?").parentElement!).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(calls.records!.some((r) => r.method === "DELETE")).toBe(true));
  });

  it("observers read comments without a composer and see that credentials were masked", async () => {
    mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({
        body: vuln({
          permissions: { edit: false, triage: false, delete: false, add_evidence: false, reveal_evidence: false, comment: false },
        }),
      }),
      "GET /vulnerabilities/v-1/comments": () => ({
        body: {
          items: [
            {
              id: "c-1",
              author: null,
              body: "Authorization: Bearer [redacted]",
              masked: true,
              created_at: now,
              edited_at: null,
              can_edit: false,
              can_delete: false,
            },
          ],
          total: 1,
          page: 1,
          page_size: 50,
          can_comment: false,
        },
      }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByText("Authorization: Bearer [redacted]")).toBeInTheDocument();
    expect(screen.getByText(/credentials masked/)).toBeInTheDocument();
    expect(screen.getByText("Former user")).toBeInTheDocument();
    expect(screen.queryByLabelText("New comment")).not.toBeInTheDocument();
  });

  it("assigns several findings at once and filters to one's own", async () => {
    const items = [vuln(), vuln({ id: "v-2", finding_ref: "VX-0002", title: "Stored XSS", overdue: false, remediation_due_date: null })];
    const calls = mockApi({
      ...base,
      "GET /assessments": () => ({ body: page([assessmentDetail()]) }),
      "GET /vulnerabilities": () => ({
        body: { ...page(items as unknown as VulnerabilitySummary[]), facets: { status: { open: 2 }, severity: { high: 2 } } },
      }),
      "GET /assessments/a-1/mention-candidates": () => ({
        body: [
          { id: "u-rae", name: "Rae Reviewer", role: "reviewer" },
          { id: "u-obs", name: "Oli Observer", role: "observer" },
        ],
      }),
      "POST /assessments/a-1/findings/assign": () => ({ body: { updated: 2, unchanged: 0 } }),
    });
    renderAt("/vulnerabilities?assessment=a-1");
    expect(await screen.findByText("Overdue · 2026-11-01")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("checkbox", { name: "Select all findings on this page" }));
    const bar = screen.getByRole("region", { name: "Bulk assignment" });
    expect(within(bar).getByText("2 selected")).toBeInTheDocument();
    const picker = within(bar).getByLabelText("Assign to");
    expect(within(picker).queryByText("Oli Observer")).not.toBeInTheDocument(); // observers can't own findings
    await userEvent.selectOptions(picker, "u-rae");
    await userEvent.click(within(bar).getByRole("button", { name: /Assign/ }));
    expect(await screen.findByText("2 finding(s) assigned.")).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ finding_ids: ["v-1", "v-2"], owner_id: "u-rae" });
    await userEvent.selectOptions(screen.getByLabelText("Owner"), "mine");
    await waitFor(() => expect(calls.some((u) => u.searchParams.get("assigned_to_me") === "true")).toBe(true));
    await userEvent.click(screen.getByRole("checkbox", { name: "Overdue" }));
    await waitFor(() => expect(calls.some((u) => u.searchParams.get("overdue") === "true")).toBe(true));
  });

  it("shows unread notifications and opens what they point to", async () => {
    const n: AppNotification = {
      id: "n-1",
      kind: "finding_assigned",
      title: "Lea Lead assigned VX-0001 “IDOR on orders” to you",
      entity_type: "vulnerability",
      entity_id: "v-1",
      assessment_id: "a-1",
      assessment_name: "Portal Web VAPT",
      actor: "Lea Lead",
      created_at: now,
      read: false,
    };
    const calls = mockApi({
      ...findingRoutes,
      "GET /notifications/unread-count": () => ({ body: { unread: 1 } }),
      "GET /notifications": () => ({ body: { ...page([n]), unread: 1 } }),
      "POST /notifications/read": () => ({ body: { marked: 1, unread: 0 } }),
      "GET /workspaces/ws-real/dashboard": () => ({ body: dashboard() }),
      "GET /vulnerabilities/v-1": () => ({ body: vuln() }),
      "GET /vulnerabilities/v-1/comments": () => ({ body: { items: [], total: 0, page: 1, page_size: 50, can_comment: true } }),
    });
    renderAt("/");
    const bell = await screen.findByRole("button", { name: "Notifications, 1 unread" });
    await userEvent.click(bell);
    const panel = screen.getByRole("dialog", { name: "Notifications" });
    await userEvent.click(await within(panel).findByText(/assigned VX-0001/));
    expect(await screen.findByRole("heading", { name: /IDOR on orders/ })).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "POST" && r.url.pathname.endsWith("/notifications/read"))!.body).toEqual({
      ids: ["n-1"],
    });
    expect(screen.getByRole("button", { name: "Notifications" })).toBeInTheDocument(); // badge cleared
  });

  it("shows an assessment's remediation progress", async () => {
    const summary: RemediationSummary = {
      by_status: { open: 3, confirmed: 1, fixed: 1, retest_required: 0, false_positive: 0, accepted_risk: 0, closed: 0 },
      open: 4,
      overdue: 2,
      due_soon: 1,
      without_due_date: 1,
      unassigned: 1,
      owners: [
        { owner_id: "u-tom", name: "Tom Tester", open: 3, overdue: 2 },
        { owner_id: null, name: "Unassigned", open: 1, overdue: 0 },
      ],
      overdue_items: [
        {
          id: "v-1",
          finding_ref: "VX-0001",
          title: "IDOR on orders",
          severity: "high",
          status: "open",
          owner: "Tom Tester",
          due: "2026-11-01",
          days_overdue: 34,
        },
      ],
      today: "2026-12-05",
    };
    mockApi({
      ...base,
      "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
      "GET /assessments/a-1/remediation": () => ({ body: summary }),
      "GET /assessments/a-1/activity": () => ({ body: page([]) }),
      "GET /vulnerabilities": () => ({ body: { ...page([]), facets: { status: {}, severity: {} } } }),
      "GET /imports": () => ({ body: page([]) }),
    });
    renderAt("/assessments/a-1");
    const card = (await screen.findByRole("heading", { name: "Remediation" })).closest("section") ?? document.body;
    expect(await within(card as HTMLElement).findByText("34 days late")).toBeInTheDocument();
    expect(within(card as HTMLElement).getByRole("link", { name: /Overdue/ })).toHaveAttribute(
      "href",
      "/vulnerabilities?assessment=a-1&overdue=1&sort=due",
    );
    expect(within(card as HTMLElement).getByRole("link", { name: "Tom Tester" })).toHaveAttribute(
      "href",
      "/vulnerabilities?assessment=a-1&owner=u-tom",
    );
  });

  it("marks importers that an administrator turned off", async () => {
    mockApi({
      ...base,
      "GET /importers": () => ({
        body: [
          {
            kind: "burp_xml",
            label: "Burp Suite XML",
            scanner: "burp",
            extensions: [".xml"],
            creates: "Findings",
            instructions: ["x"],
            mode: "file_import",
            max_bytes: 1000,
            enabled: false,
          },
          {
            kind: "nmap_xml",
            label: "Nmap XML",
            scanner: "nmap",
            extensions: [".xml"],
            creates: "Hosts",
            instructions: ["y"],
            mode: "file_import",
            max_bytes: 1000,
            enabled: true,
          },
        ],
      }),
      "GET /imports": () => ({ body: page([]) }),
    });
    renderAt("/vulnerabilities/import?importer=burp_xml");
    expect(await screen.findByRole("option", { name: "Burp Suite XML (turned off)" })).toBeDisabled();
    expect(await screen.findByText(/turned these imports off/)).toBeInTheDocument();
  });
});

describe("Dialogs", () => {
  it("render into <body>, outside the card that opened them (no stacking-context trap)", () => {
    const { container } = render(
      <section className="animate-fade-up">
        <Dialog open title="Add evidence" onClose={() => {}}>
          <button type="button">Save</button>
        </Dialog>
      </section>,
    );
    const dialog = screen.getByRole("dialog", { name: "Add evidence" });
    expect(container.contains(dialog)).toBe(false);
    expect(document.body.contains(dialog)).toBe(true);
    expect(dialog.contains(document.activeElement)).toBe(true);
  });
});

describe("Phase 11 review", () => {
  it("R2: flags a temporary password that expired unused", async () => {
    mockApi({
      ...base,
      "GET /team/users": () => ({
        body: page([
          teamUser({ must_change_password: true, temporary_password_expired: true }),
          teamUser({ id: "u-2", full_name: "Una Fresh", must_change_password: true }),
        ]),
      }),
    });
    renderAt("/team");
    expect(await screen.findByText("Temporary password expired — reset it")).toBeInTheDocument();
    expect(screen.getByText("Temporary password")).toBeInTheDocument(); // Una's is still valid
  });

  it("R4: a notice about several assigned findings opens those findings", async () => {
    const n: AppNotification = {
      id: "n-2",
      kind: "finding_assigned",
      title: "Lea Lead assigned 3 findings in Portal Web VAPT to you",
      entity_type: "assessment",
      entity_id: "a-1",
      assessment_id: "a-1",
      assessment_name: "Portal Web VAPT",
      actor: "Lea Lead",
      created_at: now,
      read: true,
    };
    const calls = mockApi({
      ...base,
      "GET /notifications/unread-count": () => ({ body: { unread: 0 } }),
      "GET /notifications": () => ({ body: { ...page([n]), unread: 0 } }),
      "GET /workspaces/ws-real/dashboard": () => ({ body: dashboard() }),
      "GET /vulnerabilities": () => ({
        body: { ...page([vuln()] as unknown as VulnerabilitySummary[]), facets: { status: { open: 1 }, severity: { high: 1 } } },
      }),
    });
    renderAt("/");
    await userEvent.click(await screen.findByRole("button", { name: "Notifications" }));
    await userEvent.click(await within(screen.getByRole("dialog", { name: "Notifications" })).findByText(/assigned 3 findings/));
    expect(await screen.findByText("IDOR on orders")).toBeInTheDocument();
    const listCall = calls.records!.find((r) => r.method === "GET" && r.url.pathname.endsWith("/vulnerabilities"))!;
    expect(listCall.url.searchParams.get("assessment_id")).toBe("a-1");
    expect(listCall.url.searchParams.get("assigned_to_me")).toBe("true");
  });

  it("R5: keeps a chosen person selected in the audit log even past the first 100 names", async () => {
    mockApi({
      ...base,
      "GET /audit-logs/facets": () => ({ body: { actions: [], entity_types: [] } }),
      "GET /audit-logs": () => ({ body: { ...page([]), page_size: 50 } }),
      "GET /team/users": () => ({ body: { ...page([teamUser()]), total: 140 } }),
    });
    renderAt("/team?tab=audit&actor=u-far");
    const person = await screen.findByRole("combobox", { name: "Person" });
    await waitFor(() => expect(person).toHaveValue("u-far"));
    expect(within(person).getByRole("option", { name: "Chosen person" })).toBeInTheDocument();
  });
});
