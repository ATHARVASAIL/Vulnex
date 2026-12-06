import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type { FindingRisk, RiskRow, RiskSummary, VulnerabilityDetail } from "../api/types";
import { App } from "../app/App";
import { BUILT_PHASE } from "../app/modules";
import { MODEL_FACTORS } from "../features/risk/riskLabels";
import { REAL, assessmentDetail, dashboard, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();

const FACTORS: FindingRisk["factors"] = [
  { key: "severity", label: "Technical severity", points: 39.2, max_points: 40, recorded: true, source: "official_cvss", detail: "Official CVSS 3.1 score 9.8" },
  { key: "criticality", label: "Asset criticality", points: 12, max_points: 12, recorded: true, source: "asset", detail: "The asset's business criticality is critical" },
  { key: "exposure", label: "Exposure", points: 10, max_points: 10, recorded: true, source: "asset", detail: "The asset is exposed to: internet" },
  { key: "exploitability", label: "Exploitability", points: 2, max_points: 12, recorded: true, source: "analyst", detail: "exploit maturity not recorded; 1 evidence item(s) attached" },
  { key: "authentication", label: "Authentication required", points: 6, max_points: 6, recorded: true, source: "cvss_vector", detail: "Login required: none (from the CVSS vector)" },
  { key: "sensitive_data", label: "Sensitive data", points: 0, max_points: 6, recorded: false, source: "none", detail: "Data sensitivity not recorded" },
  { key: "business_impact", label: "Business impact", points: 0, max_points: 8, recorded: false, source: "none", detail: "Business impact not recorded" },
  { key: "attack_path", label: "Potential attack path", points: 0, max_points: 6, recorded: false, source: "graph", detail: "Not on any potential attack path in the attack graph" },
];

function findingRisk(over: Partial<FindingRisk> = {}): FindingRisk {
  return {
    finding_id: "v-1",
    finding_ref: "VX-0001",
    title: "SQL injection in login",
    status: "open",
    live: true,
    score: 69.2,
    band: { code: "P2", label: "High" },
    factors: FACTORS,
    recorded: 5,
    total: 8,
    note: "Factors without a recorded input add 0, so this score is a floor, not an estimate.",
    model_version: "vulnex-risk-1",
    official: { score: 9.8, version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", severity: "critical", severity_matches_cvss: true },
    stored: { score: null, model_version: null, calculated_at: null, stale: true },
    context: { data_sensitivity: null, exploit_maturity: null, business_impact: null, authentication: null, note: null, updated_by: null, updated_at: null },
    acceptance: null,
    can_edit: true,
    ...over,
  };
}

function detail(over: Partial<VulnerabilityDetail> = {}): VulnerabilityDetail {
  return {
    id: "v-1",
    assessment_id: "a-1",
    assessment_name: "Portal Web VAPT",
    finding_ref: "VX-0001",
    title: "SQL injection in login",
    category: null,
    severity: "critical",
    cvss_score: 9.8,
    cvss_version: "3.1",
    status: "open",
    asset: null,
    endpoint: "/login",
    http_method: "POST",
    owner: null,
    source: "burp",
    first_seen_at: now,
    updated_at: now,
    is_duplicate: false,
    duplicate_of: null,
    merged_duplicates: 0,
    parameter: null,
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cwe: "CWE-89",
    owasp_category: null,
    description: "SQL injection.",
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
    permissions: { edit: true, triage: true, delete: true, add_evidence: true, reveal_evidence: true },
    allowed_transitions: ["confirmed", "accepted_risk"],
    notes_required_for: ["accepted_risk", "false_positive"],
    risk_acceptance: null,
    source_count: 0,
    evidence_count: 1,
    sources: [],
    evidence: [],
    history: [],
    ...over,
  } as unknown as VulnerabilityDetail;
}

const findingRoutes = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /vulnerabilities/v-1/related": () => ({
    body: { possible_duplicates: [], same_endpoint: [], same_endpoint_total: 0, same_weakness: [], same_weakness_total: 0 },
  }),
  "GET /ai/status": () => ({ body: { configured: false, types: [] } }),
  "GET /assessments/a-1/ai/analyses": () => ({ body: { items: [], total: 0, page: 1, page_size: 5 } }),
};

describe("Phase 8 — risk intelligence", () => {
  it("is the built phase and the model's maxima add up to 100", () => {
    expect(BUILT_PHASE).toBeGreaterThanOrEqual(8);
    expect(MODEL_FACTORS.reduce((n, [, max]) => n + max, 0)).toBe(100);
  });

  it("shows the official CVSS apart from the contextual score, with every factor", async () => {
    mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk() }),
    });
    renderAt("/vulnerabilities/v-1");
    const official = await screen.findByRole("region", { name: "Official CVSS" });
    expect(within(official).getByText("9.8")).toBeInTheDocument();
    expect(within(official).getByText(/VULNEX never changes it/)).toBeInTheDocument();
    const ctx = screen.getByRole("region", { name: "Contextual risk" });
    expect(within(ctx).getByTitle(/not CVSS/)).toHaveTextContent("69.2/100");
    expect(within(ctx).getByText("High")).toBeInTheDocument();
    expect(within(ctx).getByText(/5 of 8 factors/)).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Contributing factors" });
    expect(within(table).getAllByRole("row")).toHaveLength(1 + 8 + 1);
    expect(within(table).getByText("Data sensitivity not recorded")).toBeInTheDocument();
    expect(screen.getByText(/score is a floor/)).toBeInTheDocument();
    expect(screen.getByText(/No saved score yet/)).toBeInTheDocument();
  });

  it("review: an input that adds points but isn't fully recorded is shown, not greyed", async () => {
    const factors = FACTORS.map((f) =>
      f.key === "exploitability" ? { ...f, recorded: false, source: "evidence", detail: "Exploit maturity not recorded; 1 evidence item(s) attached" } : f,
    );
    mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: detail({ contextual_risk_score: 50 }) }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk({ factors }) }),
    });
    renderAt("/vulnerabilities/v-1");
    const table = await screen.findByRole("table", { name: "Contributing factors" });
    const row = within(table).getByText(/Exploit maturity not recorded/).closest("tr")!;
    expect(row).not.toHaveClass("text-ink-faint");
    expect(within(row).getByText("Evidence, status")).toBeInTheDocument();
    const empty = within(table).getByText("Data sensitivity not recorded").closest("tr")!;
    expect(empty).toHaveClass("text-ink-faint");
    // The saved score appears once, on the Risk card, not as a separate fact.
    expect(screen.queryByText(/Contextual risk \(saved\)/)).not.toBeInTheDocument();
  });

  it("records risk context with a PUT and shows the new score", async () => {
    const calls = mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk() }),
      "PUT /vulnerabilities/v-1/risk/context": () => ({
        body: findingRisk({ score: 80.2, band: { code: "P1", label: "Immediate" }, context: { ...findingRisk().context, data_sensitivity: "regulated", business_impact: "critical", updated_by: "Ada Admin", updated_at: now } }),
      }),
    });
    renderAt("/vulnerabilities/v-1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Risk context/ }));
    const dialog = screen.getByRole("dialog");
    await user.selectOptions(within(dialog).getByLabelText("Data at stake"), "regulated");
    await user.selectOptions(within(dialog).getByLabelText("Business impact"), "critical");
    await user.click(within(dialog).getByRole("button", { name: "Save risk context" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    const put = calls.records!.find((c) => c.method === "PUT");
    expect(put!.body).toEqual({ data_sensitivity: "regulated", exploit_maturity: null, business_impact: "critical", authentication: null, note: null });
    const ctx = screen.getByRole("region", { name: "Contextual risk" });
    expect(within(ctx).getByText("Immediate")).toBeInTheDocument();
    expect(screen.getByText(/recorded by Ada Admin/)).toBeInTheDocument();
  });

  it("observers see the score but no edit button", async () => {
    mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: detail({ permissions: { edit: false, triage: false, delete: false, add_evidence: false, reveal_evidence: false }, allowed_transitions: [] }) }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk({ can_edit: false }) }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByRole("region", { name: "Contextual risk" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Risk context/ })).not.toBeInTheDocument();
  });

  it("a finding that is not live says why it has no score", async () => {
    mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: detail({ status: "fixed" }) }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk({ live: false, score: null, band: null, factors: [], note: "Not scored: the finding is fixed." }) }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByText("Not scored: the finding is fixed.")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Contributing factors" })).not.toBeInTheDocument();
  });

  it("accepting a risk sends the chosen expiry date", async () => {
    const calls = mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk() }),
      "POST /vulnerabilities/v-1/status": () => ({
        body: detail({
          status: "accepted_risk",
          updated_at: new Date(Date.now() + 1000).toISOString(),
          risk_acceptance: { justification: "WAF rule in place.", accepted_by: "Ada Admin", accepted_at: now, expires_at: "2027-01-15T23:59:59Z", state: "active", days_left: 40 },
        }),
      }),
    });
    renderAt("/vulnerabilities/v-1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Accept risk" }));
    const dialog = screen.getByRole("dialog");
    await user.type(within(dialog).getByLabelText(/Justification/), "Compensating WAF rule in place.");
    const date = within(dialog).getByLabelText(/Accepted until/);
    await user.clear(date);
    await user.type(date, "2027-01-15");
    await user.click(within(dialog).getByRole("button", { name: "Accept risk" }));
    expect(await screen.findByText("Risk accepted")).toBeInTheDocument();
    const post = calls.records!.find((c) => c.method === "POST");
    expect(post!.body).toEqual({ status: "accepted_risk", note: "Compensating WAF rule in place.", expires_on: "2027-01-15" });
  });

  it("an expired acceptance is flagged and can be renewed with a new justification", async () => {
    const accepted = detail({
      status: "accepted_risk",
      allowed_transitions: ["open"],
      risk_acceptance: { justification: "Old reason.", accepted_by: "Ada Admin", accepted_at: now, expires_at: "2026-01-01T23:59:59Z", state: "expired", days_left: 0 },
    });
    let renewed = false;
    const calls = mockApi({
      ...findingRoutes,
      "GET /vulnerabilities/v-1": () => ({
        body: renewed
          ? { ...accepted, updated_at: new Date(Date.now() + 5000).toISOString(), risk_acceptance: { ...accepted.risk_acceptance!, justification: "Reviewed: still fine.", state: "active", expires_at: null } }
          : accepted,
      }),
      "GET /vulnerabilities/v-1/risk": () => ({ body: findingRisk({ status: "accepted_risk" }) }),
      "GET /vulnerabilities/v-1/risk/acceptances": () => ({
        body: {
          items: [
            { id: "ra-1", justification: "Old reason.", accepted_by: "Ada Admin", accepted_at: now, expires_at: "2026-01-01T23:59:59Z", state: "expired", days_left: 0, ended_at: null, ended_by: null, ended_reason: null },
          ],
          total: 1,
        },
      }),
      "POST /vulnerabilities/v-1/risk/acceptance/renew": () => {
        renewed = true;
        return { body: findingRisk({ status: "accepted_risk" }) };
      },
    });
    renderAt("/vulnerabilities/v-1");
    const user = userEvent.setup();
    expect(await screen.findByText("Expired — review")).toBeInTheDocument();
    expect(screen.getByText(/doesn't change the status by itself/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /History/ }));
    expect(await screen.findByRole("list", { name: "Acceptance history" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review / renew" }));
    const dialog = screen.getByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: "Renew acceptance" });
    expect(submit).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Justification/), "Reviewed: still fine.");
    await user.clear(within(dialog).getByLabelText(/Accepted until/));
    await user.click(submit);
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    const post = calls.records!.find((c) => c.method === "POST");
    expect(post!.body).toEqual({ justification: "Reviewed: still fine." });
    expect(await screen.findByText("Reviewed: still fine.")).toBeInTheDocument();
  });
});

describe("risk intelligence page", () => {
  const summary: RiskSummary = {
    model_version: "vulnex-risk-1",
    findings: 4,
    scored: 3,
    not_live: 1,
    by_band: { P1: 1, P2: 1, P3: 0, P4: 1 },
    distribution: Array.from({ length: 10 }, (_, i) => ({ label: `${i * 10}–${i < 9 ? i * 10 + 9 : 100}`, count: i === 9 ? 1 : i === 6 ? 1 : i === 1 ? 1 : 0 })),
    unrecorded: { severity: 0, criticality: 1, exposure: 1, exploitability: 2, authentication: 1, sensitive_data: 3, business_impact: 3, attack_path: 2 },
    stale: 2,
    last_calculated_at: null,
    acceptances: { active: 0, expiring: 1, expired: 1 },
    paths: { total: 1, P1: 0, P2: 1, P3: 0, P4: 0 },
    paths_capped: false,
    can_recalculate: true,
  };
  const row = (over: Partial<RiskRow>): RiskRow => ({
    finding_id: "v-1",
    finding_ref: "VX-0001",
    title: "SQL injection in login",
    status: "open",
    severity: "critical",
    asset: "portal.acme.test",
    official_cvss: 9.8,
    cvss_version: "3.1",
    score: 91.2,
    band: { code: "P1", label: "Immediate" },
    recorded: 7,
    stored_score: null,
    acceptance_state: null,
    ...over,
  });
  const routes = {
    "/workspaces": () => ({ body: [REAL] }),
    "GET /assessments": () => ({ body: { items: [assessmentDetail()], total: 1, page: 1, page_size: 100 } }),
    "GET /assessments/a-1/risk/summary": () => ({ body: summary }),
    "GET /assessments/a-1/risk/findings": (url: URL) => ({
      body: {
        items:
          url.searchParams.get("band") === "P4"
            ? [row({ finding_id: "v-3", finding_ref: "VX-0003", title: "Banner", severity: "low", official_cvss: 3.1, score: 20.4, band: { code: "P4", label: "Low" }, recorded: 2 })]
            : [
                row({}),
                row({ finding_id: "v-2", finding_ref: "VX-0002", title: "Reflected XSS", severity: "medium", official_cvss: 6.1, score: 60.4, band: { code: "P2", label: "High" }, acceptance_state: "expired", status: "accepted_risk" }),
              ],
        total: url.searchParams.get("band") === "P4" ? 1 : 2,
        page: 1,
        page_size: 25,
      },
    }),
    "GET /assessments/a-1/risk/paths": () => ({
      body: {
        items: [
          {
            relationship_ids: ["r1", "r2"],
            labels: ["Internet", "SQLi", "Customer DB"],
            status: "unverified",
            hops: 2,
            score: 54.7,
            band: { code: "P3", label: "Medium" },
            weight: 0.6,
            findings: [{ finding_id: "v-1", finding_ref: "VX-0001", title: "SQL injection in login", score: 91.2 }],
          },
        ],
        total: 1,
        capped: false,
        listed: 1,
      },
    }),
    "GET /assessments/a-1/risk/acceptances": () => ({
      body: {
        items: [
          { acceptance_id: "ra-1", finding_id: "v-2", finding_ref: "VX-0002", title: "Reflected XSS", severity: "medium", justification: "WAF rule.", accepted_by: "Ada Admin", accepted_at: now, expires_at: "2026-01-01T23:59:59Z", state: "expired", days_left: 0 },
        ],
        total: 1,
        page: 1,
        page_size: 25,
        counts: { active: 0, expiring: 1, expired: 1 },
      },
    }),
    "POST /assessments/a-1/risk/recalculate": () => ({ body: { model_version: "vulnex-risk-1", scored: 3, not_live: 1, changed: 2, calculated_at: now } }),
  };

  it("ranks findings with official CVSS and contextual score side by side", async () => {
    mockApi(routes);
    renderAt("/vulnerabilities/risk?assessment=a-1");
    const table = await screen.findByRole("table");
    expect(within(table).getByRole("columnheader", { name: "CVSS (official)" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Contextual risk" })).toBeInTheDocument();
    const rows = within(table).getAllByRole("row").slice(1);
    expect(within(rows[0]!).getByText("9.8 v3.1")).toBeInTheDocument();
    expect(within(rows[0]!).getByTitle(/not CVSS/)).toHaveTextContent("91.2/100");
    expect(within(rows[1]!).getByText("Expired — review")).toBeInTheDocument();
    expect(screen.getByText(/2 saved score\(s\) differ/)).toBeInTheDocument();
    // Missing inputs are listed with how many live findings lack them.
    const missing = screen.getByText(/Inputs not recorded/).parentElement!;
    expect(within(missing).getByText("Business impact").parentElement).toHaveTextContent("3 of 3");
    // Named after the missing input, not the factor (review fix).
    expect(within(missing).getByText("Exploit maturity").parentElement).toHaveTextContent("2 of 3");
    expect(within(missing).getByText("Place in the attack graph")).toBeInTheDocument();
  });

  it("filters by priority band from the summary tiles", async () => {
    const calls = mockApi(routes);
    renderAt("/vulnerabilities/risk?assessment=a-1");
    const user = userEvent.setup();
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: /P4 Low/ }));
    expect(await screen.findByText("Banner")).toBeInTheDocument();
    expect(calls.some((u) => u.pathname.endsWith("/risk/findings") && u.searchParams.get("band") === "P4")).toBe(true);
  });

  it("recalculates and reports what changed", async () => {
    const calls = mockApi(routes);
    renderAt("/vulnerabilities/risk?assessment=a-1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Recalculate and save/ }));
    expect(await screen.findByRole("status")).toHaveTextContent("Saved the contextual scores of 3 finding(s); 2 changed.");
    expect(calls.records!.some((c) => c.method === "POST" && c.url.pathname.endsWith("/risk/recalculate"))).toBe(true);
  });

  it("shows attack-path risk with its weight and never calls a path exploited", async () => {
    mockApi(routes);
    renderAt("/vulnerabilities/risk?assessment=a-1&tab=paths");
    expect(await screen.findByText("Internet → SQLi → Customer DB")).toBeInTheDocument();
    expect(screen.getByText(/weight × 0.6/)).toBeInTheDocument();
    expect(screen.getByText(/nothing here says an attack was carried out/)).toBeInTheDocument();
    expect(screen.queryByText(/exploited/i)).not.toBeInTheDocument();
  });

  it("lists acceptances, expired first, with state counts", async () => {
    mockApi(routes);
    renderAt("/vulnerabilities/risk?assessment=a-1&tab=acceptances");
    expect(await screen.findByText("WAF rule.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Expired — review 1/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Expires soon 1/ })).toBeInTheDocument();
  });

  it("review: unknown filter values in the URL fall back to the defaults", async () => {
    const calls = mockApi(routes);
    renderAt("/vulnerabilities/risk?assessment=a-1&sort=bogus&band=P9");
    expect(await screen.findByRole("table")).toBeInTheDocument();
    const req = calls.filter((u) => u.pathname.endsWith("/risk/findings")).at(-1)!;
    expect(req.searchParams.get("sort")).toBe("score");
    expect(req.searchParams.get("band")).toBeNull();
  });

  it("asks for an assessment first", async () => {
    mockApi(routes);
    renderAt("/vulnerabilities/risk");
    expect(await screen.findByText("Choose an assessment")).toBeInTheDocument();
  });
});

describe("dashboard", () => {
  it("shows saved contextual risk apart from the official CVSS chart", async () => {
    mockApi({
      "/workspaces": () => ({ body: [REAL] }),
      "/assessments": () => ({ body: [] }),
      "/dashboard": () => ({ body: dashboard() }),
    });
    renderAt("/");
    const box = await screen.findByLabelText("Contextual risk");
    expect(within(box).getByText(/VULNEX 0–100, saved scores/)).toBeInTheDocument();
    expect(within(box).getByText(/1 not saved yet/)).toBeInTheDocument();
    expect(within(box).getByRole("link", { name: "Risk intelligence" })).toHaveAttribute("href", "/vulnerabilities/risk");
    expect(screen.queryByText(/arrives in Phase 8/)).not.toBeInTheDocument();
  });
});
