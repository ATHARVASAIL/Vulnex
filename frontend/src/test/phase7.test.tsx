import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type { AIAnalysisDetail, AIStatus, AITypeInfo, VulnerabilityDetail, VulnerabilitySummary } from "../api/types";
import { App } from "../app/App";
import { BUILT_PHASE } from "../app/modules";
import { REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();

const TYPES: AITypeInfo[] = [
  { analysis_type: "explanation", label: "Vulnerability explanation", description: "What the finding is.", subject: "finding", min_findings: 1, max_findings: 1 },
  { analysis_type: "remediation", label: "Remediation recommendations", description: "Fixes.", subject: "findings", min_findings: 1, max_findings: 10 },
  { analysis_type: "correlation", label: "Vulnerability correlation", description: "Relations.", subject: "findings", min_findings: 2, max_findings: 25 },
  { analysis_type: "attack_path", label: "Attack path explanation", description: "Paths.", subject: "path", min_findings: 0, max_findings: 0 },
  { analysis_type: "executive_summary", label: "Executive summary", description: "Leadership.", subject: "assessment", min_findings: 0, max_findings: 0 },
];

function status(over: Partial<AIStatus> = {}): AIStatus {
  return {
    configured: true,
    provider: "anthropic",
    model: "claude-sonnet-5-5",
    max_output_tokens: 2000,
    daily_token_budget: 1_000_000,
    used_today: 4200,
    reuse_hours: 24,
    includes_evidence: true,
    cost_estimates: false,
    types: TYPES,
    ...over,
  };
}

function finding(over: Partial<VulnerabilitySummary> = {}): VulnerabilitySummary {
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
    ...over,
  };
}

function analysis(over: Partial<AIAnalysisDetail> = {}): AIAnalysisDetail {
  return {
    id: "ai-1",
    assessment_id: "a-1",
    analysis_type: "correlation",
    label: "Vulnerability correlation",
    status: "succeeded",
    subject_type: "findings",
    subject_label: "VX-0001, VX-0002",
    finding_refs: ["VX-0001", "VX-0002"],
    model: "claude-sonnet-5-5",
    input_tokens: 1200,
    output_tokens: 300,
    cost_estimate: null,
    created_by: "Tom Tester",
    created_at: now,
    prompt_version: "vulnex-ai-2",
    failure_reason: null,
    problems: [],
    masked: false,
    output: {
      summary: "Two findings on the portal share an unvalidated input path.",
      facts: [{ statement: "Burp reported SQL injection on /login.", finding_refs: ["VX-0001"], evidence_refs: ["EV-1"] }],
      hypotheses: [
        {
          statement: "Database access may reveal object ids.",
          reasoning: "SQLi exposes the tables the BOLA endpoint reads.",
          confidence: "low",
          finding_refs: ["VX-0001", "VX-0002"],
          evidence_refs: [],
        },
      ],
      missing_information: ["Database privileges of the application user."],
      recommendations: [],
      relationships: [
        {
          source_ref: "VX-0001",
          target_ref: "VX-0002",
          relationship_type: "leads_to",
          explanation: "SQLi may reveal ids that the BOLA endpoint accepts.",
          confidence: "low",
          evidence_refs: [],
        },
      ],
      priorities: [],
    },
    findings: {
      "VX-0001": { id: "v-1", finding_ref: "VX-0001", title: "SQL injection in login", severity: "critical", status: "open", exists: true },
      "VX-0002": { id: "v-2", finding_ref: "VX-0002", title: "BOLA", severity: "high", status: "open", exists: true },
    },
    evidence: { "EV-1": { id: "e-1", title: "Burp request 1", finding_ref: "VX-0001", exists: true } },
    suggestions: [{ index: 0, relationship_id: null, blocked: null }],
    permissions: { run: true, add_to_graph: true },
    reused: false,
    ...over,
  };
}

const list = (items: AIAnalysisDetail[], perms = { run: true, add_to_graph: true }) => ({
  body: { items, total: items.length, page: 1, page_size: 20, permissions: perms },
});

const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /assessments": () => ({ body: { items: [assessmentDetail()], total: 1, page: 1, page_size: 100 } }),
  "GET /ai/status": () => ({ body: status() }),
  "GET /assessments/a-1/ai/analyses": () => list([analysis()]),
  "GET /vulnerabilities": () => ({
    body: {
      items: [finding(), finding({ id: "v-2", finding_ref: "VX-0002", title: "BOLA", severity: "high" })],
      total: 2,
      page: 1,
      page_size: 50,
      facets: { status: {}, severity: {} },
    },
  }),
};

beforeEach(() => {
  window.localStorage.clear();
  document.cookie = "vulnex_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
});

describe("AI Security Analyst page", () => {
  it("is built in phase 7 and says when no AI provider is configured", async () => {
    expect(BUILT_PHASE).toBeGreaterThanOrEqual(7);
    mockApi({ ...base, "GET /ai/status": () => ({ body: status({ configured: false, model: null }) }) });
    renderAt("/ai-analyst?assessment=a-1");
    expect(await screen.findByText(/No AI provider is configured on this server/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run analysis/ })).not.toBeInTheDocument();
    // Stored analyses stay readable.
    expect(await screen.findByRole("link", { name: /Vulnerability correlation/ })).toHaveAttribute("href", "/ai-analyst/analyses/ai-1");
  });

  it("shows the model, today's usage and the history", async () => {
    mockApi(base);
    renderAt("/ai-analyst?assessment=a-1");
    expect(await screen.findByText(/Model claude-sonnet-5-5/)).toBeInTheDocument();
    expect(screen.getByText(/today 4,200 of 1,000,000 tokens/)).toBeInTheDocument();
    expect(await screen.findByText("VX-0001, VX-0002")).toBeInTheDocument();
    expect(screen.getByText(/1,200 in · 300 out/)).toBeInTheDocument();
  });

  it("runs an analysis on the chosen findings and opens it", async () => {
    const calls = mockApi({
      ...base,
      "POST /assessments/a-1/ai/analyses": () => ({ status: 201, body: analysis({ id: "ai-9", analysis_type: "remediation", label: "Remediation recommendations" }) }),
      "GET /ai/analyses/ai-9": () => ({ body: analysis({ id: "ai-9", analysis_type: "remediation", label: "Remediation recommendations" }) }),
    });
    renderAt("/ai-analyst?assessment=a-1");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Analysis"), "remediation");
    const options = await screen.findByRole("list", { name: "Findings" });
    await user.click(within(options).getByText("SQL injection in login"));
    await user.click(within(options).getByText("BOLA"));
    await user.click(screen.getByRole("button", { name: /Run analysis/ }));
    expect(await screen.findByRole("heading", { name: /Remediation recommendations/ })).toBeInTheDocument();
    const post = calls.records!.find((c) => c.method === "POST");
    expect(post!.body).toEqual({ analysis_type: "remediation", finding_ids: ["v-1", "v-2"], path_relationship_ids: [], force: false });
  });

  it("can show only the analyses that include one finding", async () => {
    const calls = mockApi(base);
    renderAt("/ai-analyst?assessment=a-1&finding=v-1");
    const user = userEvent.setup();
    expect(await screen.findByText("Only analyses that include one finding.")).toBeInTheDocument();
    const lists = () => calls.filter((u) => u.pathname.endsWith("/assessments/a-1/ai/analyses"));
    expect(lists().at(-1)!.searchParams.get("finding_id")).toBe("v-1");
    await user.click(screen.getByRole("button", { name: /Show all/ }));
    await waitFor(() => expect(lists().at(-1)!.searchParams.get("finding_id")).toBeNull());
  });

  it("checks the number of findings before sending", async () => {
    const calls = mockApi(base);
    renderAt("/ai-analyst?assessment=a-1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Run analysis/ }));
    expect(await screen.findByText("Choose 1 finding.")).toBeInTheDocument();
    expect(calls.records!.some((c) => c.method === "POST")).toBe(false);
  });

  it("shows the server's reason when an analysis can't run (budget, 429)", async () => {
    mockApi({
      ...base,
      "POST /assessments/a-1/ai/analyses": () => ({
        status: 429,
        body: { error: { code: "rate_limited", message: "The workspace's AI budget for today is used up." } },
      }),
    });
    renderAt("/ai-analyst?assessment=a-1");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Analysis"), "executive_summary");
    expect(screen.getByText(/Covers the whole assessment/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Run analysis/ }));
    expect(await screen.findByText("The workspace's AI budget for today is used up.")).toBeInTheDocument();
  });

  it("explains why an observer can't run analyses", async () => {
    mockApi({ ...base, "GET /assessments/a-1/ai/analyses": () => list([analysis()], { run: false, add_to_graph: false }) });
    renderAt("/ai-analyst?assessment=a-1");
    expect(await screen.findByText(/Leads, testers, reviewers and managers of an active assessment can run analyses/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run analysis/ })).not.toBeInTheDocument();
  });
});

describe("analysis detail", () => {
  it("separates facts from hypotheses and links citations", async () => {
    mockApi({ ...base, "GET /ai/analyses/ai-1": () => ({ body: analysis() }) });
    renderAt("/ai-analyst/analyses/ai-1");
    expect(await screen.findByText(/Nothing here states that an attack was carried out/)).toBeInTheDocument();
    const facts = screen.getByRole("heading", { name: "Facts (1)" }).closest("section")!;
    expect(within(facts).getByRole("link", { name: "VX-0001" })).toHaveAttribute("href", "/vulnerabilities/v-1");
    expect(within(facts).getByRole("link", { name: /EV-1/ })).toHaveAttribute("href", "/vulnerabilities/v-1");
    const hyps = screen.getByRole("heading", { name: /Hypotheses \(1\) — not verified/ }).closest("section")!;
    expect(within(hyps).getByText("Confidence: Low")).toBeInTheDocument();
    expect(within(hyps).getByText(/Reasoning: SQLi exposes/)).toBeInTheDocument();
    expect(screen.getByText("Database privileges of the application user.")).toBeInTheDocument();
  });

  it("adds a relationship suggestion to the attack graph as AI-suggested", async () => {
    let added = false;
    const calls = mockApi({
      ...base,
      "GET /ai/analyses/ai-1": () => ({
        body: analysis({ suggestions: [{ index: 0, relationship_id: added ? "r-1" : null, blocked: null }] }),
      }),
      "POST /ai/analyses/ai-1/graph-suggestions": () => {
        added = true;
        return { status: 201, body: { id: "r-1" } };
      },
    });
    renderAt("/ai-analyst/analyses/ai-1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Add to attack graph as AI-suggested/ }));
    expect(await screen.findByRole("link", { name: /In the attack graph/ })).toHaveAttribute("href", "/attack-graph?assessment=a-1");
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ index: 0 });
  });

  it("a rejected answer shows the reasons, never the answer", async () => {
    mockApi({
      ...base,
      "GET /ai/analyses/ai-1": () => ({
        body: analysis({
          status: "rejected",
          output: null,
          failure_reason: "VULNEX rejected the AI's answer because it broke the analysis rules, so it is not shown.",
          problems: ["Cited finding reference(s) that were not in the data supplied: VX-0999."],
          suggestions: [],
        }),
      }),
    });
    renderAt("/ai-analyst/analyses/ai-1");
    expect(await screen.findByRole("heading", { name: "Answer rejected" })).toBeInTheDocument();
    expect(screen.getByText(/VX-0999/)).toBeInTheDocument();
    expect(screen.queryByText("Facts (1)")).not.toBeInTheDocument();
  });

  it("an analysis still in progress can be checked again", async () => {
    let done = false;
    const calls = mockApi({
      ...base,
      "GET /ai/analyses/ai-1": () => ({ body: done ? analysis() : analysis({ status: "running", output: null, suggestions: [] }) }),
    });
    renderAt("/ai-analyst/analyses/ai-1");
    const user = userEvent.setup();
    expect(await screen.findByRole("heading", { name: "Still running" })).toBeInTheDocument();
    expect(screen.getByText("Running")).toBeInTheDocument();
    done = true;
    await user.click(screen.getByRole("button", { name: "Check again" }));
    expect(await screen.findByRole("heading", { name: "Facts (1)" })).toBeInTheDocument();
    expect(calls.filter((u) => u.pathname.endsWith("/ai/analyses/ai-1")).length).toBe(2);
  });

  it("marks findings that no longer exist and blocked suggestions", async () => {
    mockApi({
      ...base,
      "GET /ai/analyses/ai-1": () => ({
        body: analysis({
          findings: {
            "VX-0001": { id: "v-1", finding_ref: "VX-0001", title: "SQL injection in login", severity: "critical", status: "open", exists: true },
            "VX-0002": { id: "v-2", finding_ref: "VX-0002", title: null, severity: null, status: null, exists: false },
          },
          suggestions: [{ index: 0, relationship_id: null, blocked: "VX-0002 no longer exists." }],
        }),
      }),
    });
    renderAt("/ai-analyst/analyses/ai-1");
    expect(await screen.findByText("VX-0002 no longer exists.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Add to attack graph/ })).not.toBeInTheDocument();
    expect(screen.getAllByTitle("This finding no longer exists").length).toBeGreaterThan(0);
  });
});

describe("finding page", () => {
  const detail = {
    ...finding(),
    parameter: null,
    cvss_vector: null,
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
    allowed_transitions: [],
    notes_required_for: [],
    risk_acceptance: null,
    source_count: 0,
    evidence_count: 0,
    sources: [],
    evidence: [],
    history: [],
  } as unknown as VulnerabilityDetail;

  it("runs a one-click analysis of the finding and lists earlier ones", async () => {
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities/v-1": () => ({ body: detail }),
      "GET /vulnerabilities/v-1/related": () => ({ body: { possible_duplicates: [], same_endpoint: [], same_endpoint_total: 0, same_weakness: [], same_weakness_total: 0 } }),
      "POST /assessments/a-1/ai/analyses": () => ({ status: 201, body: analysis({ id: "ai-5", analysis_type: "explanation", label: "Vulnerability explanation" }) }),
      "GET /ai/analyses/ai-5": () => ({ body: analysis({ id: "ai-5", analysis_type: "explanation", label: "Vulnerability explanation" }) }),
    });
    renderAt("/vulnerabilities/v-1");
    const user = userEvent.setup();
    expect(await screen.findByRole("link", { name: "Vulnerability correlation" })).toHaveAttribute("href", "/ai-analyst/analyses/ai-1");
    await user.click(await screen.findByRole("button", { name: "Explain" }));
    await waitFor(() => expect(screen.getByRole("heading", { name: /Vulnerability explanation/ })).toBeInTheDocument());
    const post = calls.records!.find((c) => c.method === "POST");
    expect(post!.body).toEqual({ analysis_type: "explanation", finding_ids: ["v-1"] });
    expect(calls.some((u) => u.pathname.endsWith("/ai/analyses") && u.searchParams.get("finding_id") === "v-1")).toBe(true);
  });
});
