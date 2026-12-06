import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type {
  CorrelationGroup,
  DuplicateSuggestion,
  FindingBrief,
  RelatedFindings,
  SuggestionPage,
  VulnerabilityDetail,
  VulnerabilitySummary,
} from "../api/types";
import { App } from "../app/App";
import { NO_PERMS, REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();
const facets = {
  status: { open: 0, confirmed: 0, false_positive: 0, accepted_risk: 0, fixed: 0, retest_required: 0, closed: 0 },
  severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
};

function brief(over: Partial<FindingBrief> = {}): FindingBrief {
  return {
    id: "v-1",
    finding_ref: "VX-0001",
    title: "SQL injection",
    severity: "high",
    status: "confirmed",
    cvss_score: null,
    cvss_version: null,
    category: null,
    cwe: "CWE-89",
    asset: { id: "as-1", name: "https://portal.example.test" },
    endpoint: "/login",
    http_method: "POST",
    parameter: "username",
    source: "burp",
    scanners: ["burp"],
    first_seen_at: now,
    merged_duplicates: 0,
    ...over,
  };
}

const B = brief({ id: "v-2", finding_ref: "VX-0004", title: "Error-Based SQL Injection", severity: "critical", status: "open", cvss_score: 9.8, cvss_version: "3.1", parameter: null, source: "nuclei", scanners: ["nuclei"] });

function suggestion(over: Partial<DuplicateSuggestion> = {}): DuplicateSuggestion {
  return {
    key: "v-1:v-2",
    score: 80,
    strength: "likely",
    reasons: [
      { code: "same_asset", label: "Same asset", points: 15 },
      { code: "same_cwe", label: "Same weakness (CWE-89)", points: 35 },
      { code: "different_method", label: "Different HTTP methods (GET and POST)", points: -10 },
    ],
    warnings: ["Severity differs (VX-0001: high, VX-0004: critical). Merging changes neither; adjust the kept finding if needed."],
    keep_id: "v-1",
    keep_reason: "VX-0001 has already been triaged (confirmed)",
    findings: [brief(), B],
    ...over,
  };
}

function page(items: DuplicateSuggestion[], over: Partial<SuggestionPage> = {}): SuggestionPage {
  return { items, total: items.length, listed: items.length, strong: 0, page: 1, page_size: 10, compared: 12, capped: false, min_score: 60, can_triage: true, ...over };
}

const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /assessments": () => ({ body: { items: [assessmentDetail()], total: 1, page: 1, page_size: 100 } }),
  "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
};

beforeEach(() => {
  window.localStorage.clear();
  document.cookie = "vulnex_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
});

// ------------------------------------------------------------- suggestions
describe("possible duplicates", () => {
  it("asks for an assessment first", async () => {
    mockApi(base);
    renderAt("/vulnerabilities/duplicates");
    expect(await screen.findByText("Choose an assessment")).toBeInTheDocument();
  });

  it("compares the pair, explains the score and merges into the suggested finding", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion()]) }),
      "POST /vulnerabilities/v-1/merge": () => ({ body: {} }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    const card = await screen.findByRole("article", { name: /VX-0001 and VX-0004/ });
    expect(within(card).getByText("80 · Likely match")).toBeInTheDocument();
    expect(within(card).getByText(/Suggested to keep: VX-0001 has already been triaged/)).toBeInTheDocument();
    expect(within(card).getByText("+35")).toBeInTheDocument();
    expect(within(card).getByText("-10")).toBeInTheDocument();
    expect(within(card).getByText(/Severity differs/)).toBeInTheDocument();
    expect(within(card).getByRole("radio", { name: "Keep VX-0001" })).toBeChecked();

    await userEvent.click(within(card).getByRole("button", { name: "Merge VX-0004 into VX-0001" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/severity, CVSS and text don't change/)).toBeInTheDocument();
    // VX-0004 is critical, the kept VX-0001 high: a reason is required.
    expect(within(dialog).getByRole("note")).toHaveTextContent("VX-0004 is rated critical, higher than VX-0001 (high).");
    await userEvent.click(within(dialog).getByRole("button", { name: "Merge" }));
    expect(within(dialog).getByText("Give a reason of at least 10 characters.")).toBeInTheDocument();
    expect(calls.records!.some((c) => c.method === "POST")).toBe(false);
    await userEvent.type(within(dialog).getByLabelText(/Reason/), "Same injection point");
    await userEvent.click(within(dialog).getByRole("button", { name: "Merge" }));
    expect(await screen.findByRole("status")).toHaveTextContent("VX-0004 merged into VX-0001.");
    const post = calls.records!.find((c) => c.method === "POST")!;
    expect(post.body).toEqual({ duplicate_ids: ["v-2"], note: "Same injection point" });
    // The list reloads after the decision.
    expect(calls.filter((u) => u.pathname.endsWith("/duplicate-suggestions")).length).toBeGreaterThanOrEqual(2);
  });

  it("lets the analyst keep the other finding", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion()]) }),
      "POST /vulnerabilities/v-2/merge": () => ({ body: {} }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    await userEvent.click(await screen.findByRole("radio", { name: "Keep VX-0004" }));
    await userEvent.click(screen.getByRole("button", { name: "Merge VX-0001 into VX-0004" }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Merge" }));
    await waitFor(() => expect(calls.records!.some((c) => c.method === "POST" && c.url.pathname.endsWith("/v-2/merge"))).toBe(true));
  });

  it("a finding with merged duplicates must stay the kept one", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({
        body: page([suggestion({ keep_id: "v-2", findings: [{ ...B, merged_duplicates: 2 }, brief()] })]),
      }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    expect(await screen.findByRole("radio", { name: "Keep VX-0004 (has 2 merged)" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "Keep VX-0001" })).toBeDisabled();
  });

  it("records 'not a duplicate' with a note", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion()]) }),
      "POST /assessments/a-1/duplicate-dismissals": () => ({ status: 201, body: {} }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: /Not a duplicate/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText(/Note/), "Different sinks");
    await userEvent.click(within(dialog).getByRole("button", { name: "Not a duplicate" }));
    expect(await screen.findByRole("status")).toHaveTextContent("VX-0001 and VX-0004 marked as not duplicates.");
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ finding_ids: ["v-1", "v-2"], note: "Different sinks" });
  });

  it("shows server errors in the dialog", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion()]) }),
      "POST /vulnerabilities/v-1/merge": () => ({
        status: 409,
        body: { error: { code: "conflict", message: "VX-0004 is already merged into another finding." } },
      }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: "Merge VX-0004 into VX-0001" }));
    await userEvent.type(within(screen.getByRole("dialog")).getByLabelText(/Reason/), "Scanner over-rates it");
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Merge" }));
    expect(await within(screen.getByRole("dialog")).findByText("VX-0004 is already merged into another finding.")).toBeInTheDocument();
  });

  it("readers see the comparison without decision controls", async () => {
    mockApi({
      ...base,
      "GET /assessments": () => ({ body: { items: [assessmentDetail({ permissions: NO_PERMS })], total: 1, page: 1, page_size: 100 } }),
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion()], { can_triage: false }) }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    expect(await screen.findByRole("article")).toBeInTheDocument();
    expect(screen.queryByRole("radio")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Merge|Not a duplicate/ })).not.toBeInTheDocument();
  });

  it("filters strong matches, says when the search was capped and handles none", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": (u) => ({
        body: u.searchParams.get("min_score") === "85" ? page([]) : page([suggestion()], { capped: true, compared: 300000 }),
      }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    expect(await screen.findByText(/300,000 pairs were compared/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("checkbox", { name: /Strong matches only/ }));
    expect(await screen.findByText("No possible duplicates")).toBeInTheDocument();
    expect(calls.filter((u) => u.pathname.endsWith("/duplicate-suggestions")).at(-1)!.searchParams.get("min_score")).toBe("85");
  });
});

// ------------------------------------------------------------- other tabs
describe("not duplicates, merged and correlation tabs", () => {
  it("lists 'not a duplicate' decisions and can withdraw one", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-dismissals": () => ({
        body: {
          items: [{ id: "d-1", assessment_id: "a-1", findings: [brief(), B], note: "Different sinks", dismissed_by: "Tom", created_at: now }],
          total: 1,
          page: 1,
          page_size: 25,
          can_triage: true,
        },
      }),
      "DELETE /duplicate-dismissals/d-1": () => ({ status: 204, body: null }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1&tab=dismissed");
    expect(await screen.findByText("“Different sinks”")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Suggest again" }));
    expect(await screen.findByRole("status")).toHaveTextContent("VX-0001 and VX-0004 may be suggested as duplicates again.");
    expect(calls.records!.some((c) => c.method === "DELETE")).toBe(true);
  });

  it("lists merged duplicates and unmerges with the 'not duplicates' option", async () => {
    const dup: VulnerabilitySummary = {
      id: "v-2",
      assessment_id: "a-1",
      assessment_name: "Portal Web VAPT",
      finding_ref: "VX-0004",
      title: "Error-Based SQL Injection",
      category: null,
      severity: "critical",
      cvss_score: 9.8,
      cvss_version: "3.1",
      status: "open",
      asset: null,
      endpoint: "/login",
      http_method: "POST",
      owner: null,
      source: "nuclei",
      first_seen_at: now,
      updated_at: now,
      is_duplicate: true,
      duplicate_of: { id: "v-1", name: "VX-0001 SQL injection" },
      merged_duplicates: 0,
    };
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities": () => ({ body: { items: [dup], total: 1, page: 1, page_size: 25, facets } }),
      "POST /vulnerabilities/v-2/unmerge": () => ({ body: { ...dup, is_duplicate: false } }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1&tab=merged");
    expect(await screen.findByRole("link", { name: "VX-0001 SQL injection" })).toHaveAttribute("href", "/vulnerabilities/v-1");
    expect(calls.find((u) => u.pathname.endsWith("/vulnerabilities"))!.searchParams.get("only_duplicates")).toBe("true");
    await userEvent.click(screen.getByRole("button", { name: "Unmerge" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/stop showing on VX-0001/)).toBeInTheDocument();
    expect(within(dialog).getByRole("checkbox", { name: /Mark them as not duplicates/ })).toBeChecked();
    await userEvent.click(within(dialog).getByRole("button", { name: "Unmerge" }));
    expect(await screen.findByRole("status")).toHaveTextContent("VX-0004 is a separate finding again.");
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ dismiss: true, note: null });
  });

  it("groups findings by weakness, endpoint or asset", async () => {
    const group = (over: Partial<CorrelationGroup> = {}): CorrelationGroup => ({
      key: "CWE-89",
      label: "CWE-89 · SQL injection",
      cwe: "CWE-89",
      asset: null,
      endpoint: null,
      finding_count: 23,
      asset_count: 2,
      endpoint_count: 5,
      weakness_count: 1,
      max_severity: "critical",
      severity_counts: { critical: 1, high: 22, medium: 0, low: 0, info: 0 },
      findings: [
        { id: "v-2", finding_ref: "VX-0004", title: "Error-Based SQL Injection", severity: "critical", status: "open", cwe: "CWE-89", asset: { id: "as-1", name: "portal" }, endpoint: "/login", http_method: "POST", parameter: null },
      ],
      ...over,
    });
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/correlations": (u) => ({
        body: {
          by: u.searchParams.get("by"),
          items:
            u.searchParams.get("by") === "endpoint"
              ? [group({ key: "as-1:/login", label: "portal · /login", cwe: null, asset: { id: "as-1", name: "portal" }, endpoint: "/login", finding_count: 1 })]
              : [group()],
          total: 1,
          page: 1,
          page_size: 10,
          findings_considered: 30,
        },
      }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1&tab=groups");
    expect(await screen.findByText("CWE-89 · SQL injection")).toBeInTheDocument();
    expect(screen.getByText("23 findings · 2 asset(s) · 5 endpoint(s)")).toBeInTheDocument();
    expect(screen.getByText(/doesn't mean the issues can be chained/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open in the findings list" })).toHaveAttribute("href", "/vulnerabilities?assessment=a-1&q=CWE-89");
    await userEvent.click(screen.getByRole("button", { name: "Same endpoint" }));
    expect(await screen.findByText("portal · /login")).toBeInTheDocument();
    expect(calls.filter((u) => u.pathname.endsWith("/correlations")).at(-1)!.searchParams.get("by")).toBe("endpoint");
  });
});

// ------------------------------------------------------------ finding page
function detail(over: Partial<VulnerabilityDetail> = {}): VulnerabilityDetail {
  return {
    id: "v-1",
    assessment_id: "a-1",
    assessment_name: "Portal Web VAPT",
    finding_ref: "VX-0001",
    title: "SQL injection",
    category: null,
    severity: "high",
    cvss_score: null,
    cvss_version: null,
    status: "confirmed",
    asset: { id: "as-1", name: "portal" },
    endpoint: "/login",
    http_method: "POST",
    owner: null,
    source: "burp",
    first_seen_at: now,
    updated_at: now,
    is_duplicate: false,
    duplicate_of: null,
    merged_duplicates: 0,
    parameter: "username",
    cvss_vector: null,
    cwe: "CWE-89",
    owasp_category: null,
    description: null,
    reproduction_steps: null,
    business_impact: null,
    remediation: null,
    references: [],
    contextual_risk_score: null,
    severity_matches_cvss: null,
    fingerprint: "f",
    duplicate_marked_at: null,
    duplicate_marked_by: null,
    duplicates: [],
    created_at: now,
    last_seen_at: now,
    permissions: { edit: true, triage: true, delete: true, add_evidence: true, reveal_evidence: true },
    allowed_transitions: [],
    notes_required_for: [],
    risk_acceptance: null,
    source_count: 2,
    evidence_count: 1,
    sources: [
      { id: "src-1", has_record: false, scanner: "burp", scanner_ref: "burp:1", import_id: "i-1", file_name: "burp.xml", imported_at: now, via_finding_ref: null },
      { id: "src-2", has_record: false, scanner: "nuclei", scanner_ref: "nuclei:sqli", import_id: "i-2", file_name: "nuclei.jsonl", imported_at: now, via_finding_ref: "VX-0004" },
    ],
    evidence: [
      { id: "e-1", evidence_type: "http_request", title: "Request", content: "POST /login", masked: false, truncated: false, size_bytes: 10, import_id: "i-2", restricted: false, hidden: false, kind: "text", has_file: false, created_at: now, via_finding_ref: "VX-0004" },
    ],
    history: [],
    ...over,
  };
}

const related: RelatedFindings = {
  possible_duplicates: [suggestion({ score: 92, strength: "strong" })],
  same_endpoint: [],
  same_endpoint_total: 0,
  same_weakness: [
    { id: "v-9", finding_ref: "VX-0009", title: "Time-Based Blind SQL Injection", severity: "high", status: "open", cwe: "CWE-89", asset: { id: "as-1", name: "portal" }, endpoint: "/api/orders/{}", http_method: "GET", parameter: "id" },
  ],
  same_weakness_total: 1,
};

describe("duplicates on the finding page", () => {
  it("a kept finding shows its merged duplicates, their sources and related findings", async () => {
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities/v-1/related": () => ({ body: related }),
      "GET /vulnerabilities/v-1": () => ({
        body: detail({
          merged_duplicates: 1,
          duplicates: [{ id: "v-2", finding_ref: "VX-0004", title: "Error-Based SQL Injection", severity: "critical", status: "open", source: "nuclei", merged_at: now, merged_by: "Tom" }],
        }),
      }),
      "POST /vulnerabilities/v-2/unmerge": () => ({ body: detail({ id: "v-2" }) }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByText("Merged duplicates (1)")).toBeInTheDocument();
    expect(screen.getByText("by Tom")).toBeInTheDocument();
    expect(screen.getByText("via merged duplicate VX-0004")).toBeInTheDocument();
    expect(screen.getByText("via VX-0004")).toBeInTheDocument();
    // A kept finding can't itself be merged away.
    expect(screen.queryByRole("button", { name: /Mark as duplicate/ })).not.toBeInTheDocument();

    expect(await screen.findByText("Related findings")).toBeInTheDocument();
    expect(screen.getByText("92")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Compare and decide/ })).toHaveAttribute("href", "/vulnerabilities/duplicates?assessment=a-1&finding=v-1");
    expect(screen.getByText("Same weakness (CWE-89) · 1")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Unmerge" }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("checkbox"));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Unmerge" }));
    await waitFor(() => expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ dismiss: false, note: null }));
    // The page reloads the kept finding afterwards.
    await waitFor(() => expect(calls.filter((u) => u.pathname.endsWith("/vulnerabilities/v-1")).length).toBeGreaterThanOrEqual(2));
  });

  it("a merged duplicate says where it went and can be unmerged", async () => {
    mockApi({
      ...base,
      "GET /vulnerabilities/v-2/related": () => ({ body: { ...related, possible_duplicates: [] } }),
      "GET /vulnerabilities/v-2": () => ({
        body: detail({
          id: "v-2",
          finding_ref: "VX-0004",
          is_duplicate: true,
          duplicate_of: { id: "v-1", name: "VX-0001 SQL injection" },
          duplicate_marked_by: "Tom",
          duplicate_marked_at: "2026-11-30T10:00:00Z",
        }),
      }),
    });
    renderAt("/vulnerabilities/v-2");
    const note = await screen.findByText(/as a duplicate by Tom/);
    expect(note).toHaveTextContent("It is left out of lists and counts; its sources and evidence show on VX-0001.");
    expect(screen.getByRole("link", { name: "VX-0001 SQL injection" })).toHaveAttribute("href", "/vulnerabilities/v-1");
    expect(screen.getByRole("button", { name: "Unmerge" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Mark as duplicate/ })).not.toBeInTheDocument();
  });

  it("marks a finding as a duplicate of one the analyst picks", async () => {
    const other: VulnerabilitySummary = { ...detail({ id: "v-7", finding_ref: "VX-0007", title: "SQLi in login form" }) };
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities/v-1/related": () => ({ body: { ...related, possible_duplicates: [], same_weakness: [], same_weakness_total: 0 } }),
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "GET /vulnerabilities/v-7": () => ({ body: detail({ id: "v-7", finding_ref: "VX-0007", title: "SQLi in login form" }) }),
      "GET /vulnerabilities/v-7/related": () => ({ body: { ...related, possible_duplicates: [], same_weakness: [], same_weakness_total: 0 } }),
      "GET /vulnerabilities": () => ({ body: { items: [detail(), other], total: 2, page: 1, page_size: 8, facets } }),
      "POST /vulnerabilities/v-7/merge": () => ({ body: detail({ id: "v-7", finding_ref: "VX-0007" }) }),
    });
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: /Mark as duplicate/ }));
    const dialog = screen.getByRole("dialog");
    // The finding itself isn't offered.
    await userEvent.click(await within(dialog).findByRole("radio", { name: /VX-0007/ }));
    expect(within(dialog).queryByRole("radio", { name: /VX-0001/ })).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Merge into the chosen finding" }));
    expect(await screen.findByRole("heading", { name: "SQLi in login form" })).toBeInTheDocument();
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ duplicate_ids: ["v-1"], note: null });
  });
});

describe("findings list", () => {
  it("labels merged findings and links to the duplicates page", async () => {
    const kept: VulnerabilitySummary = { ...detail(), merged_duplicates: 2 };
    mockApi({
      ...base,
      "GET /vulnerabilities": () => ({ body: { items: [kept], total: 1, page: 1, page_size: 25, facets } }),
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([]) }),
    });
    renderAt("/vulnerabilities?assessment=a-1");
    expect(await screen.findByText(/2 duplicate\(s\) merged in/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Duplicates & correlation/ }));
    expect(await screen.findByRole("heading", { name: "Duplicates & correlation" })).toBeInTheDocument();
    expect(await screen.findByText("No possible duplicates")).toBeInTheDocument();
  });
});

describe("correlation while loading", () => {
  it("labels the groups on screen by their own grouping until the next one arrives", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const group: CorrelationGroup = {
      key: "as-1:/search",
      label: "portal · /search",
      cwe: null,
      asset: { id: "as-1", name: "portal" },
      endpoint: "/search",
      finding_count: 2,
      asset_count: 1,
      endpoint_count: 1,
      weakness_count: 2,
      max_severity: "medium",
      severity_counts: { critical: 0, high: 0, medium: 2, low: 0, info: 0 },
      findings: [],
    };
    mockApi({
      ...base,
      "GET /assessments/a-1/correlations": (u) => ({
        body: { by: u.searchParams.get("by"), items: [group], total: 1, page: 1, page_size: 10, findings_considered: 5 },
      }),
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes("by=asset")) await gate;
      return realFetch(input, init);
    }) as typeof fetch;
    renderAt("/vulnerabilities/duplicates?assessment=a-1&tab=groups&by=endpoint");
    expect(await screen.findByText("2 findings · 1 asset(s) · 2 weakness(es)")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Same asset" }));
    // Still the endpoint grouping's own subtitle, shown as loading.
    expect(screen.getByText("2 findings · 1 asset(s) · 2 weakness(es)").closest("[aria-busy]")).toHaveAttribute("aria-busy", "true");
    release();
    expect(await screen.findByText("2 findings · 2 weakness(es)")).toBeInTheDocument();
  });
});

describe("review fixes", () => {
  it("keeping the more severe finding needs no reason", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion({ keep_id: "v-2", findings: [B, brief()] })]) }),
      "POST /vulnerabilities/v-2/merge": () => ({ body: {} }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: "Merge VX-0001 into VX-0004" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).queryByRole("note")).not.toBeInTheDocument();
    expect(within(dialog).getByLabelText(/Note/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Merge" }));
    await waitFor(() => expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ duplicate_ids: ["v-1"], note: null }));
  });

  it("pages through the listed suggestions and says when only the best are listed", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1/duplicate-suggestions": () => ({ body: page([suggestion()], { total: 45000, listed: 2000, page_size: 10 }) }),
    });
    renderAt("/vulnerabilities/duplicates?assessment=a-1");
    expect(await screen.findByText(/45000 possible duplicate pair\(s\) · the best 2,000 are listed/)).toBeInTheDocument();
    expect(screen.getByText(/of 200/)).toBeInTheDocument();
  });

  it("warns on a kept finding when a merged duplicate is rated higher", async () => {
    mockApi({
      ...base,
      "GET /vulnerabilities/v-1/related": () => ({ body: { ...related, possible_duplicates: [] } }),
      "GET /vulnerabilities/v-1": () => ({
        body: detail({
          merged_duplicates: 1,
          duplicates: [{ id: "v-2", finding_ref: "VX-0004", title: "Error-Based SQL Injection", severity: "critical", status: "open", source: "nuclei", merged_at: now, merged_by: "Tom" }],
        }),
      }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByText(/VX-0004 is rated higher than this finding \(high\)/)).toBeInTheDocument();
  });

  it("marking a more severe finding as a duplicate asks for a reason", async () => {
    const low: VulnerabilitySummary = { ...detail({ id: "v-7", finding_ref: "VX-0007", title: "SQLi in login form", severity: "low" }) };
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities/v-1/related": () => ({ body: { ...related, possible_duplicates: [], same_weakness: [], same_weakness_total: 0 } }),
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "GET /vulnerabilities": () => ({ body: { items: [low], total: 1, page: 1, page_size: 8, facets } }),
    });
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: /Mark as duplicate/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(await within(dialog).findByRole("radio", { name: /VX-0007/ }));
    expect(within(dialog).getByRole("note")).toHaveTextContent("VX-0001 is rated high, higher than VX-0007 (low).");
    await userEvent.click(within(dialog).getByRole("button", { name: "Merge into the chosen finding" }));
    expect(within(dialog).getByText("Give a reason of at least 10 characters.")).toBeInTheDocument();
    expect(calls.records!.some((c) => c.method === "POST")).toBe(false);
  });
});
