import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type { Asset, AssetDetail, VulnerabilityDetail, VulnerabilitySummary } from "../api/types";
import { App } from "../app/App";
import { NODE_H, NODE_W, layoutGraph } from "../features/assets/graphLayout";
import { validateAsset } from "../features/assets/validation";
import { changedFields, isUnsafeReference, mapServerErrors, toFormState, toInput, validateVulnerability } from "../features/vulnerabilities/validation";
import { bannerMessage, mapListErrors } from "../lib/formErrors";
import { previewVector, severityForScore } from "../lib/cvss";
import { DEMO, NO_PERMS, REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();
const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const facets = {
  status: { open: 3, confirmed: 1, false_positive: 0, accepted_risk: 1, fixed: 2, retest_required: 0, closed: 0 },
  severity: { critical: 1, high: 2, medium: 1, low: 0, info: 0 },
};
const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /assessments": () => ({ body: { items: [assessmentDetail()], total: 1, page: 1, page_size: 100 } }),
  "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
};

function summary(over: Partial<VulnerabilitySummary> = {}): VulnerabilitySummary {
  return {
    id: "v-1",
    assessment_id: "a-1",
    assessment_name: "Portal Web VAPT",
    finding_ref: "VX-0001",
    title: "SQL injection in login",
    category: "Injection",
    severity: "critical",
    cvss_score: 9.8,
    cvss_version: "3.1",
    status: "open",
    asset: { id: "as-1", name: "portal.acme.test" },
    endpoint: "/login",
    http_method: "POST",
    owner: null,
    source: "manual",
    first_seen_at: now,
    updated_at: now,
    is_duplicate: false,
    duplicate_of: null,
    merged_duplicates: 0,
    ...over,
  };
}

function detail(over: Partial<VulnerabilityDetail> = {}): VulnerabilityDetail {
  return {
    ...summary(),
    parameter: "username",
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cwe: "CWE-89",
    owasp_category: "A03:2021 Injection",
    description: "The username parameter is concatenated into SQL.",
    reproduction_steps: "1. Send ' OR 1=1-- as username.",
    business_impact: null,
    remediation: "Use parameterised queries.",
    references: ["https://owasp.org/www-community/attacks/SQL_Injection", "CVE-2021-0000", "javascript:alert(1)"],
    contextual_risk_score: null,
    severity_matches_cvss: true,
    fingerprint: "abc",
    duplicate_marked_at: null,
    duplicate_marked_by: null,
    duplicates: [],
    created_at: now,
    last_seen_at: now,
    permissions: { edit: true, triage: true, delete: true, add_evidence: true, reveal_evidence: true },
    allowed_transitions: ["confirmed", "false_positive", "accepted_risk", "fixed", "closed"],
    notes_required_for: ["false_positive", "accepted_risk"],
    risk_acceptance: null,
    source_count: 1,
    evidence_count: 0,
    sources: [],
    evidence: [],
    history: [],
    ...over,
  };
}

function asset(over: Partial<AssetDetail> = {}): AssetDetail {
  return {
    id: "as-1",
    assessment_id: "a-1",
    assessment_name: "Portal Web VAPT",
    name: "portal.acme.test",
    asset_type: "web_application",
    environment: "production",
    url: "https://portal.acme.test/",
    ip_address: null,
    technology: ["React"],
    business_criticality: "high",
    exposure: "internet",
    description: null,
    source: "manual",
    created_at: now,
    updated_at: now,
    findings: { ...zero, critical: 1 },
    findings_total: 1,
    relationship_count: 0,
    permissions: { edit: true, delete: true },
    relationships: [],
    ...over,
  };
}

const vulnPage = (items: VulnerabilitySummary[]) => ({ body: { items, total: items.length, page: 1, page_size: 25, facets } });

beforeEach(() => {
  window.localStorage.clear();
  document.cookie = "vulnex_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
});

// ---------------------------------------------------------------- pure logic
describe("CVSS preview mirrors the server calculator", () => {
  it.each([
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:L", 5.1],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0],
  ])("%s → %d", (vector, score) => {
    expect(previewVector(vector)?.score).toBe(score);
  });

  it("recognises v2/v4 without computing, rejects junk and duplicate metrics", () => {
    expect(previewVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toEqual({ version: "4.0", score: null });
    expect(previewVector("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toEqual({ version: "2.0", score: null });
    expect(previewVector("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBeNull();
    expect(previewVector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBeNull();
    expect(previewVector("high")).toBeNull();
  });

  it("uses v2 bands for v2 scores", () => {
    expect(severityForScore(9.3, "3.1")).toBe("critical");
    expect(severityForScore(9.3, "2.0")).toBe("high");
    expect(severityForScore(0, "3.1")).toBe("info");
  });
});

describe("finding form validation", () => {
  const ok = { ...toFormState(), assessment_id: "a-1", title: "XSS", severity: "high" as const };

  it("requires an assessment and title, and severity or a score", () => {
    const e = validateVulnerability({ ...toFormState(), severity: "" }, true);
    expect(e.assessment_id).toBeDefined();
    expect(e.title).toBeDefined();
    expect(e.severity).toBeDefined();
    expect(validateVulnerability(ok, true)).toEqual({});
  });

  it("checks CVSS consistency the same way as the server", () => {
    const v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    expect(validateVulnerability({ ...ok, cvss_vector: v, cvss_score: "7.5" }, true).cvss_score).toMatch(/does not match/);
    expect(validateVulnerability({ ...ok, cvss_vector: v, cvss_version: "3.0" }, true).cvss_version).toMatch(/CVSS 3.1/);
    expect(validateVulnerability({ ...ok, cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }, true).cvss_score).toMatch(/Enter the score/);
    expect(validateVulnerability({ ...ok, cvss_score: "5" }, true).cvss_version).toMatch(/version/);
    expect(validateVulnerability({ ...ok, cvss_score: "11", cvss_version: "3.1" }, true).cvss_score).toBeDefined();
    expect(validateVulnerability({ ...ok, severity: "", cvss_vector: v }, true)).toEqual({});
  });

  it("rejects unsafe references, bad CWE ids and control characters", () => {
    expect(validateVulnerability({ ...ok, references: "https://ok.test\njavascript:alert(1)" }, true).references).toMatch(/Line 2/);
    expect(validateVulnerability({ ...ok, references: "ftp://files.test/x" }, true).references).toBeDefined();
    expect(validateVulnerability({ ...ok, references: "CVE-2021-44228\nhttps://nvd.nist.gov" }, true).references).toBeUndefined();
    expect(validateVulnerability({ ...ok, cwe: "XSS" }, true).cwe).toBeDefined();
    expect(validateVulnerability({ ...ok, cwe: "79" }, true).cwe).toBeUndefined();
    expect(validateVulnerability({ ...ok, title: "a\u0007b" }, true).title).toBeDefined();
  });

  it("PATCH sends only changed fields, and 'derive' severity follows a new score", () => {
    const d = detail();
    const before = toInput(toFormState(d));
    expect(toFormState(d).severity).toBe(""); // matches CVSS → keeps tracking it
    expect(changedFields(before, before)).toEqual({});
    const after = toInput({ ...toFormState(d), title: "SQLi", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cvss_score: "8.8" });
    expect(changedFields(before, after)).toEqual({
      title: "SQLi",
      cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
      cvss_score: 8.8,
      severity: null,
    });
    // An explicit override is kept as-is.
    const overridden = detail({ severity: "medium", severity_matches_cvss: false });
    expect(toFormState(overridden).severity).toBe("medium");
  });

  it("maps list-item server errors onto the references field", () => {
    expect(mapServerErrors({ "1": "Unsupported link scheme.", title: "Required" })).toEqual({
      references: "Line 2: Unsupported link scheme.",
      title: "Required",
    });
  });
});

describe("asset validation and layout", () => {
  const f = {
    assessment_id: "a-1",
    name: "portal",
    asset_type: "web_application" as const,
    environment: "" as const,
    url: "",
    ip_address: "",
    technology: "",
    business_criticality: "medium" as const,
    exposure: "unknown" as const,
    description: "",
  };
  it("validates required fields and URL scheme", () => {
    expect(validateAsset(f, true)).toEqual({});
    expect(validateAsset({ ...f, name: " ", asset_type: "" }, true)).toMatchObject({ name: expect.any(String), asset_type: expect.any(String) });
    expect(validateAsset({ ...f, url: "javascript:alert(1)" }, true).url).toBeDefined();
    expect(validateAsset({ ...f, assessment_id: "" }, false).assessment_id).toBeUndefined();
  });
  it("lays out domains left of applications, same-layer nodes stacked without overlap", () => {
    const node = (id: string, asset_type: Asset["asset_type"]) => ({
      id,
      name: id,
      asset_type,
      business_criticality: "medium" as const,
      exposure: "unknown" as const,
      findings: zero,
      findings_total: 0,
    });
    const pos = layoutGraph([node("d", "domain"), node("w1", "web_application"), node("w2", "web_application"), node("api", "api")]);
    expect(pos.d!.x).toBe(0);
    // Empty layers (subdomain, host) are skipped: applications are the very next column.
    expect(pos.w1!.x).toBe(NODE_W + 90);
    expect(pos.api!.x).toBeGreaterThan(pos.w1!.x); // APIs sit right of the apps that call them
    expect(pos.w1!.x).toBe(pos.w2!.x);
    expect(Math.abs(pos.w1!.y - pos.w2!.y)).toBeGreaterThanOrEqual(NODE_H);
    expect(layoutGraph([node("d", "domain")])).toEqual({ d: { x: 0, y: 0 } });
  });
});

// ---------------------------------------------------------------- pages
describe("vulnerability management pages", () => {
  it("lists findings with status counts and filters through the URL", async () => {
    const calls = mockApi({ ...base, "GET /vulnerabilities": () => vulnPage([summary()]) });
    renderAt("/vulnerabilities");
    expect(await screen.findByText("SQL injection in login")).toBeInTheDocument();
    const tabs = screen.getByRole("tablist", { name: "Finding status" });
    expect(within(tabs).getByRole("tab", { name: /Active\s*4/ })).toHaveAttribute("aria-selected", "true");
    const first = calls.filter((u) => u.pathname.endsWith("/vulnerabilities")).at(-1)!;
    expect(first.searchParams.getAll("status")).toEqual(["open", "confirmed", "retest_required"]);

    await userEvent.click(within(screen.getByRole("group", { name: "Severity filter" })).getByRole("button", { name: /Critical/ }));
    await waitFor(() => {
      const last = calls.filter((u) => u.pathname.endsWith("/vulnerabilities")).at(-1)!;
      expect(last.searchParams.getAll("severity")).toEqual(["critical"]);
    });
    await userEvent.click(within(tabs).getByRole("tab", { name: /All/ }));
    await waitFor(() => {
      const last = calls.filter((u) => u.pathname.endsWith("/vulnerabilities")).at(-1)!;
      expect(last.searchParams.getAll("status")).toEqual([]);
    });
    expect(screen.getByRole("button", { name: /New finding/ })).toBeInTheDocument();
  });

  it("hides 'New finding' for users who cannot write findings", async () => {
    mockApi({
      ...base,
      "GET /assessments": () => ({ body: { items: [assessmentDetail({ permissions: NO_PERMS })], total: 1, page: 1, page_size: 100 } }),
      "GET /vulnerabilities": () => vulnPage([]),
    });
    renderAt("/vulnerabilities");
    expect(await screen.findByText("No findings match")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /New finding/ })).not.toBeInTheDocument();
  });

  it("creates a finding with a live CVSS preview and derived severity", async () => {
    const calls = mockApi({
      ...base,
      "GET /assets": () => ({ body: { items: [asset()], total: 1, page: 1, page_size: 100 } }),
      "POST /vulnerabilities": () => ({ status: 201, body: detail() }),
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
    });
    renderAt("/vulnerabilities/new?assessment=a-1");
    await userEvent.type(await screen.findByLabelText(/^Title/), "SQL injection in login");
    await userEvent.selectOptions(await screen.findByLabelText("Affected asset"), "as-1");
    await userEvent.type(screen.getByLabelText("CVSS vector"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(screen.getByTestId("cvss-preview")).toHaveTextContent("9.8");
    expect(screen.getByLabelText("CVSS score")).toHaveValue("9.8");
    expect(screen.getByLabelText("Severity")).toHaveDisplayValue(/Derive from CVSS score \(Critical\)/);
    await userEvent.type(screen.getByLabelText("References"), "https://owasp.org\nCVE-2021-0000");
    await userEvent.click(screen.getByRole("button", { name: "Create finding" }));
    expect(await screen.findByRole("heading", { name: "SQL injection in login" })).toBeInTheDocument();
    const post = calls.records!.find((c) => c.method === "POST" && c.url.pathname.endsWith("/vulnerabilities"))!;
    expect(post.body).toMatchObject({
      assessment_id: "a-1",
      status: "open",
      title: "SQL injection in login",
      asset_id: "as-1",
      severity: null,
      cvss_version: "3.1",
      cvss_score: 9.8,
      references: ["https://owasp.org", "CVE-2021-0000"],
    });
  });

  it("shows server validation errors next to the field", async () => {
    mockApi({
      ...base,
      "GET /assets": () => ({ body: { items: [], total: 0, page: 1, page_size: 100 } }),
      "POST /vulnerabilities": () => ({
        status: 422,
        body: { error: { code: "validation_error", message: "Invalid", details: [{ loc: ["body", "owner_id"], msg: "Owner must be an active member of this assessment." }] } },
      }),
    });
    renderAt("/vulnerabilities/new?assessment=a-1");
    await userEvent.type(await screen.findByLabelText(/^Title/), "Weak TLS");
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "low");
    await userEvent.click(screen.getByRole("button", { name: "Create finding" }));
    expect(await screen.findByText("Owner must be an active member of this assessment.")).toBeInTheDocument();
    expect(screen.getByText("Please fix the highlighted fields.")).toBeInTheDocument();
  });

  it("detail page renders only safe reference links and offers the workflow", async () => {
    mockApi({ ...base, "GET /vulnerabilities/v-1": () => ({ body: detail() }) });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByRole("heading", { name: "SQL injection in login" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /owasp\.org/ })).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(screen.queryByRole("link", { name: /javascript:/ })).not.toBeInTheDocument();
    expect(screen.getByText("javascript:alert(1)").tagName).toBe("SPAN");
    for (const label of ["Confirm", "False positive", "Accept risk", "Mark fixed", "Close"]) {
      expect(screen.getByRole("button", { name: label })).toBeInTheDocument();
    }
  });

  it("requires a justification to accept risk and posts it", async () => {
    const calls = mockApi({
      ...base,
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "POST /vulnerabilities/v-1/status": () => ({
        body: detail({
          status: "accepted_risk",
          updated_at: new Date(Date.now() + 1000).toISOString(),
          allowed_transitions: ["open", "confirmed", "fixed", "closed"],
          risk_acceptance: { justification: "Compensating WAF rule in place until Q1.", accepted_by: "Ada Admin", accepted_at: now, expires_at: null, state: "active", days_left: null },
        }),
      }),
    });
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: "Accept risk" }));
    const dialog = screen.getByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: "Accept risk" });
    expect(submit).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/Justification/), "short");
    expect(submit).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/Justification/), " — compensating WAF rule in place");
    await userEvent.click(submit);
    expect(await screen.findByText("Risk accepted")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const post = calls.records!.find((c) => c.method === "POST" && c.url.pathname.endsWith("/status"))!;
    // Phase 8: accepting a risk proposes a 90-day expiry by default.
    const inNinety = new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10);
    expect(post.body).toEqual({ status: "accepted_risk", note: "short — compensating WAF rule in place", expires_on: inNinety });
  });

  it("explains why a referenced finding can't be deleted", async () => {
    mockApi({
      ...base,
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "DELETE /vulnerabilities/v-1": () => ({
        status: 409,
        body: { error: { code: "conflict", message: "VX-0001 is referenced", details: { evidence: 2, graph_nodes: 0, duplicates: 1 } } },
      }),
    });
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: /Delete/ }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete finding" }));
    expect(await within(screen.getByRole("dialog")).findByText(/2 evidence item\(s\)/)).toBeInTheDocument();
    expect(within(screen.getByRole("dialog")).queryByRole("button", { name: "Delete finding" })).not.toBeInTheDocument();
  });

  it("hides edit, delete and workflow for read-only users", async () => {
    mockApi({
      ...base,
      "GET /vulnerabilities/v-1": () => ({ body: detail({ permissions: { edit: false, triage: false, delete: false, add_evidence: false, reveal_evidence: false } }) }),
    });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByRole("heading", { name: "SQL injection in login" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Edit/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
  });

  it("flags a severity override against the official CVSS score", async () => {
    mockApi({ ...base, "GET /vulnerabilities/v-1": () => ({ body: detail({ severity: "medium", severity_matches_cvss: false }) }) });
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByRole("note")).toHaveTextContent(/official score is unchanged/);
  });
});

describe("asset pages", () => {
  it("deleting a linked asset asks to detach, then retries with detach=true", async () => {
    const calls = mockApi({
      ...base,
      "GET /assets/as-1": () => ({ body: asset() }),
      "GET /vulnerabilities": () => vulnPage([summary()]),
      "DELETE /assets/as-1": (u) =>
        u.searchParams.get("detach") === "true"
          ? { status: 204, body: null }
          : { status: 409, body: { error: { code: "conflict", message: "linked", details: { findings: 1, graph_nodes: 0 } } } },
      "GET /assets": () => ({ body: { items: [], total: 0, page: 1, page_size: 25 } }),
    });
    renderAt("/assets/as-1");
    await userEvent.click(await screen.findByRole("button", { name: /Delete/ }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete asset" }));
    const detach = await within(screen.getByRole("dialog")).findByRole("button", { name: "Detach and delete" });
    expect(screen.getByRole("dialog")).toHaveTextContent(/1 finding\(s\)/);
    await userEvent.click(detach);
    await waitFor(() => expect(calls.records!.filter((c) => c.method === "DELETE")).toHaveLength(2));
    expect(calls.records!.filter((c) => c.method === "DELETE").map((c) => c.url.searchParams.get("detach"))).toEqual([null, "true"]);
  });

  it("relationship map asks for an assessment, then shows an empty state", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1/asset-graph": () => ({ body: { assessment_id: "a-1", nodes: [], edges: [], truncated: false, can_edit: true } }),
    });
    renderAt("/assets?view=map");
    expect(await screen.findByText("Choose an assessment to see its relationship map")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Assessment"), "a-1");
    expect(await screen.findByText("No assets in this assessment yet")).toBeInTheDocument();
  });

  it("assessment page links its counts to filtered lists", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1/activity": () => ({ body: { items: [], total: 0, page: 1, page_size: 20 } }),
      "GET /vulnerabilities": () => vulnPage([]),
      "/users": () => ({ body: [] }),
    });
    renderAt("/assessments/a-1");
    const assetsLink = await screen.findByRole("link", { name: /^2\s*Assets$/ });
    expect(assetsLink).toHaveAttribute("href", "/assets?assessment=a-1");
    expect(screen.getByRole("link", { name: /^5\s*Findings$/ })).toHaveAttribute("href", "/vulnerabilities?assessment=a-1&status=all");
    expect(screen.getByRole("link", { name: "New finding" })).toHaveAttribute("href", "/vulnerabilities/new?assessment=a-1");
  });
});

// ---------------------------------------------------------------- review fixes
describe("Phase 3 review fixes", () => {
  it.each([
    ["CVSS:4.0/XX:Y", null],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N", null], // SA missing
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Clear", "4.0"],
    ["cvss:4.0/av:n/ac:l/at:n/pr:n/ui:n/vc:h/vi:h/va:h/sc:n/si:n/sa:n", "4.0"],
    ["AV:N/AC:L/Au:N/C:P/I:P/A:P/E:ZZZ", null],
    ["(AV:N/AC:L/Au:N/C:P/I:P/A:P/E:POC)", "2.0"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:Q", null],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U", "3.1"],
    ["CVSS:3.1/AV:N:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", null],
  ])("preview validates %s like the server", (vector, version) => {
    expect(previewVector(vector)?.version ?? null).toBe(version);
  });

  it.each([
    ["mailto:a@b.test", true],
    ["//evil.test/x", true],
    ["jav&#x61;script:alert(1)", true],
    ["&#106;avascript:alert(1)", true],
    ["java script:alert(1)", true],
    ["ftp://files.test", true],
    ["https://owasp.org/x", false],
    ["A03:2021-Injection", false],
    ["CVE-2021-44228", false],
  ])("reference %s unsafe=%s", (ref, unsafe) => {
    expect(isUnsafeReference(ref)).toBe(unsafe);
  });

  it("lists server errors the form cannot highlight instead of a misleading banner", () => {
    expect(bannerMessage("Invalid", {}, ["name"])).toBe("Invalid");
    expect(bannerMessage("Invalid", { name: "Required" }, ["name"])).toBe("Please fix the highlighted fields.");
    expect(bannerMessage("Invalid", { first_seen_at: "Too early" }, ["name"])).toBe("first seen at: Too early");
    expect(mapListErrors({ "2": "Too long" }, "technology", "Technology")).toEqual({ technology: "Technology 3: Too long" });
  });

  it("embedded findings use the asset's own workspace, not the selected one", async () => {
    const calls = mockApi({
      ...base,
      "GET /assets/as-1": () => ({ body: asset() }),
      "GET /vulnerabilities": () => vulnPage([summary()]),
    });
    renderAt("/assets/as-1");
    expect(await screen.findByText("SQL injection in login")).toBeInTheDocument();
    const call = calls.filter((u) => u.pathname.endsWith("/vulnerabilities")).at(-1)!;
    expect(call.searchParams.get("asset_id")).toBe("as-1");
    expect(call.searchParams.has("workspace_id")).toBe(false);
  });

  it("switching workspace drops the asset filter as well as the assessment filter", async () => {
    const calls = mockApi({
      "/workspaces": () => ({ body: [REAL, DEMO] }),
      "GET /assessments": () => ({ body: { items: [assessmentDetail()], total: 1, page: 1, page_size: 100 } }),
      "GET /vulnerabilities": () => vulnPage([]),
    });
    renderAt("/vulnerabilities?asset=as-1&assessment=a-1");
    expect(await screen.findByRole("button", { name: "Clear asset filter" })).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Workspace"), "ws-demo");
    await waitFor(() => {
      const last = calls.filter((u) => u.pathname.endsWith("/vulnerabilities")).at(-1)!;
      expect(last.searchParams.get("workspace_id")).toBe("ws-demo");
      expect(last.searchParams.has("asset_id")).toBe(false);
      expect(last.searchParams.has("assessment_id")).toBe(false);
    });
    expect(screen.queryByRole("button", { name: "Clear asset filter" })).not.toBeInTheDocument();
  });

  it("explains that a risk decision on record blocks deletion", async () => {
    mockApi({
      ...base,
      "GET /vulnerabilities/v-1": () => ({ body: detail() }),
      "DELETE /vulnerabilities/v-1": () => ({
        status: 409,
        body: { error: { code: "conflict", message: "kept", details: { risk_acceptances: 1, reports: 0, evidence: 0, graph_nodes: 0, duplicates: 0 } } },
      }),
    });
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: /Delete/ }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete finding" }));
    const dialog = screen.getByRole("dialog");
    expect(await within(dialog).findByText(/1 risk decision\(s\) on record/)).toBeInTheDocument();
    expect(dialog).not.toHaveTextContent(/evidence/);
  });

  it("reopening the asset delete dialog starts fresh", async () => {
    mockApi({
      ...base,
      "GET /assets/as-1": () => ({ body: asset() }),
      "GET /vulnerabilities": () => vulnPage([]),
      "DELETE /assets/as-1": () => ({ status: 409, body: { error: { code: "conflict", message: "linked", details: { findings: 1, graph_nodes: 0 } } } }),
    });
    renderAt("/assets/as-1");
    await userEvent.click(await screen.findByRole("button", { name: /Delete/ }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete asset" }));
    expect(await within(screen.getByRole("dialog")).findByRole("button", { name: "Detach and delete" })).toBeInTheDocument();
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" }));
    await userEvent.click(screen.getByRole("button", { name: /Delete/ }));
    expect(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete asset" })).toBeInTheDocument();
  });

  it("shows a technology item error from the server on the technology field", async () => {
    mockApi({
      ...base,
      "POST /assets": () => ({
        status: 422,
        body: { error: { code: "validation_error", message: "Invalid", details: [{ loc: ["body", "technology", 1], msg: "Must be a single line." }] } },
      }),
    });
    renderAt("/assets/new?assessment=a-1");
    await userEvent.selectOptions(await screen.findByLabelText(/Asset type/), "api");
    await userEvent.type(screen.getByLabelText(/^Name/), "Accounts API");
    await userEvent.type(screen.getByLabelText(/Technology/), "Go, Postgres");
    await userEvent.click(screen.getByRole("button", { name: "Add asset" }));
    expect(await screen.findByText("Technology 2: Must be a single line.")).toBeInTheDocument();
    expect(screen.getByText("Please fix the highlighted fields.")).toBeInTheDocument();
  });
});
