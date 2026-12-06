import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { filenameFrom } from "../api/client";
import type { ReportArtifact, ReportCatalog, ReportDetail, ReportFinding, ReportPreview, ReportSection, ReportSummary } from "../api/types";
import { App } from "../app/App";
import { BUILT_PHASE, MODULES } from "../app/modules";
import { ALL_PERMS, NO_PERMS, REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();

const CATALOG: ReportCatalog = {
  types: [
    {
      key: "technical_vapt",
      label: "Technical VAPT Report",
      description: "The full technical report.",
      sections: [],
      selects: "Open, confirmed, retest-required and accepted-risk findings; false positives never.",
    },
    {
      key: "retest",
      label: "Retest Report",
      description: "Retested findings.",
      sections: [],
      selects: "Fixed, closed and retest-required findings.",
    },
  ],
  sections: [],
  finding_fields: {
    description: "Description",
    reproduction_steps: "Reproduction steps",
    business_impact: "Business impact",
    remediation: "Remediation",
  },
  formats: ["pdf", "docx", "xlsx"],
  limits: {},
};

function section(key: ReportSection["key"], over: Partial<ReportSection> = {}): ReportSection {
  const titles: Record<string, string> = {
    cover: "Cover page",
    executive_summary: "Executive summary",
    methodology: "Assessment methodology",
    statistics: "Vulnerability statistics",
    evidence: "Technical evidence",
  };
  const kind = key === "cover" ? "cover" : key === "statistics" ? "data" : key === "evidence" ? "part" : "narrative";
  return {
    key,
    title: titles[key] ?? key,
    default_title: titles[key] ?? key,
    kind,
    help: `Help for ${key}.`,
    enabled: true,
    body: null,
    default_body: key === "methodology" ? "Testing followed OWASP." : null,
    source: key === "methodology" ? "template" : null,
    ai_analysis_id: null,
    ai_reviewed: null,
    ai_types: key === "executive_summary" ? ["executive_summary"] : [],
    ...over,
  };
}

function finding(over: Partial<ReportFinding> = {}): ReportFinding {
  return {
    id: "v-1",
    finding_ref: "VX-0001",
    title: "IDOR in orders",
    severity: "high",
    status: "open",
    cvss_score: 8.1,
    asset_name: "portal.example.test",
    position: 0,
    excluded: null,
    overrides: {},
    evidence: [
      {
        id: "e-1",
        title: "Orders request",
        evidence_type: "http_request",
        kind: "text",
        restricted: false,
        selected: true,
        via_finding_ref: null,
      },
      { id: "e-2", title: "Database dump", evidence_type: "log", kind: "text", restricted: true, selected: false, via_finding_ref: null },
      {
        id: "e-3",
        title: "Scanner request",
        evidence_type: "http_request",
        kind: "text",
        restricted: false,
        selected: false,
        via_finding_ref: "VX-0009",
      },
    ],
    evidence_total: 3,
    ...over,
  };
}

function summary(over: Partial<ReportSummary> = {}): ReportSummary {
  return {
    id: "r-1",
    assessment_id: "a-1",
    assessment_name: "Portal Web VAPT",
    report_type: "technical_vapt",
    type_label: "Technical VAPT Report",
    title: "Portal VAPT — technical report",
    status: "draft",
    version: 3,
    findings_count: 1,
    artifacts_count: 0,
    created_at: now,
    created_by: "Tom Tester",
    updated_at: now,
    updated_by: "Tom Tester",
    finalized_at: null,
    finalized_by: null,
    ...over,
  };
}

function detail(over: Partial<ReportDetail> = {}): ReportDetail {
  return {
    ...summary(),
    settings: {
      client_name: "Globex Bank",
      prepared_by: "Acme",
      prepared_for: null,
      classification: "Confidential",
      report_date: "2026-12-04",
      document_version: "1.0",
      include_images: true,
      evidence_chars: 3000,
      assets_scope: "findings",
    },
    sections: [section("cover"), section("executive_summary"), section("methodology"), section("statistics"), section("evidence")],
    findings: [finding()],
    permissions: { edit: true, finalize: true, reopen: true, delete: true, export: true, issue: true, restricted: true },
    warnings: [],
    blockers: [],
    unreviewed_ai: 0,
    contains_restricted: false,
    assessment_findings: 4,
    changed_since_final: false,
    ...over,
  };
}

function artifact(over: Partial<ReportArtifact> = {}): ReportArtifact {
  return {
    id: "art-1",
    report_id: "r-1",
    format: "pdf",
    filename: "portal-vapt-v3-draft.pdf",
    size_bytes: 52_000,
    sha256: "b".repeat(64),
    report_version: 3,
    report_status: "draft",
    findings_count: 1,
    contains_restricted: false,
    generated_at: now,
    generated_by: "Tom Tester",
    can_download: true,
    can_delete: true,
    ...over,
  };
}

const base = (perms = ALL_PERMS) => ({
  "/workspaces": () => ({ body: [REAL] }),
  "GET /assessments": () => ({ body: { items: [assessmentDetail({ permissions: perms })], total: 1, page: 1, page_size: 100 } }),
  "GET /reportforge/catalog": () => ({ body: CATALOG }),
});

const editorRoutes = (d: ReportDetail = detail(), extra = {}) => ({
  ...base(),
  "GET /reports/r-1": () => ({ body: d }),
  "GET /reports/r-1/artifacts": () => ({ body: [] }),
  ...extra,
});

describe("Phase 10 — ReportForge", () => {
  it("is built", () => {
    expect(BUILT_PHASE).toBeGreaterThanOrEqual(10);
    expect(MODULES.find((m) => m.key === "reportforge")?.phase).toBeLessThanOrEqual(BUILT_PHASE);
  });

  it("reads file names from Content-Disposition", () => {
    expect(filenameFrom(`attachment; filename="a_b.pdf"; filename*=UTF-8''a%E2%80%94b.pdf`)).toBe("a—b.pdf");
    expect(filenameFrom('attachment; filename="plain.xlsx"')).toBe("plain.xlsx");
    expect(filenameFrom(`attachment; filename*=UTF-8''%E0%A4%A`)).toBeUndefined();
    expect(filenameFrom(null)).toBeUndefined();
  });

  it("lists one assessment's reports with filters in the URL", async () => {
    const calls = mockApi({
      ...base(),
      "GET /assessments/a-1/reports": () => ({
        body: {
          items: [summary({ artifacts_count: 2 }), summary({ id: "r-2", title: "Retest", status: "final" })],
          total: 2,
          page: 1,
          page_size: 25,
        },
      }),
    });
    renderAt("/reports?assessment=a-1&status=draft&type=retest");
    expect(await screen.findByRole("link", { name: "Portal VAPT — technical report" })).toHaveAttribute("href", "/reports/r-1");
    expect(within(screen.getByRole("table")).getByText("Final")).toBeInTheDocument();
    await waitFor(() => {
      const call = calls.filter((u) => u.pathname.endsWith("/assessments/a-1/reports")).pop()!;
      expect(call.searchParams.get("status")).toBe("draft");
      expect(call.searchParams.get("report_type")).toBe("retest");
    });
  });

  it("hides report creation from read-only roles", async () => {
    mockApi({ ...base(NO_PERMS), "GET /assessments/a-1/reports": () => ({ body: { items: [], total: 0, page: 1, page_size: 25 } }) });
    renderAt("/reports?assessment=a-1");
    expect(await screen.findByText("No reports yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /New report/ })).not.toBeInTheDocument();
    expect(screen.getByText(/reviewers approve them/)).toBeInTheDocument();
  });

  it("creates a report of the chosen type and opens it", async () => {
    const calls = mockApi({
      ...editorRoutes(detail({ report_type: "retest", type_label: "Retest Report" })),
      "GET /assessments/a-1/reports": () => ({ body: { items: [], total: 0, page: 1, page_size: 25 } }),
      "POST /reports": () => ({ status: 201, body: detail({ report_type: "retest" }) }),
    });
    renderAt("/reports?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: /New report/ }));
    const d = within(await screen.findByRole("dialog", { name: "New report" }));
    await userEvent.click(d.getByText("Retest Report"));
    expect(d.getByText(/Fixed, closed and retest-required findings/)).toBeInTheDocument();
    await userEvent.type(d.getByLabelText("Title"), "Q4 retest");
    await userEvent.click(d.getByLabelText(/Suggest findings/));
    await userEvent.click(d.getByRole("button", { name: "Create report" }));
    expect(await screen.findByRole("heading", { name: /Portal VAPT — technical report/ })).toBeInTheDocument();
    const post = calls.records!.find((r) => r.method === "POST")!;
    expect(post.body).toEqual({ assessment_id: "a-1", report_type: "retest", title: "Q4 retest", select_findings: false });
  });

  it("edits sections and saves them with the version they started from", async () => {
    const calls = mockApi(editorRoutes(detail(), { "PATCH /reports/r-1": () => ({ body: detail({ version: 4 }) }) }));
    renderAt("/reports/r-1");
    const body = await screen.findByLabelText("Text of Executive summary");
    expect(screen.getByLabelText("Text of Assessment methodology")).toHaveAttribute("placeholder", "Testing followed OWASP.");
    expect(screen.queryByLabelText("Include Cover page")).not.toBeInTheDocument();
    await userEvent.type(body, "Two serious weaknesses.");
    // An AI draft can't be inserted over unsaved edits.
    expect(screen.getByRole("button", { name: /Insert AI draft/ })).toBeDisabled();
    await userEvent.click(screen.getByLabelText("Include Assessment methodology"));
    await userEvent.click(screen.getByRole("button", { name: "Move Vulnerability statistics up" }));
    await userEvent.click(screen.getByRole("button", { name: "Save sections" }));
    await waitFor(() => expect(calls.records!.some((r) => r.method === "PATCH")).toBe(true));
    const patch = calls.records!.find((r) => r.method === "PATCH")!.body as {
      base_version: number;
      sections: { key: string; enabled: boolean; body: string | null }[];
    };
    expect(patch.base_version).toBe(3);
    expect(patch.sections.map((s) => s.key)).toEqual(["cover", "executive_summary", "statistics", "methodology", "evidence"]);
    expect(patch.sections.find((s) => s.key === "executive_summary")!.body).toBe("Two serious weaknesses.");
    expect(patch.sections.find((s) => s.key === "methodology")!.enabled).toBe(false);
    await waitFor(() => expect(screen.getByRole("button", { name: "Save sections" })).toBeDisabled());
  });

  it("inserts an AI draft and requires its review", async () => {
    const drafted = detail({
      version: 4,
      unreviewed_ai: 1,
      blockers: ["1 AI draft(s) have not been reviewed."],
      sections: [
        section("cover"),
        section("executive_summary", { body: "Access-control weaknesses…", source: "ai", ai_reviewed: false, ai_analysis_id: "an-1" }),
        section("methodology"),
        section("statistics"),
        section("evidence"),
      ],
    });
    const calls = mockApi(
      editorRoutes(detail(), {
        "GET /reports/r-1/ai-options": () => ({
          body: [
            {
              id: "an-1",
              analysis_type: "executive_summary",
              created_at: now,
              created_by: "Tom Tester",
              summary: "Access-control weaknesses.",
              finding_refs: ["VX-0001"],
            },
          ],
        }),
        "POST /reports/r-1/ai-draft": () => ({ body: drafted }),
      }),
    );
    renderAt("/reports/r-1");
    await userEvent.click(await screen.findByRole("button", { name: /Insert AI draft/ }));
    const d = within(await screen.findByRole("dialog", { name: /AI draft for/ }));
    expect(d.getByText(/can't be approved as final until you mark every AI draft as reviewed/)).toBeInTheDocument();
    await userEvent.click(d.getByRole("button", { name: "Use as draft" }));
    expect(await screen.findByText("AI draft · needs review")).toBeInTheDocument();
    const post = calls.records!.find((r) => r.method === "POST")!;
    expect(post.body).toEqual({ base_version: 3, analysis_id: "an-1", section: "executive_summary" });
    expect(screen.getByRole("button", { name: /Approve as final/ })).toBeDisabled();
    expect(screen.getByText("Before it can be final")).toBeInTheDocument();
    expect(screen.getByLabelText("I have reviewed this AI draft")).not.toBeChecked();
  });

  it("moves through the workflow by permission and recovers from a conflict", async () => {
    let version = 3;
    const calls = mockApi(
      editorRoutes(detail(), {
        "GET /reports/r-1": () => ({ body: detail({ version }) }),
        "POST /reports/r-1/status": () => ({
          status: 409,
          body: {
            error: {
              code: "conflict",
              message: "The report was changed by Lea since you opened it (version 4, yours 3). Reload it and make your change again.",
            },
          },
        }),
      }),
    );
    renderAt("/reports/r-1");
    await userEvent.click(await screen.findByRole("button", { name: "Send for review" }));
    expect(await screen.findByText(/changed by Lea since you opened it/)).toBeInTheDocument();
    version = 4;
    await userEvent.click(screen.getByRole("button", { name: /Reload the report/ }));
    expect(await screen.findByText(/version 4/)).toBeInTheDocument();
    expect(calls.filter((u) => u.pathname.endsWith("/reports/r-1")).length).toBeGreaterThanOrEqual(2);
  });

  it("locks a final report and asks for a reason to reopen it", async () => {
    const calls = mockApi(
      editorRoutes(
        detail({ status: "final", finalized_at: now, finalized_by: "Rae Reviewer", permissions: { ...detail().permissions, edit: false } }),
        {
          "POST /reports/r-1/status": () => ({ body: detail({ version: 4 }) }),
        },
      ),
    );
    renderAt("/reports/r-1");
    expect(await screen.findByText(/This report is final and locked/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save sections" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete report" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Reopen" }));
    const d = within(await screen.findByRole("dialog", { name: "Reopen the final report" }));
    expect(d.getByRole("button", { name: "Reopen" })).toBeDisabled();
    await userEvent.type(d.getByLabelText(/Reason/), "Client asked for a new section.");
    await userEvent.click(d.getByRole("button", { name: "Reopen" }));
    await waitFor(() => expect(screen.getByText("Reopened as a draft.")).toBeInTheDocument());
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({
      base_version: 3,
      status: "draft",
      note: "Client asked for a new section.",
    });
  });

  it("adds findings, chooses evidence and rewords text for this report only", async () => {
    const calls = mockApi(
      editorRoutes(detail(), {
        "GET /reports/r-1/finding-options": () => ({
          body: {
            items: [
              {
                id: "v-1",
                finding_ref: "VX-0001",
                title: "IDOR in orders",
                severity: "high",
                status: "open",
                asset_name: null,
                in_report: true,
                blocked: null,
              },
              {
                id: "v-2",
                finding_ref: "VX-0002",
                title: "SQL injection",
                severity: "critical",
                status: "open",
                asset_name: null,
                in_report: false,
                blocked: null,
              },
              {
                id: "v-3",
                finding_ref: "VX-0003",
                title: "Banner",
                severity: "low",
                status: "false_positive",
                asset_name: null,
                in_report: false,
                blocked: "false positive",
              },
            ],
            total: 3,
            page: 1,
            page_size: 20,
          },
        }),
        "POST /reports/r-1/findings": () => ({ body: detail({ version: 4 }) }),
        "POST /reports/r-1/findings/v-1/evidence": () => ({ body: detail({ version: 4 }) }),
        "PUT /reports/r-1/findings/v-1/overrides/remediation": () => ({ body: detail({ version: 4 }) }),
      }),
    );
    renderAt("/reports/r-1?tab=findings");
    await userEvent.click(await screen.findByRole("button", { name: /Add findings/ }));
    const d = within(await screen.findByRole("dialog", { name: "Add findings" }));
    const rows = await d.findAllByRole("checkbox");
    expect(rows[0]).toBeDisabled(); // already in the report
    expect(rows[2]).toBeDisabled(); // false positive
    expect(d.getByText("false positive")).toBeInTheDocument();
    await userEvent.click(rows[1]!);
    await userEvent.click(d.getByRole("button", { name: "Add 1 finding" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ base_version: 3, add: ["v-2"] });

    await userEvent.click(screen.getByRole("button", { name: /IDOR in orders/ }));
    expect(screen.getByText(/from merged duplicate VX-0009/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("checkbox", { name: /Scanner request/ }));
    await waitFor(() =>
      expect(calls.records!.find((r) => r.url.pathname.endsWith("/evidence"))!.body).toEqual({ base_version: 4, add: ["e-3"] }),
    );
    const remediation = screen.getAllByRole("button", { name: "Reword for this report" })[3]!;
    await userEvent.click(remediation);
    await userEvent.type(screen.getByLabelText("Remediation for VX-0001"), "Use the shared ownership check.");
    await userEvent.click(screen.getByRole("button", { name: "Save wording" }));
    await waitFor(() =>
      expect(calls.records!.find((r) => r.method === "PUT")!.body).toEqual({ base_version: 4, text: "Use the shared ownership check." }),
    );
  });

  it("asks before removing a finding that has report wording", async () => {
    const reworded = finding({
      overrides: { remediation: { text: "Use the shared check.", source: "analyst", ai_analysis_id: null, reviewed: true } },
    });
    const plain = finding({ id: "v-2", finding_ref: "VX-0002", title: "SQL injection", overrides: {} });
    const calls = mockApi(
      editorRoutes(detail({ findings: [reworded, plain] }), { "POST /reports/r-1/findings": () => ({ body: detail({ version: 4 }) }) }),
    );
    renderAt("/reports/r-1?tab=findings");
    await userEvent.click(await screen.findByRole("button", { name: "Remove VX-0001" }));
    const d = within(await screen.findByRole("dialog", { name: "Remove VX-0001" }));
    expect(d.getByText(/drops that wording and its evidence choice/)).toBeInTheDocument();
    await userEvent.click(d.getByRole("button", { name: "Keep it" }));
    expect(calls.records!.some((r) => r.method === "POST")).toBe(false);
    // Without report wording there is nothing to lose: removed at once.
    await userEvent.click(screen.getByRole("button", { name: "Remove VX-0002" }));
    await waitFor(() => expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ base_version: 3, remove: ["v-2"] }));
  });

  it("locks restricted evidence for people who may not reveal it", async () => {
    mockApi(editorRoutes(detail({ permissions: { ...detail().permissions, restricted: false } })));
    renderAt("/reports/r-1?tab=findings");
    await userEvent.click(await screen.findByRole("button", { name: /IDOR in orders/ }));
    expect(screen.getByRole("checkbox", { name: /Database dump/ })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: /Orders request/ })).toBeEnabled();
  });

  it("shows the preview as text, never as markup", async () => {
    const preview: ReportPreview = {
      meta: {
        title: '<img src=x onerror="alert(1)">',
        type_label: "Technical VAPT Report",
        status_label: "Draft",
        classification: "Confidential",
        client: "Globex",
        report_date: "2026-12-04",
        document_version: "1.0",
        watermark: true,
      },
      sections: [
        { key: "cover", title: "Cover page", kind: "cover", blocks: [], ai: false },
        {
          key: "executive_summary",
          title: "Executive summary",
          kind: "narrative",
          blocks: [{ kind: "p", text: "<b>Bold?</b>" }],
          ai: true,
        },
      ],
      parts: [],
      findings: [],
      excluded: [],
      stats: {
        total: 0,
        by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        severity_labels: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Informational" },
      },
      risk: { by_priority: {}, note: "" },
      assets: [],
      paths: { items: [], total: 0, capped: false },
      remediation: [],
      retest: [],
      key_figures: "This report covers 0 findings.",
      conclusion_figures: "",
      ai_note: "Parts of this report were drafted with the help of an AI assistant.",
      contains_restricted: false,
      warnings: ["Evidence “Shot”: the image could not be read."],
    };
    mockApi(editorRoutes(detail(), { "GET /reports/r-1/preview": () => ({ body: preview }) }));
    const { container } = renderAt("/reports/r-1?tab=preview");
    expect(await screen.findByText('<img src=x onerror="alert(1)">')).toBeInTheDocument();
    expect(screen.getByText("<b>Bold?</b>")).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText(/not final. Exported files are marked as such/)).toBeInTheDocument();
    expect(screen.getByText(/the image could not be read/)).toBeInTheDocument();
    expect(screen.getByText(/drafted with the help of an AI assistant/)).toBeInTheDocument();
  });

  it("downloads now, issues files and reports a busy server", async () => {
    const saved: string[] = [];
    URL.createObjectURL = vi.fn(() => "blob:report");
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(this.download);
    });
    let busy = false;
    const calls = mockApi(
      editorRoutes(detail(), {
        "GET /reports/r-1/artifacts": () => ({ body: [artifact()] }),
        "POST /reports/r-1/artifacts": () => ({
          status: 201,
          body: artifact({ id: "art-2", format: "xlsx", filename: "portal-vapt-v3-draft.xlsx" }),
        }),
      }),
    );
    const inner = globalThis.fetch;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/render") || url.includes("/download")) {
        if (busy)
          return new Response(
            JSON.stringify({ error: { code: "rate_limited", message: "Other reports are being generated right now. Try again shortly." } }),
            { status: 429 },
          );
        return new Response(new Blob(["%PDF-1.4"]), {
          status: 200,
          headers: {
            "Content-Type": "application/pdf",
            "Content-Disposition": `attachment; filename="r.pdf"; filename*=UTF-8''portal-vapt-v3-draft.pdf`,
          },
        });
      }
      return inner(input, init);
    }) as typeof fetch;

    renderAt("/reports/r-1?tab=files");
    expect(await screen.findByText("portal-vapt-v3-draft.pdf")).toBeInTheDocument();
    expect(screen.getByText(/SHA-256 bbbbbbbbbbbbbbbb/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /^PDF/ }));
    await waitFor(() => expect(saved).toEqual(["portal-vapt-v3-draft.pdf"]));
    await userEvent.click(screen.getByRole("button", { name: /Issue Excel/ }));
    expect(await screen.findByText("Issued portal-vapt-v3-draft.xlsx.")).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ format: "xlsx" });
    busy = true;
    await userEvent.click(screen.getByRole("button", { name: /^Word/ }));
    expect(await screen.findByText(/being generated right now/)).toBeInTheDocument();
    click.mockRestore();
  });

  it("lets demo visitors download the sample report but not issue files", async () => {
    mockApi(
      editorRoutes(
        detail({
          permissions: { edit: false, finalize: false, reopen: false, delete: false, export: true, issue: false, restricted: false },
        }),
      ),
    );
    renderAt("/reports/r-1?tab=files");
    expect(await screen.findByRole("button", { name: /^PDF/ })).toBeEnabled();
    expect(screen.getByText(/download the sample report instead/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Issue PDF/ })).not.toBeInTheDocument();
    expect(screen.queryByText("Issued files")).not.toBeInTheDocument();
  });

  it("explains why a restricted report can't be exported", async () => {
    mockApi(editorRoutes(detail({ contains_restricted: true, permissions: { ...detail().permissions, restricted: false } })));
    renderAt("/reports/r-1?tab=files");
    expect(await screen.findByText(/only people who may reveal evidence can export it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Issue PDF/ })).not.toBeInTheDocument();
  });

  it("keeps unsaved edits across tabs and holds status changes until they are saved", async () => {
    let version = 3;
    const calls = mockApi(
      editorRoutes(detail(), {
        // Saving settings changes the version but leaves the sections alone.
        "PATCH /reports/r-1": (_u: URL, init?: RequestInit) => {
          const body = JSON.parse(String(init?.body)) as { settings?: unknown };
          version += 1;
          return { body: detail({ version, title: body.settings ? "Renamed" : "Portal VAPT — technical report" }) };
        },
      }),
    );
    renderAt("/reports/r-1");
    await userEvent.type(await screen.findByLabelText("Text of Executive summary"), "Unsaved words.");
    const review = screen.getByRole("button", { name: "Send for review" });
    expect(review).toBeDisabled();
    expect(review).toHaveAttribute("title", "Save or undo your unsaved changes first.");
    expect(screen.getByRole("button", { name: /Approve as final/ })).toBeDisabled();

    // The export tab says it works from the saved version.
    await userEvent.click(screen.getByRole("tab", { name: /Export/ }));
    expect(await screen.findByText(/unsaved changes in another tab/)).toBeInTheDocument();

    // Back on Sections, the text is still there.
    await userEvent.click(screen.getByRole("tab", { name: /Sections/ }));
    expect(screen.getByLabelText("Text of Executive summary")).toHaveValue("Unsaved words.");

    // Undo releases the status actions.
    await userEvent.click(screen.getAllByRole("button", { name: "Undo changes" })[0]!);
    await waitFor(() => expect(screen.getByRole("button", { name: "Send for review" })).toBeEnabled());
    expect(calls.records!.filter((r) => r.method === "PATCH")).toHaveLength(0);
  });

  it("carries section edits over a settings save and saves them on the new version", async () => {
    let version = 3;
    const calls = mockApi(
      editorRoutes(detail(), {
        "PATCH /reports/r-1": (_u: URL, init?: RequestInit) => {
          const body = JSON.parse(String(init?.body)) as { sections?: { key: string; body: string | null }[] };
          version += 1;
          const sections = [
            section("cover"),
            section("executive_summary"),
            section("methodology"),
            section("statistics"),
            section("evidence"),
          ];
          const own = body.sections?.find((x) => x.key === "executive_summary")?.body;
          if (own) sections[1] = section("executive_summary", { body: own, source: "analyst" });
          return { body: detail({ version, sections }) };
        },
      }),
    );
    renderAt("/reports/r-1");
    await userEvent.type(await screen.findByLabelText("Text of Executive summary"), "Kept.");
    await userEvent.click(screen.getByRole("tab", { name: /Settings/ }));
    const client = await screen.findByLabelText("Client");
    await userEvent.clear(client);
    await userEvent.type(client, "Initech");
    await userEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save settings" })).toBeDisabled());
    await userEvent.click(screen.getByRole("tab", { name: /Sections/ }));
    expect(screen.getByLabelText("Text of Executive summary")).toHaveValue("Kept.");
    await userEvent.click(screen.getByRole("button", { name: "Save sections" }));
    await waitFor(() => expect(calls.records!.filter((r) => r.method === "PATCH")).toHaveLength(2));
    const second = calls.records!.filter((r) => r.method === "PATCH")[1]!.body as { base_version: number };
    expect(second.base_version).toBe(4);
    await waitFor(() => expect(screen.getByRole("button", { name: "Save sections" })).toBeDisabled());
    expect(screen.getByLabelText("Text of Executive summary")).toHaveValue("Kept.");
  });

  it("copies the template text in for editing and goes back to it", async () => {
    mockApi(editorRoutes());
    renderAt("/reports/r-1");
    const box = await screen.findByLabelText("Text of Assessment methodology");
    expect(box).toHaveValue("");
    await userEvent.click(screen.getByRole("button", { name: /Edit the template text/ }));
    expect(box).toHaveValue("Testing followed OWASP.");
    await userEvent.click(screen.getByRole("button", { name: /Use the template text/ }));
    expect(box).toHaveValue("");
    expect(screen.getByRole("button", { name: "Save sections" })).toBeDisabled();
  });

  it("says when only part of a finding's evidence is listed", async () => {
    mockApi(editorRoutes(detail({ findings: [finding({ evidence_total: 40 })] })));
    renderAt("/reports/r-1?tab=findings");
    await userEvent.click(await screen.findByRole("button", { name: /VX-0001/, expanded: false }));
    expect(await screen.findByText(/Showing 3 of 40/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /All evidence in the Evidence Library/ })).toHaveAttribute(
      "href",
      "/evidence?assessment=a-1&finding=v-1",
    );
  });

  it("marks a final report whose content changed since approval", async () => {
    const preview = {
      meta: {
        title: "Portal",
        type_label: "Technical VAPT Report",
        status_label: "Final, changed since approval",
        classification: "Confidential",
        client: "Globex",
        report_date: "2026-12-04",
        document_version: "1.0",
        watermark: true,
        changed_since_final: true,
      },
      sections: [],
      parts: [],
      findings: [],
      excluded: [],
      stats: { total: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, severity_labels: {} },
      risk: { by_priority: {}, note: "" },
      assets: [],
      paths: { items: [], total: 0, capped: false },
      remediation: [],
      retest: [],
      key_figures: "",
      conclusion_figures: "",
      ai_note: null,
      contains_restricted: false,
      warnings: ["The findings or evidence changed after this report was approved as final on 2026-12-05."],
    };
    const behind = "The findings or evidence behind this final report changed after it was approved on 2026-12-05.";
    mockApi(
      editorRoutes(detail({ status: "final", changed_since_final: true, warnings: [behind] }), {
        "GET /reports/r-1/preview": () => ({ body: preview }),
      }),
    );
    renderAt("/reports/r-1?tab=preview");
    expect(await screen.findByText(/Changed since it was approved as final/)).toBeInTheDocument();
    expect(screen.getByText(/changed after this report was approved/)).toBeInTheDocument();
    expect(screen.queryByText(/— not final/)).not.toBeInTheDocument();
    expect(screen.getByText(behind)).toBeInTheDocument(); // above the tabs, on every tab
    expect(screen.getByText(/This report is final and locked/)).toBeInTheDocument();
  });
});
