import { act, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";

import type { EvidenceDetail, EvidenceItem, EvidenceLimits, EvidenceSummary, VulnerabilityDetail } from "../api/types";
import { App } from "../app/App";
import { BUILT_PHASE, MODULES } from "../app/modules";
import { checkFile, isoToLocal, localToIso } from "../features/evidence/evidenceMeta";
import { useUrlState } from "../hooks/useUrlState";
import { ALL_PERMS, NO_PERMS, REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();

const LIMITS: EvidenceLimits = {
  max_bytes: 10_000_000,
  max_text_chars: 2_000_000,
  extensions: [".gif", ".har", ".http", ".jpeg", ".jpg", ".json", ".log", ".md", ".pdf", ".png", ".txt", ".webp"],
  quota_bytes: 2_000_000_000,
  used_bytes: 1_250_000,
  type_kinds: {
    http_request: ["text"],
    http_response: ["text"],
    screenshot: ["image"],
    note: ["text"],
    log: ["text"],
    scanner_output: ["text"],
    reproduction_steps: ["text"],
    document: ["pdf", "image", "text"],
  },
  kind_extensions: {
    image: [".gif", ".jpeg", ".jpg", ".png", ".webp"],
    pdf: [".pdf"],
    text: [".har", ".http", ".json", ".log", ".md", ".txt"],
  },
};

function summary(over: Partial<EvidenceSummary> = {}): EvidenceSummary {
  return {
    id: "e-1",
    assessment_id: "a-1",
    evidence_type: "http_request",
    title: "Login request",
    kind: "text",
    finding: { id: "v-1", finding_ref: "VX-0001", title: "SQL injection in login" },
    source: "upload",
    import_id: null,
    original_filename: "login.http",
    mime_type: "text/plain",
    size_bytes: 412,
    has_file: true,
    is_sensitive: true,
    restricted: false,
    version: 2,
    captured_at: null,
    created_at: now,
    updated_at: now,
    created_by: "Tom Tester",
    relationships: 1,
    comments: 1,
    ...over,
  };
}

function detail(over: Partial<EvidenceDetail> = {}): EvidenceDetail {
  return {
    ...summary(),
    assessment_name: "Portal Web VAPT",
    description: "Replayed in Burp.",
    import_file_name: null,
    sha256: "a".repeat(64),
    updated_by: "Tom Tester",
    preview: { text: "POST /login HTTP/1.1\nCookie: session=[redacted]", chars: 48, masked: true, truncated: false, hidden: false },
    permissions: { edit: true, replace_content: true, delete: true, reveal: true, comment: true, link_graph: true },
    linked_relationships: [
      { id: "r-1", label: "Login → leads to → Admin panel", validation_status: "analyst_validated", linked_at: now, linked_by: "Lea Lead" },
    ],
    revisions: [
      {
        version: 1,
        changed_at: now,
        changed_by: "Tom Tester",
        change_note: "Linked to the finding",
        title: "Login req",
        evidence_type: "http_request",
        kind: "text",
        finding_ref: null,
        original_filename: "login.http",
        size_bytes: 400,
        has_file: true,
        has_text: true,
        restricted: false,
      },
    ],
    comments_list: [{ id: "c-1", author: "Rae Reviewer", body: "Response body missing.", created_at: now, can_delete: false }],
    ...over,
  };
}

const libraryRoutes = (items: EvidenceSummary[] = [summary()], perms = ALL_PERMS) => ({
  "/workspaces": () => ({ body: [REAL] }),
  "GET /assessments": () => ({ body: { items: [assessmentDetail({ permissions: perms })], total: 1, page: 1, page_size: 100 } }),
  "GET /assessments/a-1/evidence": () => ({ body: { items, total: items.length, page: 1, page_size: 25 } }),
  "GET /evidence/limits": () => ({ body: LIMITS }),
  "GET /vulnerabilities": () => ({
    body: { items: [{ id: "v-1", finding_ref: "VX-0001", title: "SQL injection in login" }], total: 1, page: 1, page_size: 50 },
  }),
});

describe("Phase 9 — Evidence Library", () => {
  it("is built", () => {
    expect(BUILT_PHASE).toBeGreaterThanOrEqual(9);
    expect(MODULES.find((m) => m.key === "evidence")?.phase).toBeLessThanOrEqual(BUILT_PHASE);
  });

  it("checks files before uploading and converts capture times", () => {
    const file = (name: string, size: number) => new File([new Uint8Array(size)], name);
    expect(checkFile(file("a.png", 10), "screenshot", LIMITS)).toBeUndefined();
    expect(checkFile(file("a.txt", 10), "screenshot", LIMITS)).toMatch(/can't be uploaded as this type/);
    expect(checkFile(file("a.svg", 10), "document", LIMITS)).toMatch(/\.svg can't be uploaded/);
    expect(checkFile(file("a.png", 0), "screenshot", LIMITS)).toBe("The file is empty.");
    expect(checkFile(file("a.png", 20), "screenshot", { ...LIMITS, max_bytes: 10 })).toMatch(/larger than/);
    expect(localToIso("")).toBeNull();
    expect(isoToLocal(localToIso("2026-12-01T10:30"))).toBe("2026-12-01T10:30");
  });

  it("keeps both of two filter changes made before the next render", () => {
    const wrapper = ({ children }: { children: ReactNode }) => <MemoryRouter initialEntries={["/evidence?type=screenshot&page=3"]}>{children}</MemoryRouter>;
    const { result } = renderHook(() => useUrlState(), { wrapper });
    act(() => {
      result.current.set({ type: null });
      result.current.set({ source: "import" });
    });
    expect([result.current.get("type"), result.current.get("source"), result.current.page]).toEqual(["", "import", 1]);
  });

  it("lists one assessment's evidence with filters in the URL", async () => {
    const calls = mockApi(libraryRoutes([summary(), summary({ id: "e-2", title: "Orders page", kind: "image", evidence_type: "screenshot", restricted: true, is_sensitive: false, finding: null, source: "upload" })]));
    renderAt("/evidence?assessment=a-1&type=http_request&restricted=yes");
    expect(await screen.findByRole("link", { name: "Login request" })).toHaveAttribute("href", "/evidence/e-1");
    expect(screen.getByRole("link", { name: "Orders page" })).toBeInTheDocument();
    expect(within(screen.getByRole("table")).getByText("Restricted")).toBeInTheDocument();
    expect(screen.getByText(/storage 1.3 MB of 2 GB/)).toBeInTheDocument();
    const listCall = calls.find((u) => u.pathname.endsWith("/assessments/a-1/evidence"))!;
    expect(listCall.searchParams.get("evidence_type")).toBe("http_request");
    expect(listCall.searchParams.get("restricted")).toBe("true");
    expect(listCall.searchParams.get("page_size")).toBe("25");
  });

  it("asks for an assessment first and hides upload from read-only roles", async () => {
    mockApi(libraryRoutes([], NO_PERMS));
    renderAt("/evidence");
    expect(await screen.findByText("Choose an assessment")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Assessment"), "a-1");
    expect(await screen.findByText("No evidence yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Add evidence/ })).not.toBeInTheDocument();
    expect(screen.getByText(/can view evidence but not add it/)).toBeInTheDocument();
  });

  it("uploads pasted text as multipart with the chosen finding", async () => {
    const calls = mockApi({ ...libraryRoutes([]), "POST /evidence": () => ({ status: 201, body: detail({ id: "e-9", title: "Burp request" }) }) });
    renderAt("/evidence?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: /Add evidence/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add evidence" });
    const d = within(dialog);
    // Client-side checks first: nothing is sent without a title and content.
    await userEvent.click(d.getByRole("button", { name: /Add evidence/ }));
    expect(await d.findByText("Give the evidence a title.")).toBeInTheDocument();
    expect(d.getByText("Choose a file.")).toBeInTheDocument();
    expect(calls.records!.some((r) => r.method === "POST")).toBe(false);

    await userEvent.type(d.getByLabelText(/Title/), "Burp request");
    await userEvent.click(d.getByLabelText("Paste text"));
    await userEvent.type(d.getByLabelText(/^Text/), "GET / HTTP/1.1");
    await waitFor(() => expect(d.getByRole("option", { name: "VX-0001 · SQL injection in login" })).toBeInTheDocument());
    await userEvent.selectOptions(d.getByLabelText("Finding"), "v-1");
    await userEvent.click(d.getByLabelText(/Restricted/));
    await userEvent.click(d.getByRole("button", { name: /Add evidence/ }));
    await waitFor(() => expect(screen.getByText("Added “Burp request”.")).toBeInTheDocument());
    const post = calls.records!.find((r) => r.method === "POST")!;
    const form = post.body as FormData;
    expect(form.get("assessment_id")).toBe("a-1");
    expect(form.get("evidence_type")).toBe("http_request");
    expect(form.get("title")).toBe("Burp request");
    expect(form.get("text")).toBe("GET / HTTP/1.1");
    expect(form.get("file")).toBeNull();
    expect(form.get("vulnerability_id")).toBe("v-1");
    expect(form.get("restricted")).toBe("true");
  });

  it("refuses a screenshot that isn't an image before sending it", async () => {
    const calls = mockApi(libraryRoutes([]));
    renderAt("/evidence?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: /Add evidence/ }));
    const d = within(await screen.findByRole("dialog", { name: "Add evidence" }));
    await userEvent.selectOptions(d.getByLabelText(/Type/), "screenshot");
    expect(d.queryByLabelText("Paste text")).not.toBeInTheDocument();
    await userEvent.type(d.getByLabelText(/Title/), "Shot");
    const input = d.getByLabelText(/^File/) as HTMLInputElement;
    expect(input.accept).toBe(".gif,.jpeg,.jpg,.png,.webp");
    await userEvent.upload(input, new File(["hello"], "notes.txt", { type: "text/plain" }), { applyAccept: false });
    await userEvent.click(d.getByRole("button", { name: /Add evidence/ }));
    expect(await d.findByText(/\.txt can't be uploaded as this type/)).toBeInTheDocument();
    expect(calls.records!.some((r) => r.method === "POST")).toBe(false);
  });

  it("shows a server error on the right field", async () => {
    mockApi({
      ...libraryRoutes([]),
      "POST /evidence": () => ({
        status: 422,
        body: { error: { code: "validation_error", message: "Invalid input.", details: [{ loc: ["body", "file"], msg: "The file is PNG but is named .jpg." }] } },
      }),
    });
    renderAt("/evidence?assessment=a-1");
    await userEvent.click(await screen.findByRole("button", { name: /Add evidence/ }));
    const d = within(await screen.findByRole("dialog", { name: "Add evidence" }));
    await userEvent.selectOptions(d.getByLabelText(/Type/), "screenshot");
    await userEvent.type(d.getByLabelText(/Title/), "Shot");
    await userEvent.upload(d.getByLabelText(/^File/), new File(["\x89PNG"], "shot.jpg", { type: "image/jpeg" }));
    await userEvent.click(d.getByRole("button", { name: /Add evidence/ }));
    expect(await d.findByText("The file is PNG but is named .jpg.")).toBeInTheDocument();
  });
});

describe("Phase 9 — evidence detail", () => {
  const routes = (d: EvidenceDetail = detail()) => ({
    "/workspaces": () => ({ body: [REAL] }),
    "GET /evidence/e-1": () => ({ body: d }),
    "GET /evidence/limits": () => ({ body: LIMITS }),
  });

  it("shows the masked preview, details, links, history and comments", async () => {
    mockApi(routes());
    renderAt("/evidence/e-1");
    expect(await screen.findByRole("heading", { name: "Login request" })).toBeInTheDocument();
    expect(screen.getByText(/Cookie: session=\[redacted\]/)).toBeInTheDocument();
    expect(screen.getByText(/masked for display/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Masked text/ })).toHaveAttribute("href", "/api/v1/evidence/e-1/text");
    expect(screen.getByRole("link", { name: /Original file/ })).toHaveAttribute("href", "/api/v1/evidence/e-1/file");
    expect(screen.getByRole("link", { name: "VX-0001 · SQL injection in login" })).toHaveAttribute("href", "/vulnerabilities/v-1");
    expect(screen.getByText("Login → leads to → Admin panel")).toBeInTheDocument();
    expect(screen.getByText("“Linked to the finding”")).toBeInTheDocument();
    expect(screen.getByText("Response body missing.")).toBeInTheDocument();
    expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
  });

  it("reveals unmasked text only on request and says it was audited", async () => {
    const calls = mockApi({ ...routes(), "POST /evidence/e-1/reveal": () => ({ body: { text: "Cookie: session=abc123", version: 2 } }) });
    renderAt("/evidence/e-1");
    await userEvent.click(await screen.findByRole("button", { name: /Reveal unmasked/ }));
    expect(await screen.findByText("Cookie: session=abc123")).toBeInTheDocument();
    expect(screen.getByText(/recorded in the audit log/)).toBeInTheDocument();
    expect(calls.records!.filter((r) => r.method === "POST" && r.url.pathname.endsWith("/reveal"))).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: /Mask again/ }));
    expect(screen.queryByText("Cookie: session=abc123")).not.toBeInTheDocument();
  });

  it("shows an earlier version masked and reveals that version on request", async () => {
    const calls = mockApi({
      ...routes(),
      "GET /evidence/e-1/preview": () => ({ body: { text: "Cookie: session=[redacted]", chars: 26, masked: true, truncated: false, hidden: false } }),
      "POST /evidence/e-1/reveal": () => ({ body: { text: "Cookie: session=old-secret", version: 1 } }),
    });
    renderAt("/evidence/e-1");
    await userEvent.click(await screen.findByRole("button", { name: /View version 1/ }));
    const d = within(await screen.findByRole("dialog", { name: "Version 1" }));
    expect(await d.findByText("Cookie: session=[redacted]")).toBeInTheDocument();
    await userEvent.click(d.getByRole("button", { name: /Reveal unmasked/ }));
    expect(await d.findByText("Cookie: session=old-secret")).toBeInTheDocument();
    expect(calls.find((u) => u.pathname.endsWith("/preview"))!.searchParams.get("version")).toBe("1");
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ version: 1 });
  });

  it("shows nothing of restricted evidence to someone who can't reveal it", async () => {
    mockApi(
      routes(
        detail({
          restricted: true,
          preview: { text: null, chars: 0, masked: false, truncated: false, hidden: true },
          permissions: { edit: false, replace_content: false, delete: false, reveal: false, comment: false, link_graph: false },
        }),
      ),
    );
    renderAt("/evidence/e-1");
    expect(await screen.findByText(/This evidence is restricted/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Masked text/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Original file/ })).not.toBeInTheDocument();
    for (const name of [/Edit/, /New version/, /Delete/, /Reveal/, /^Link$/, /Comment/]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: /View version/ })).not.toBeInTheDocument();
  });

  it("says comments on restricted evidence are hidden rather than showing none", async () => {
    mockApi(
      routes(
        detail({
          restricted: true,
          comments: 2,
          comments_list: [],
          description: null,
          preview: { text: null, chars: 0, masked: false, truncated: false, hidden: true },
          permissions: { edit: false, replace_content: false, delete: false, reveal: false, comment: false, link_graph: false },
        }),
      ),
    );
    renderAt("/evidence/e-1");
    expect(await screen.findByRole("heading", { name: "Comments (2)" })).toBeInTheDocument();
    expect(screen.getByText(/Comments on restricted evidence are hidden/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Description" })).not.toBeInTheDocument();
  });

  it("loads a restricted image only after a click", async () => {
    mockApi(routes(detail({ kind: "image", evidence_type: "screenshot", restricted: true, mime_type: "image/png", preview: { text: null, chars: 0, masked: false, truncated: false, hidden: false } })));
    renderAt("/evidence/e-1");
    await userEvent.click(await screen.findByRole("button", { name: /Show image/ }));
    expect(screen.getByRole("img", { name: "Login request" })).toHaveAttribute("src", "/api/v1/evidence/e-1/file?inline=true");
  });

  it("edits with a change note and sends only what changed", async () => {
    const calls = mockApi({ ...routes(), "PATCH /evidence/e-1": () => ({ body: detail({ title: "Login request (replayed)", version: 3 }) }) });
    renderAt("/evidence/e-1");
    await userEvent.click(await screen.findByRole("button", { name: /Edit/ }));
    const d = within(await screen.findByRole("dialog", { name: "Edit evidence" }));
    const title = d.getByLabelText(/Title/);
    await userEvent.clear(title);
    await userEvent.type(title, "Login request (replayed)");
    await userEvent.type(d.getByLabelText(/What changed/), "Replayed");
    await userEvent.click(d.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("heading", { name: "Login request (replayed)" })).toBeInTheDocument();
    const patch = calls.records!.find((r) => r.method === "PATCH")!;
    expect(patch.body).toEqual({ title: "Login request (replayed)", change_note: "Replayed" });
  });

  it("keeps imported evidence's finding and type fixed", async () => {
    mockApi(routes(detail({ source: "import", import_id: "i-1", import_file_name: "burp.xml", permissions: { edit: true, replace_content: false, delete: false, reveal: true, comment: true, link_graph: true } })));
    renderAt("/evidence/e-1");
    expect(await screen.findByRole("link", { name: "Imported from burp.xml" })).toHaveAttribute("href", "/imports/i-1");
    expect(screen.queryByRole("button", { name: /New version/ })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Edit/ }));
    const d = within(await screen.findByRole("dialog", { name: "Edit evidence" }));
    expect(d.getByLabelText(/Type/)).toBeDisabled();
    expect(d.getByLabelText("Finding")).toBeDisabled();
  });

  it("shows why delete was refused", async () => {
    mockApi({
      ...routes(),
      "DELETE /evidence/e-1": () => ({ status: 409, body: { error: { code: "conflict", message: "This evidence supports 1 attack-graph relationship; unlink it first." } } }),
    });
    renderAt("/evidence/e-1");
    await userEvent.click(await screen.findByRole("button", { name: /Delete/ }));
    await userEvent.click(within(await screen.findByRole("dialog", { name: "Delete evidence" })).getByRole("button", { name: "Delete evidence" }));
    expect(await screen.findByText(/unlink it first/)).toBeInTheDocument();
  });

  it("posts a comment and re-reads the evidence", async () => {
    let posted = false;
    const calls = mockApi({
      ...routes(),
      "GET /evidence/e-1": () => ({
        body: posted
          ? detail({ comments_list: [...detail().comments_list, { id: "c-2", author: "Ada Admin", body: "Added it.", created_at: now, can_delete: true }] })
          : detail(),
      }),
      "POST /evidence/e-1/comments": () => {
        posted = true;
        return { status: 201, body: { id: "c-2", author: "Ada Admin", body: "Added it.", created_at: now, can_delete: true } };
      },
    });
    renderAt("/evidence/e-1");
    await userEvent.type(await screen.findByLabelText("Add a comment"), "Added it.");
    await userEvent.click(screen.getByRole("button", { name: /Comment/ }));
    expect(await screen.findByText("Added it.")).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ body: "Added it." });
  });

  it("links the evidence to a relationship from the options list", async () => {
    const calls = mockApi({
      ...routes(),
      "GET /assessments/a-1/graph/relationship-options": () => ({
        body: {
          items: [
            { id: "r-1", label: "Login → leads to → Admin panel", validation_status: "analyst_validated", linked: true },
            { id: "r-2", label: "Admin panel → exposes → Orders", validation_status: "unverified", linked: false },
          ],
          total: 2,
          page: 1,
          page_size: 10,
        },
      }),
      "POST /graph/relationships/r-2/evidence": () => ({ body: {} }),
    });
    renderAt("/evidence/e-1");
    await userEvent.click(await screen.findByRole("button", { name: /^Link$/ }));
    const d = within(await screen.findByRole("dialog", { name: /Link to attack-graph/ }));
    const boxes = await d.findAllByRole("checkbox");
    expect(boxes[0]).toBeDisabled();
    await userEvent.click(boxes[1]!);
    await userEvent.click(d.getByRole("button", { name: "Link 1" }));
    expect(await screen.findByText("Linked to 1 relationship.")).toBeInTheDocument();
    expect(calls.records!.find((r) => r.method === "POST")!.body).toEqual({ evidence_ids: ["e-1"], note: null });
  });
});

describe("Phase 9 — evidence on a finding", () => {
  const item = (over: Partial<EvidenceItem> = {}): EvidenceItem => ({
    id: "e-1",
    evidence_type: "http_request",
    title: "Login request",
    content: "POST /login",
    masked: false,
    truncated: false,
    size_bytes: 11,
    import_id: null,
    created_at: now,
    restricted: false,
    hidden: false,
    kind: "text",
    has_file: false,
    ...over,
  });
  const finding = (over: Partial<VulnerabilityDetail> = {}) =>
    ({
      id: "v-1",
      assessment_id: "a-1",
      assessment_name: "Portal Web VAPT",
      finding_ref: "VX-0001",
      title: "SQL injection in login",
      severity: "critical",
      cvss_score: 9.8,
      cvss_version: "3.1",
      status: "open",
      source: "burp",
      first_seen_at: now,
      last_seen_at: now,
      created_at: now,
      updated_at: now,
      references: [],
      duplicates: [],
      permissions: { edit: true, triage: true, delete: true, add_evidence: true, reveal_evidence: false },
      allowed_transitions: [],
      notes_required_for: [],
      source_count: 1,
      evidence_count: 2,
      sources: [{ id: "s-1", scanner: "nuclei", scanner_ref: "t-1", import_id: "i-1", file_name: "n.jsonl", imported_at: now, has_record: true }],
      evidence: [item(), item({ id: "e-2", title: "Secret log", restricted: true, hidden: true, content: null })],
      history: [],
      ...over,
    }) as unknown as VulnerabilityDetail;
  const routes = (v = finding()) => ({
    "/workspaces": () => ({ body: [REAL] }),
    "GET /vulnerabilities/v-1": () => ({ body: v }),
    "GET /vulnerabilities/v-1/related": () => ({
      body: { possible_duplicates: [], same_endpoint: [], same_endpoint_total: 0, same_weakness: [], same_weakness_total: 0 },
    }),
    "GET /ai/status": () => ({ body: { configured: false, types: [] } }),
    "GET /assessments/a-1/ai/analyses": () => ({ body: { items: [], total: 0, page: 1, page_size: 5 } }),
    "GET /evidence/limits": () => ({ body: LIMITS }),
    "GET /vulnerabilities": () => ({ body: { items: [], total: 0, page: 1, page_size: 50 } }),
  });

  it("links to the library and hides restricted content", async () => {
    mockApi(routes());
    renderAt("/vulnerabilities/v-1");
    expect(await screen.findByText("Evidence (2)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open in library" })).toHaveAttribute("href", "/evidence?assessment=a-1&finding=v-1");
    await userEvent.click(screen.getByText("Secret log"));
    expect(screen.getByText(/This evidence is restricted/)).toBeInTheDocument();
  });

  it("opens the upload dialog with the finding chosen", async () => {
    mockApi(routes());
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: /Add evidence/ }));
    const d = within(await screen.findByRole("dialog", { name: "Add evidence" }));
    expect((d.getByLabelText("Finding") as HTMLSelectElement).value).toBe("v-1");
  });

  it("shows the scanner record masked, without reveal for people who can't", async () => {
    const calls = mockApi({
      ...routes(),
      "GET /vulnerability-sources/s-1/record": () => ({
        body: { scanner: "nuclei", scanner_ref: "t-1", text: '{\n  "password": "[redacted]"\n}', masked: true, truncated: false },
      }),
    });
    renderAt("/vulnerabilities/v-1");
    await userEvent.click(await screen.findByRole("button", { name: /View scanner record/ }));
    const d = within(await screen.findByRole("dialog", { name: "Scanner record" }));
    expect(await d.findByText(/"password": "\[redacted\]"/)).toBeInTheDocument();
    expect(d.queryByRole("button", { name: /Reveal/ })).not.toBeInTheDocument();
    expect(calls.some((u) => u.pathname.endsWith("/vulnerability-sources/s-1/record"))).toBe(true);
  });
});
