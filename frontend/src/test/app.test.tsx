import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { App } from "../app/App";
import { BUILT_PHASE, MODULES } from "../app/modules";
import { DEMO, OPTIONS, REAL, dashboard, mockApi } from "./fixtures";

function renderAt(path = "/") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  window.localStorage.clear();
});

describe("navigation", () => {
  it("shows all eleven modules in order", async () => {
    mockApi({ "/workspaces": () => ({ body: [REAL] }), "/assessments": () => ({ body: [] }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt();
    const nav = await screen.findByRole("navigation", { name: /main/i });
    const labels = within(nav).getAllByRole("link").map((a) => a.textContent?.replace(/P\d+$/, ""));
    expect(labels).toEqual([
      "Overview", "Assessments", "Asset Intelligence", "Vulnerability Management", "Attack Graph",
      "AI Security Analyst", "Evidence Library", "ReportForge", "Integrations", "Team Management", "Settings",
    ]);
    expect(MODULES).toHaveLength(11);
  });

  it.each(MODULES.filter((m) => m.phase > BUILT_PHASE).map((m) => [m.label, m.path, m.phase] as const))(
    "%s is an honest placeholder with no dead buttons",
    async (label, path, phase) => {
      mockApi({ "/workspaces": () => ({ body: [REAL] }) });
      renderAt(path);
      const main = await screen.findByRole("main");
      expect(within(main).getByRole("heading", { name: label })).toBeInTheDocument();
      expect(within(main).getByText(`Arrives in Phase ${phase}`)).toBeInTheDocument();
      expect(within(main).queryAllByRole("button")).toHaveLength(0);
    },
  );
});

describe("dashboard", () => {
  it("renders metrics from the API", async () => {
    mockApi({ "/workspaces": () => ({ body: [REAL, DEMO] }), "/assessments": () => ({ body: OPTIONS }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt();
    expect(await screen.findByText("23")).toBeInTheDocument();
    expect(screen.getByText("19 active · 2 informational")).toBeInTheDocument();
    expect(screen.getByText("portal.acme.test")).toBeInTheDocument();
    expect(screen.getByText("Logged VX-0001 “SQL injection”")).toBeInTheDocument();
    expect(screen.getByText("Docs API")).toBeInTheDocument();
    expect(screen.queryByText(/Demo workspace\./)).not.toBeInTheDocument();
  });

  it("clicking a severity card refetches with that filter", async () => {
    const calls = mockApi({ "/workspaces": () => ({ body: [REAL] }), "/assessments": () => ({ body: OPTIONS }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt();
    await screen.findByText("23");
    const critical = screen.getAllByRole("button", { pressed: false }).find((b) => b.textContent?.startsWith("Critical3"));
    await userEvent.click(critical!);
    await waitFor(() => {
      const last = calls.filter((u) => u.pathname.endsWith("/dashboard")).at(-1)!;
      expect(last.searchParams.getAll("severity")).toEqual(["critical"]);
    });
  });

  it("selecting an assessment and status sends both filters", async () => {
    const calls = mockApi({ "/workspaces": () => ({ body: [REAL] }), "/assessments": () => ({ body: OPTIONS }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt();
    await screen.findByText("23");
    await userEvent.selectOptions(screen.getByLabelText("Assessment"), "a-1");
    await userEvent.selectOptions(screen.getByLabelText("Finding status"), "active");
    await waitFor(() => {
      const last = calls.filter((u) => u.pathname.endsWith("/dashboard")).at(-1)!;
      expect(last.searchParams.get("assessment_id")).toBe("a-1");
      expect(last.searchParams.getAll("status")).toEqual(["open", "confirmed", "retest_required"]);
    });
  });

  it("shows an error with retry", async () => {
    let fail = true;
    mockApi({
      "/workspaces": () => ({ body: [REAL] }),
      "/assessments": () => ({ body: [] }),
      "/dashboard": () => (fail ? { status: 500, body: { error: { code: "internal_error", message: "An unexpected error occurred.", request_id: "rid-9" } } } : { body: dashboard() }),
    });
    renderAt();
    expect(await screen.findByText("An unexpected error occurred.")).toBeInTheDocument();
    expect(screen.getByText(/rid-9/)).toBeInTheDocument();
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(await screen.findByText("23")).toBeInTheDocument();
  });

  it("labels the demo workspace and offers it from an empty real workspace", async () => {
    const empty = dashboard({
      workspace: { ...REAL, assessment_count: 0 },
      totals: { assessments: 0, assets: 0, vulnerabilities: 0, active_vulnerabilities: 0, severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
    });
    mockApi({
      "/workspaces": () => ({ body: [{ ...REAL, assessment_count: 0 }, DEMO] }),
      "/assessments": () => ({ body: [] }),
      "/dashboard": (u) => ({ body: u.pathname.includes("ws-demo") ? dashboard({}, DEMO) : empty }),
    });
    renderAt();
    expect(await screen.findByText("This workspace has no assessments yet")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /open the demo workspace/i }));
    expect(await screen.findByText(/Everything here is generated sample data/)).toBeInTheDocument();
    expect(screen.getByText("Sample data")).toBeInTheDocument();
  });
});

describe("review regressions", () => {
  const dashCalls = (calls: URL[]) => calls.filter((u) => u.pathname.endsWith("/dashboard"));

  it("Clear cancels a pending search instead of re-applying it", async () => {
    const calls = mockApi({ "/workspaces": () => ({ body: [REAL] }), "/assessments": () => ({ body: OPTIONS }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt("/?severity=high");
    await screen.findByText("23");
    const box = screen.getByLabelText("Search findings");
    await userEvent.type(box, "sqli");
    await userEvent.click(screen.getByRole("button", { name: /clear/i }));
    await new Promise((r) => setTimeout(r, 450));
    expect(box).toHaveValue("");
    const last = dashCalls(calls).at(-1)!;
    expect(last.searchParams.get("q")).toBeNull();
    expect(last.searchParams.getAll("severity")).toEqual([]);
  });

  it("debounced search reaches the API and keeps what was typed", async () => {
    const calls = mockApi({ "/workspaces": () => ({ body: [REAL] }), "/assessments": () => ({ body: OPTIONS }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt();
    await screen.findByText("23");
    const box = screen.getByLabelText("Search findings");
    await userEvent.type(box, "sql");
    await waitFor(() => expect(dashCalls(calls).at(-1)!.searchParams.get("q")).toBe("sql"));
    await userEvent.type(box, "i");
    expect(box).toHaveValue("sqli");
    await waitFor(() => expect(dashCalls(calls).at(-1)!.searchParams.get("q")).toBe("sqli"));
    expect(box).toHaveValue("sqli");
  });

  it("a stale assessment link is not queried and can be cleared", async () => {
    const calls = mockApi({ "/workspaces": () => ({ body: [REAL] }), "/assessments": () => ({ body: OPTIONS }), "/dashboard": () => ({ body: dashboard() }) });
    renderAt("/?assessment=not-in-this-workspace");
    expect(await screen.findByText(/isn't part of this workspace/)).toBeInTheDocument();
    expect(dashCalls(calls)).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Show all assessments" }));
    expect(await screen.findByText("23")).toBeInTheDocument();
    expect(dashCalls(calls).at(-1)!.searchParams.get("assessment_id")).toBeNull();
  });

  it("switching workspace drops the assessment filter and never shows the old workspace's data", async () => {
    const calls = mockApi({
      "/workspaces": () => ({ body: [REAL, DEMO] }),
      "/assessments": () => ({ body: OPTIONS }),
      "/dashboard": (u) =>
        u.pathname.includes("ws-demo")
          ? { status: 500, body: { error: { code: "internal_error", message: "Demo failed." } } }
          : { body: dashboard() },
    });
    renderAt("/?assessment=a-1");
    expect(await screen.findByText("portal.acme.test")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Workspace"), "ws-demo");
    expect(await screen.findByText("Demo failed.")).toBeInTheDocument();
    expect(screen.queryByText("portal.acme.test")).not.toBeInTheDocument();
    const demoCall = dashCalls(calls).find((u) => u.pathname.includes("ws-demo"))!;
    expect(demoCall.searchParams.get("assessment_id")).toBeNull();
  });
});
