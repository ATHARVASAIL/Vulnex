import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { apiPost, readCookie } from "../api/client";
import { App } from "../app/App";
import { ANALYST_ME, ME, REAL, assessmentDetail, dashboard, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "/workspaces/ws-real/assessments": () => ({ body: [] }),
  "/dashboard": () => ({ body: dashboard() }),
};
const csrfFail = { status: 403, body: { error: { code: "csrf_failed", message: "Missing or invalid CSRF token." } } };

beforeEach(() => window.localStorage.clear());

describe("phase 2 review regressions", () => {
  it("recovers from a lost CSRF cookie by refreshing it and retrying once", async () => {
    let attempts = 0;
    const calls = mockApi({
      "POST /x": () => (++attempts === 1 ? csrfFail : { body: { ok: true } }),
    });
    await expect(apiPost("/x", {})).resolves.toEqual({ ok: true });
    expect(calls.records!.map((c) => `${c.method} ${c.url.pathname}`)).toEqual([
      "POST /api/v1/x",
      "GET /api/v1/auth/me",
      "POST /api/v1/x",
    ]);
  });

  it("does not loop when CSRF keeps failing", async () => {
    const calls = mockApi({ "POST /x": () => csrfFail });
    await expect(apiPost("/x", {})).rejects.toMatchObject({ code: "csrf_failed" });
    expect(calls.records!.filter((c) => c.method === "POST")).toHaveLength(2);
  });

  it("treats a malformed CSRF cookie as missing instead of crashing", () => {
    document.cookie = "vulnex_csrf=%E0%A4%A";
    expect(readCookie("vulnex_csrf")).toBeUndefined();
    document.cookie = "vulnex_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
  });

  it("signs out of the UI even if the logout request fails", async () => {
    mockApi({ ...base, "POST /auth/logout": () => ({ status: 500, body: { error: { code: "internal_error", message: "boom" } } }) });
    renderAt("/");
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  });

  it("users without create permission get an explanation, not a form", async () => {
    mockApi({ ...base, "/auth/me": () => ({ body: ANALYST_ME }) });
    renderAt("/assessments/new");
    expect(await screen.findByText(/Only administrators and security managers/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Assessment name/)).not.toBeInTheDocument();
  });

  it("adding a Viewer forces the observer role", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
      "POST /assessments/a-1/members": () => ({ status: 201, body: [] }),
      "/activity": () => ({ body: { items: [], total: 0, page: 1, page_size: 20 } }),
      "/users": () => ({
        body: [
          { ...ME.user },
          { id: "u-vic", email: "vic@acme.test", full_name: "Vic Viewer", role: "viewer", is_active: true, last_login_at: null },
        ],
      }),
    });
    renderAt("/assessments/a-1");
    const select = await screen.findByLabelText("Add a team member");
    await waitFor(() => expect(within(select).getAllByRole("option")).toHaveLength(2));
    await userEvent.selectOptions(select, "u-vic");
    expect(screen.getByLabelText("Role")).toBeDisabled();
    expect(screen.getByLabelText("Role")).toHaveValue("observer");
    await userEvent.click(screen.getByRole("button", { name: /^add$/i }));
    await waitFor(() => expect(calls.records!.some((c) => c.method === "POST")).toBe(true));
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ user_id: "u-vic", role: "observer" });
  });

  it("dialogs focus their input, not the close button", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
      "/activity": () => ({ body: { items: [], total: 0, page: 1, page_size: 20 } }),
      "/users": () => ({ body: [] }),
    });
    renderAt("/assessments/a-1");
    await userEvent.click(await screen.findByRole("button", { name: /delete/i }));
    expect(screen.getByLabelText(/Type the assessment name/)).toHaveFocus();
  });
});
