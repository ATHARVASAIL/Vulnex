import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { apiPost } from "../api/client";
import { App } from "../app/App";
import { safeNext } from "../lib/nav";
import { validateAssessment, EMPTY } from "../features/assessments/validation";
import { ANALYST_ME, ME, NO_PERMS, REAL, assessmentDetail, dashboard, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );

const anon = { "/auth/me": () => ({ status: 401, body: { error: { code: "unauthorized", message: "Sign in to continue." } } }) };
const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "/workspaces/ws-real/assessments": () => ({ body: [] }),
  "/dashboard": () => ({ body: dashboard() }),
};
const page = (items: unknown[]) => ({ body: { items, total: items.length, page: 1, page_size: 20 } });

beforeEach(() => {
  window.localStorage.clear();
  document.cookie = "vulnex_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
});

describe("authentication", () => {
  it("redirects anonymous users to sign-in and returns them afterwards", async () => {
    let signedIn = false;
    const calls = mockApi({
      ...base,
      "/auth/me": () => (signedIn ? { body: ME } : anon["/auth/me"]()),
      "POST /auth/login": (_u, init) => {
        const b = JSON.parse(String(init?.body));
        if (b.password !== "right password here") {
          return { status: 401, body: { error: { code: "unauthorized", message: "Invalid email or password, or the account is temporarily locked." } } };
        }
        signedIn = true;
        return { body: ME };
      },
      "GET /assessments": () => page([]),
    });
    renderAt("/assessments?status=planned");
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Email"), "ada@acme.test");
    await userEvent.type(screen.getByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByText(/temporarily locked/)).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    await userEvent.type(screen.getByLabelText("Password"), "right password here");
    await userEvent.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByRole("heading", { name: "Assessments" })).toBeInTheDocument();
    const listCall = calls.filter((u) => u.pathname.endsWith("/assessments")).at(-1)!;
    expect(listCall.searchParams.getAll("status")).toEqual(["planned"]);
  });

  it("rejects open redirects after sign-in", () => {
    expect(safeNext("/assessments/1")).toBe("/assessments/1");
    for (const bad of ["//evil.example", "/\\evil.example", "https://evil.example", "javascript:alert(1)", null, "/login"]) {
      expect(safeNext(bad)).toBe("/");
    }
  });

  it("a 401 on any request (expired session) returns to sign-in", async () => {
    mockApi({ ...base, "/dashboard": () => ({ status: 401, body: { error: { code: "unauthorized", message: "Sign in to continue." } } }) });
    renderAt("/");
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  });

  it("sign out revokes the session and shows sign-in", async () => {
    const calls = mockApi({ ...base, "POST /auth/logout": () => ({ status: 204, body: null }) });
    renderAt("/");
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(calls.records!.some((c) => c.method === "POST" && c.url.pathname.endsWith("/auth/logout"))).toBe(true);
  });

  it("sends the CSRF cookie as a header on writes only", async () => {
    document.cookie = "vulnex_csrf=tok%3D123";
    const calls = mockApi({ "POST /x": () => ({ body: {} }) });
    await apiPost("/x", { a: 1 });
    expect(calls.records![0]!.headers["X-CSRF-Token"]).toBe("tok=123");
  });
});

describe("assessments", () => {
  it("lists assessments and hides creation from users without permission", async () => {
    mockApi({ ...base, "/auth/me": () => ({ body: ANALYST_ME }), "GET /assessments": () => page([assessmentDetail()]) });
    renderAt("/assessments");
    expect(await screen.findByRole("link", { name: "Portal Web VAPT" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /new assessment/i })).not.toBeInTheDocument();
    expect(screen.getByText(/showing assessments you are a member of/)).toBeInTheDocument();
  });

  it("validates the form locally before calling the API", async () => {
    expect(validateAssessment(EMPTY)).toMatchObject({ name: expect.any(String), client_name: expect.any(String), assessment_type: expect.any(String) });
    expect(validateAssessment({ ...EMPTY, name: "a", client_name: "b", assessment_type: "api", start_date: "2026-12-02", end_date: "2026-12-01" })).toEqual({
      end_date: "End date must be on or after the start date.",
    });
    const calls = mockApi({ ...base });
    renderAt("/assessments/new");
    await userEvent.click(await screen.findByRole("button", { name: "Create assessment" }));
    expect(screen.getByText("Name is required.")).toBeInTheDocument();
    expect(screen.getByLabelText(/Assessment name/)).toHaveAttribute("aria-invalid", "true");
    expect(calls.records!.some((c) => c.method === "POST")).toBe(false);
  });

  it("creates an assessment and shows server-side conflicts", async () => {
    let attempt = 0;
    const calls = mockApi({
      ...base,
      "POST /assessments": () =>
        ++attempt === 1
          ? { status: 409, body: { error: { code: "conflict", message: "An assessment with this name already exists in this workspace." } } }
          : { status: 201, body: assessmentDetail({ id: "a-new", name: "New one" }) },
      "GET /assessments/a-new": () => ({ body: assessmentDetail({ id: "a-new", name: "New one" }) }),
      "/activity": () => page([]),
      "/users": () => ({ body: [] }),
    });
    renderAt("/assessments/new");
    await userEvent.type(await screen.findByLabelText(/Assessment name/), "New one");
    await userEvent.type(screen.getByLabelText(/Client or organization/), "Acme");
    await userEvent.selectOptions(screen.getByLabelText(/Assessment type/), "api");
    await userEvent.click(screen.getByRole("button", { name: "Create assessment" }));
    expect(await screen.findByText(/already exists/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Create assessment" }));
    expect(await screen.findByRole("heading", { name: "New one" })).toBeInTheDocument();
    const post = calls.records!.filter((c) => c.method === "POST").at(-1)!;
    expect(post.body).toMatchObject({ name: "New one", client_name: "Acme", assessment_type: "api", application_name: null });
  });

  it("maps server field errors onto the form", async () => {
    mockApi({
      ...base,
      "POST /assessments": () => ({
        status: 422,
        body: { error: { code: "validation_failed", message: "Request validation failed.", details: [{ loc: ["body", "client_name"], msg: "Value error, too long" }] } },
      }),
    });
    renderAt("/assessments/new");
    await userEvent.type(await screen.findByLabelText(/Assessment name/), "X");
    await userEvent.type(screen.getByLabelText(/Client or organization/), "Y");
    await userEvent.selectOptions(screen.getByLabelText(/Assessment type/), "api");
    await userEvent.click(screen.getByRole("button", { name: "Create assessment" }));
    expect(await screen.findByText("too long")).toBeInTheDocument();
  });

  it("edit sends only the fields that changed", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
      "PATCH /assessments/a-1": () => ({ body: assessmentDetail({ name: "Renamed" }) }),
      "/activity": () => page([]),
      "/users": () => ({ body: [] }),
    });
    renderAt("/assessments/a-1/edit");
    const name = await screen.findByLabelText(/Assessment name/);
    await userEvent.clear(name);
    await userEvent.type(name, "Renamed");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(calls.records!.some((c) => c.method === "PATCH")).toBe(true));
    expect(calls.records!.find((c) => c.method === "PATCH")!.body).toEqual({ name: "Renamed" });
  });

  it("read-only users see no edit, delete or member controls", async () => {
    mockApi({
      ...base,
      "GET /assessments/a-1": () => ({
        body: assessmentDetail({ my_role: "observer", permissions: NO_PERMS }),
      }),
      "/activity": () => page([]),
    });
    renderAt("/assessments/a-1");
    expect(await screen.findByText(/Read-only/)).toBeInTheDocument();
    const main = screen.getByRole("main");
    for (const name of [/edit/i, /delete/i, /add/i, /remove/i]) {
      expect(within(main).queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  it("delete requires typing the exact name", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
      "DELETE /assessments/a-1": () => ({ status: 204, body: null }),
      "GET /assessments": () => page([]),
      "/activity": () => page([]),
      "/users": () => ({ body: [] }),
    });
    renderAt("/assessments/a-1");
    await userEvent.click(await screen.findByRole("button", { name: /delete/i }));
    const dialog = screen.getByRole("dialog");
    const confirm = within(dialog).getByRole("button", { name: "Delete permanently" });
    expect(confirm).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/Type the assessment name/), "Portal Web vapt");
    expect(confirm).toBeDisabled();
    await userEvent.clear(within(dialog).getByLabelText(/Type the assessment name/));
    await userEvent.type(within(dialog).getByLabelText(/Type the assessment name/), "Portal Web VAPT");
    await userEvent.click(confirm);
    expect(await screen.findByRole("heading", { name: "Assessments" })).toBeInTheDocument();
    expect(calls.records!.some((c) => c.method === "DELETE")).toBe(true);
  });

  it("adds a member chosen from the workspace directory", async () => {
    const calls = mockApi({
      ...base,
      "GET /assessments/a-1": () => ({ body: assessmentDetail() }),
      "POST /assessments/a-1/members": () => ({ status: 201, body: [] }),
      "/activity": () => page([]),
      "/users": () => ({
        body: [
          { ...ME.user },
          { id: "u-tom", email: "tom@acme.test", full_name: "Tom Tester", role: "security_analyst", is_active: true, last_login_at: null },
        ],
      }),
    });
    renderAt("/assessments/a-1");
    const select = await screen.findByLabelText("Add a team member");
    await waitFor(() => expect(within(select).getAllByRole("option")).toHaveLength(2)); // placeholder + Tom (Ada already a member)
    await userEvent.selectOptions(select, "u-tom");
    await userEvent.selectOptions(screen.getByLabelText("Role"), "reviewer");
    await userEvent.click(screen.getByRole("button", { name: /^add$/i }));
    await waitFor(() => expect(calls.records!.some((c) => c.method === "POST" && c.url.pathname.endsWith("/members"))).toBe(true));
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({ user_id: "u-tom", role: "reviewer" });
  });
});

describe("settings", () => {
  it("validates and changes the password", async () => {
    const calls = mockApi({
      ...base,
      "/auth/sessions": () => ({ body: [{ id: "s1", created_at: new Date().toISOString(), last_seen_at: new Date().toISOString(), ip_address: "127.0.0.1", user_agent: "Firefox", current: true }] }),
      "POST /auth/change-password": () => ({ status: 204, body: null }),
    });
    renderAt("/settings");
    expect(await screen.findByText("This session")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /sign out other sessions/i })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Current password"), "old password value");
    await userEvent.type(screen.getByLabelText("New password"), "a new long passphrase");
    await userEvent.type(screen.getByLabelText("Confirm new password"), "a different passphrase");
    await userEvent.click(screen.getByRole("button", { name: /update password/i }));
    expect(screen.getByText("Passwords do not match.")).toBeInTheDocument();
    await userEvent.clear(screen.getByLabelText("Confirm new password"));
    await userEvent.type(screen.getByLabelText("Confirm new password"), "a new long passphrase");
    await userEvent.click(screen.getByRole("button", { name: /update password/i }));
    expect(await screen.findByText(/Password changed/)).toBeInTheDocument();
    expect(calls.records!.find((c) => c.method === "POST")!.body).toEqual({
      current_password: "old password value",
      new_password: "a new long passphrase",
    });
  });
});
