import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type { Me, TeamUserDetail } from "../api/types";
import { App } from "../app/App";
import { BUILT_PHASE } from "../app/modules";
import { ME, OPTIONS, REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const now = new Date().toISOString();
const page = <T,>(items: T[]) => ({ items, total: items.length, page: 1, page_size: 25 });
const base = {
  "/workspaces": () => ({ body: [REAL] }),
  "GET /workspaces/ws-real/assessments": () => ({ body: OPTIONS }),
  "GET /notifications/unread-count": () => ({ body: { unread: 0 } }),
  "GET /assessments": () => ({ body: page([assessmentDetail()]) }),
  "GET /workspaces/ws-real/dashboard": () => ({ status: 503, body: { error: { code: "x", message: "not in this test" } } }),
};
const unauthorized = { status: 401, body: { error: { code: "unauthorized", message: "Sign in to continue." } } };

function tomDetail(over: Partial<TeamUserDetail> = {}): TeamUserDetail {
  return {
    id: "u-tom",
    email: "tom@acme.test",
    full_name: "Tom Tester",
    role: "security_analyst",
    is_active: true,
    last_login_at: now,
    created_at: now,
    must_change_password: false,
    mfa_enabled: true,
    locked: false,
    assessments: 1,
    open_findings: 0,
    password_changed_at: now,
    active_sessions: 2,
    memberships: [],
    overdue_findings: 0,
    permissions: { edit: true, deactivate: true, reset_password: true, sign_out: true, assign: true, reset_mfa: true },
    ...over,
  };
}

describe("Phase 12: two-step sign-in", () => {
  it("is the built phase", () => {
    expect(BUILT_PHASE).toBe(12);
  });

  it("asks for a code after the password, and signs in once it is right", async () => {
    let signedIn = false;
    const calls = mockApi({
      ...base,
      "/auth/me": () => (signedIn ? { body: ME } : unauthorized),
      "POST /auth/login": () => ({ body: { mfa_required: true, challenge: "c".repeat(43), expires_in_seconds: 300 } }),
      "POST /auth/login/mfa": (_u, init) => {
        const { code } = JSON.parse(String(init!.body));
        if (code !== "246810")
          return { status: 401, body: { error: { code: "unauthorized", message: "That code didn't work. Check it and try again." } } };
        signedIn = true;
        return { body: ME };
      },
    });
    renderAt("/assessments");
    await userEvent.type(await screen.findByLabelText("Email"), "ada@acme.test");
    await userEvent.type(screen.getByLabelText("Password"), "right password here");
    await userEvent.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByRole("heading", { name: "Two-step sign-in" })).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Code"), "111111");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That code didn't work");
    expect(screen.getByLabelText("Code")).toHaveValue("");
    await userEvent.type(screen.getByLabelText("Code"), "246810");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Assessments" })).toBeInTheDocument();
    const step = calls.records!.filter((c) => c.url.pathname.endsWith("/auth/login/mfa")).at(-1)!;
    expect(step.body).toEqual({ challenge: "c".repeat(43), code: "246810" });
  });

  it("accepts a recovery code, and starts over when the challenge expired", async () => {
    let expired = true;
    const calls = mockApi({
      ...base,
      "/auth/me": () => unauthorized,
      "POST /auth/login": () => ({ body: { mfa_required: true, challenge: "d".repeat(43), expires_in_seconds: 300 } }),
      "POST /auth/login/mfa": () =>
        expired
          ? { status: 401, body: { error: { code: "unauthorized", message: "This sign-in has expired. Enter your password again." } } }
          : { body: ME },
    });
    renderAt("/");
    await userEvent.type(await screen.findByLabelText("Email"), "ada@acme.test");
    await userEvent.type(screen.getByLabelText("Password"), "right password here");
    await userEvent.click(screen.getByRole("button", { name: /sign in/i }));
    await userEvent.click(await screen.findByRole("button", { name: "Use a recovery code" }));
    await userEvent.type(screen.getByLabelText("Recovery code"), "ABCD-EFGH-JKLM-NPQR");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    // Expired: back to the password form, with the reason.
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("expired");
    const sent = calls.records!.find((c) => c.url.pathname.endsWith("/auth/login/mfa"))!.body as { code: string };
    expect(sent.code).toBe("ABCD-EFGH-JKLM-NPQR");
    expired = false;
  });

  it("sets it up from Settings: password, QR code, a code, then the recovery codes", async () => {
    let enabled = false;
    const codes = Array.from({ length: 10 }, (_, i) => `AAAA-BBBB-CCCC-DDD${"23456789AB"[i]}`);
    const calls = mockApi({
      ...base,
      "GET /auth/sessions": () => ({ body: [] }),
      "GET /auth/mfa": () => ({
        body: {
          enabled,
          enabled_at: enabled ? now : null,
          recovery_codes_left: enabled ? 10 : 0,
          required_by_workspace: false,
          available: true,
        },
      }),
      "POST /auth/mfa/setup": (_u, init) =>
        JSON.parse(String(init!.body)).password === "my password 2026"
          ? {
              body: {
                secret: "ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567",
                otpauth_uri: "otpauth://totp/VULNEX%3Aada%40acme.test?secret=X",
                qr_svg_data_uri: "data:image/svg+xml;base64,PHN2Zy8+",
              },
            }
          : {
              status: 422,
              body: {
                error: {
                  code: "validation_failed",
                  message: "Current password is incorrect.",
                  details: [{ loc: ["body", "password"], msg: "Incorrect password." }],
                },
              },
            },
      "POST /auth/mfa/enable": () => {
        enabled = true;
        return { body: { recovery_codes: codes } };
      },
    });
    renderAt("/settings");
    await userEvent.click(await screen.findByRole("button", { name: /Set up two-step sign-in/ }));
    const dlg = screen.getByRole("dialog", { name: "Set up two-step sign-in" });
    await userEvent.type(within(dlg).getByLabelText("Password"), "wrong");
    await userEvent.click(within(dlg).getByRole("button", { name: /Continue/ }));
    expect(await within(dlg).findByText("Incorrect password.")).toBeInTheDocument();
    await userEvent.clear(within(dlg).getByLabelText("Password"));
    await userEvent.type(within(dlg).getByLabelText("Password"), "my password 2026");
    await userEvent.click(within(dlg).getByRole("button", { name: /Continue/ }));
    expect(await within(dlg).findByRole("img", { name: /QR code/ })).toHaveAttribute("src", "data:image/svg+xml;base64,PHN2Zy8+");
    expect(within(dlg).getByLabelText("Setup key")).toHaveTextContent("ABCD EFGH");
    await userEvent.click(within(dlg).getByRole("button", { name: /Turn on two-step sign-in/ }));
    expect(within(dlg).getByText("Enter the 6-digit code from the app.")).toBeInTheDocument(); // checked locally first
    await userEvent.type(within(dlg).getByLabelText("Code from the app"), "135 790");
    await userEvent.click(within(dlg).getByRole("button", { name: /Turn on two-step sign-in/ }));
    const list = await within(dlg).findByRole("list", { name: "Recovery codes" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(10);
    expect(calls.records!.find((c) => c.url.pathname.endsWith("/auth/mfa/enable"))!.body).toEqual({ code: "135790" });
    await userEvent.click(within(dlg).getByRole("button", { name: "I've saved these codes" }));
    expect(await screen.findByText("10 of 10")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Turn off/ })).toBeInTheDocument();
  });

  it("shows only the setup while the workspace requires it", async () => {
    const me: Me = { ...ME, mfa_setup_required: true };
    mockApi({ ...base, "/auth/me": () => ({ body: me }), "POST /auth/logout": () => ({ status: 204, body: null }) });
    renderAt("/assessments");
    expect(await screen.findByRole("heading", { name: "Set up two-step sign-in" })).toBeInTheDocument();
    expect(screen.getByText(/requires a code from an authenticator app/)).toBeInTheDocument();
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Sign out/ }));
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  });

  it("lets an administrator reset someone's two-step sign-in after a lost phone", async () => {
    let on = true;
    const calls = mockApi({
      ...base,
      "GET /team/users/u-tom": () => ({ body: tomDetail({ mfa_enabled: on, permissions: { ...tomDetail().permissions, reset_mfa: on } }) }),
      "POST /team/users/u-tom/reset-mfa": () => {
        on = false;
        return { body: { sessions_revoked: 2 } };
      },
      "GET /audit-logs": () => ({ body: page([]) }),
      "GET /vulnerabilities": () => ({ body: { ...page([]), facets: { status: {}, severity: {} } } }),
    });
    renderAt("/team/users/u-tom");
    expect(await screen.findByText("Two-step on")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Reset two-step sign-in/ }));
    const dlg = screen.getByRole("dialog", { name: "Reset two-step sign-in" });
    expect(dlg).toHaveTextContent("lost or replaced phone");
    await userEvent.click(within(dlg).getByRole("button", { name: "Turn it off" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Two-step sign-in turned off; 2 session(s) ended.");
    await waitFor(() => expect(screen.queryByText("Two-step on")).not.toBeInTheDocument());
    expect(calls.records!.some((c) => c.method === "POST" && c.url.pathname.endsWith("/reset-mfa"))).toBe(true);
  });

  it("lets an administrator require two-step sign-in for the workspace", async () => {
    let required = false;
    const calls = mockApi({
      ...base,
      "GET /team/users": () => ({ body: page([]) }),
      "GET /team/security": () => ({ body: { require_mfa: required, people_without_mfa: 3, mfa_available: true, can_manage: true } }),
      "PATCH /team/security": (_u, init) => {
        required = JSON.parse(String(init!.body)).require_mfa;
        return { body: { require_mfa: required, people_without_mfa: 3, mfa_available: true, can_manage: true } };
      },
    });
    renderAt("/team");
    const card = (await screen.findByRole("heading", { name: "Sign-in security" })).closest("section")!;
    expect(card).toHaveTextContent("Two-step sign-in is optional.");
    expect(card).toHaveTextContent("3 active people haven't set it up.");
    await userEvent.click(within(card).getByRole("button", { name: "Require two-step sign-in" }));
    await userEvent.click(
      within(screen.getByRole("dialog", { name: "Require two-step sign-in" })).getByRole("button", { name: "Require it" }),
    );
    await waitFor(() => expect(card).toHaveTextContent("Two-step sign-in is required."));
    expect(card).toHaveTextContent("they will be asked to at their next sign-in");
    expect(calls.records!.find((c) => c.method === "PATCH")!.body).toEqual({ require_mfa: true });
  });
});
