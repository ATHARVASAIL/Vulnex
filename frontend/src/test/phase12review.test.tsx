import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import { ApiError, apiGet } from "../api/client";
import { App } from "../app/App";
import { ME, OPTIONS, REAL, assessmentDetail, mockApi } from "./fixtures";

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
const page = <T,>(items: T[]) => ({ items, total: items.length, page: 1, page_size: 25 });

describe("Phase 12 review", () => {
  it("shows the two-step setup screen when the workspace starts requiring it mid-session", async () => {
    let required = false;
    mockApi({
      "/workspaces": () => ({ body: [REAL] }),
      "GET /workspaces/ws-real/assessments": () => ({ body: OPTIONS }),
      "GET /notifications/unread-count": () => ({ body: { unread: 0 } }),
      "/auth/me": () => ({ body: { ...ME, mfa_setup_required: required } }),
      "GET /auth/mfa": () => ({
        body: { enabled: false, enabled_at: null, recovery_codes_left: 0, required_by_workspace: true, available: true },
      }),
      "GET /assessments": () => {
        // An administrator turned the policy on after this page was opened.
        required = true;
        return {
          status: 403,
          body: { error: { code: "mfa_setup_required", message: "Your workspace requires two-step sign-in. Set it up to continue." } },
        };
      },
    });
    renderAt("/assessments");
    expect(await screen.findByRole("heading", { name: "Set up two-step sign-in" })).toBeInTheDocument();
  });

  it("gives a readable message when an error has no JSON body (e.g. from the web server)", async () => {
    mockApi({
      "GET /assessments": () => ({ status: 413, body: "<html>413</html>" }),
      "GET /reports": () => ({ status: 502, body: "<html>bad gateway</html>" }),
    });
    await expect(apiGet("/assessments")).rejects.toThrow("The file or request is too large.");
    const err = await apiGet("/reports").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toMatch(/briefly unavailable/);
  });

  it("still lists assessments normally when no account check applies", async () => {
    mockApi({
      "/workspaces": () => ({ body: [REAL] }),
      "GET /workspaces/ws-real/assessments": () => ({ body: OPTIONS }),
      "GET /notifications/unread-count": () => ({ body: { unread: 0 } }),
      "/auth/me": () => ({ body: ME }),
      "GET /assessments": () => ({ body: page([assessmentDetail()]) }),
    });
    renderAt("/assessments");
    expect(await screen.findByRole("heading", { name: "Assessments" })).toBeInTheDocument();
  });
});
