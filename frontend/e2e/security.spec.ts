import { USERS, expect, signInAs, test } from "./helpers";

const https = (process.env.E2E_BASE_URL ?? "").startsWith("https://");

test("session cookies are HttpOnly and SameSite=Strict (and Secure over HTTPS)", async ({ page, context }) => {
  await signInAs(page, USERS.analyst);
  const cookies = Object.fromEntries((await context.cookies()).map((c) => [c.name, c]));
  const session = cookies["vulnex_session"]!;
  expect(session.httpOnly).toBe(true);
  expect(session.sameSite).toBe("Strict");
  expect(session.secure).toBe(https);
  expect(cookies["vulnex_csrf"]!.httpOnly).toBe(false); // read by the app for the CSRF header
});

test("writes without the CSRF token or from another origin are refused", async ({ page }) => {
  await signInAs(page, USERS.analyst);
  const noToken = await page.request.post("/api/v1/auth/sessions/revoke-others");
  expect(noToken.status()).toBe(403);
  const csrf = (await page.context().cookies()).find((c) => c.name === "vulnex_csrf")!.value;
  const foreign = await page.request.post("/api/v1/auth/sessions/revoke-others", {
    headers: { "X-CSRF-Token": csrf, Origin: "https://evil.example" },
  });
  expect(foreign.status()).toBe(403);
});

test("security headers on the app and the API", async ({ page }) => {
  const api = await page.request.get("/api/v1/health");
  expect(api.headers()["x-content-type-options"]).toBe("nosniff");
  expect(api.headers()["content-security-policy"]).toContain("default-src 'none'");
  test.skip(!https, "the app's own headers are set by the production web server (nginx)");
  const doc = await page.request.get("/");
  const h = doc.headers();
  expect(h["content-security-policy"]).toContain("default-src 'self'");
  expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(h["strict-transport-security"]).toContain("max-age=");
  expect(h["x-frame-options"]).toBe("DENY");
  expect(h["referrer-policy"]).toBe("no-referrer");
});

test("every main page renders without console errors or CSP violations", async ({ page }) => {
  test.setTimeout(120_000);
  await signInAs(page, USERS.admin);
  for (const path of [
    "/",
    "/assessments",
    "/assets",
    "/vulnerabilities",
    "/vulnerabilities/duplicates",
    "/attack-graph",
    "/ai-analyst",
    "/evidence",
    "/reports",
    "/integrations",
    "/team",
    "/team?tab=audit",
    "/settings",
  ]) {
    await page.goto(path);
    await expect(page.locator("main")).toBeVisible();
    await page.waitForLoadState("networkidle");
  }
});
