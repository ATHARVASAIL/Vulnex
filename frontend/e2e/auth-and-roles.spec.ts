import { USERS, expect, signIn, signInAs, test } from "./helpers";

test("a wrong password gets one generic answer", async ({ page, allowStatus }) => {
  allowStatus(401);
  await signIn(page, { email: USERS.admin.email, password: "not the password at all" });
  await expect(page.getByRole("alert")).toContainText("Invalid email or password");
  await signIn(page, { email: "nobody@nowhere.test", password: "not the password at all" });
  await expect(page.getByRole("alert")).toContainText("Invalid email or password");
});

test("a viewer reads but can't change anything", async ({ page }) => {
  await signInAs(page, USERS.viewer);
  await page.goto("/assessments");
  await expect(page.getByRole("heading", { name: "Assessments" })).toBeVisible();
  await expect(page.getByRole("link", { name: /New assessment/ })).toHaveCount(0);
  await page.goto("/team");
  await expect(page.getByRole("tab", { name: /My work/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: /People/ })).toHaveCount(0);
  await page.goto("/integrations");
  await expect(page.getByRole("heading", { name: "Burp Suite" })).toBeVisible();
  await expect(page.getByRole("button", { name: /Turn off imports/ })).toHaveCount(0);
});

test("signing out ends the session", async ({ page, allowStatus }) => {
  allowStatus(401);
  await signInAs(page, USERS.analyst);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  const r = await page.request.get("/api/v1/assessments");
  expect(r.status()).toBe(401);
});
