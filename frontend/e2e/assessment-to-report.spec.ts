import { FIXTURES, USERS, expect, signInAs, test, unique } from "./helpers";

const SECRET = "probe-secret-cookie-7f3a9c";

test("assessment → scan import → finding → evidence → comment → report PDF", async ({ page }) => {
  test.setTimeout(150_000);
  const name = unique("E2E portal");
  await signInAs(page, USERS.admin);

  // Assessment
  await page.goto("/assessments/new");
  await page.getByLabel("Assessment name").fill(name);
  await page.getByLabel("Client or organization").fill("Zenith Bank");
  await page.getByLabel("Assessment type").selectOption("web_application");
  await page.getByLabel("Status").selectOption("in_progress");
  await page.getByRole("button", { name: "Create assessment" }).click();
  await expect(page.getByRole("heading", { name })).toBeVisible();
  const aid = page.url().split("/").pop()!;

  // Scanner import (file import, never a live scan)
  await page.goto(`/vulnerabilities/import?assessment=${aid}`);
  await page
    .getByLabel("File", { exact: false })
    .first()
    .setInputFiles(FIXTURES + "burp.xml");
  await page.getByRole("button", { name: /^Import$/ }).click();
  await expect(page.getByRole("heading", { name: /burp/ })).toBeVisible();

  // The findings list and one finding
  await page.goto(`/vulnerabilities?assessment=${aid}`);
  const first = page
    .getByRole("link")
    .filter({ hasText: /Cross-site|SQL|injection/i })
    .first();
  await first.click();
  await expect(page.getByRole("heading", { name: /^Reported by/ })).toBeVisible();

  // Evidence pasted with a secret: shown masked, revealed only on request
  await page.getByRole("button", { name: "Add evidence" }).click();
  const dlg = page.getByRole("dialog", { name: "Add evidence" });
  await dlg.getByRole("textbox", { name: /^Title/ }).fill("Replayed request");
  await dlg.getByLabel("Paste text").check();
  await dlg.getByRole("textbox", { name: /^Text/ }).fill(`GET /orders/2 HTTP/1.1\nHost: portal.example\nCookie: session=${SECRET}\n`);
  await dlg.getByRole("button", { name: "Add evidence" }).click();
  await expect(page.getByRole("heading", { name: "Replayed request" })).toBeVisible();
  await expect(page.locator("pre").first()).toContainText("[redacted]");
  await expect(page.locator("pre").first()).not.toContainText(SECRET);
  await page.getByRole("button", { name: "Reveal unmasked" }).click();
  await expect(page.locator("pre").first()).toContainText(SECRET);
  await expect(page.getByText("This viewing was recorded in the audit log.")).toBeVisible();
  await page.goBack();

  // A comment
  await page.getByLabel("New comment").fill("Confirmed with a second account.");
  await page.getByRole("button", { name: "Comment", exact: true }).click();
  await expect(page.getByText("Confirmed with a second account.")).toBeVisible();

  // A report, downloaded as PDF
  await page.goto("/reports");
  await page.getByLabel("Assessment").selectOption({ label: name });
  await page.getByRole("button", { name: "New report" }).click();
  const nr = page.getByRole("dialog", { name: "New report" });
  await nr.getByText("Technical VAPT Report", { exact: true }).click();
  await nr.getByLabel("Title").fill(`${name} — technical report`);
  await nr.getByRole("button", { name: "Create report" }).click();
  await expect(page.getByRole("heading", { name: `${name} — technical report` })).toBeVisible();
  await page.getByRole("tab", { name: "Export" }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: /^PDF/ }).first().click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/\.pdf$/);
  const bytes = await (await import("node:fs/promises")).readFile((await file.path())!);
  expect(bytes.subarray(0, 4).toString()).toBe("%PDF");
});
