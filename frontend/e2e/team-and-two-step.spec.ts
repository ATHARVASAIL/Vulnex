import { USERS, expect, signIn, signInAs, test, totp, unique } from "./helpers";

test("a new account: temporary password, own password, two-step sign-in", async ({ page, browser }) => {
  test.setTimeout(120_000);
  const email = `${unique("e2e").replace(/\s/g, "-")}@acme.test`;
  const ownPassword = "my own e2e passphrase 2026";

  // The administrator creates the account; the password is generated and shown once.
  await signInAs(page, USERS.admin);
  await page.goto("/team");
  await page.getByRole("button", { name: /New user/ }).click();
  const dlg = page.getByRole("dialog", { name: "New user" });
  await dlg.getByLabel(/E-mail/).fill(email);
  await dlg.getByLabel(/Full name/).fill("Erin Endtoend");
  await dlg.getByRole("button", { name: "Create user" }).click();
  const shown = page.getByRole("dialog", { name: "Temporary password" });
  const temp = (await shown.getByLabel("Temporary password").innerText()).trim();
  await shown.getByRole("button", { name: "Done" }).click();

  // The new person must choose their own password before anything else.
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const erin = await ctx.newPage();
  await signIn(erin, { email, password: temp });
  await expect(erin.getByRole("heading", { name: "Choose your own password" })).toBeVisible();
  await erin.getByLabel("Temporary password").fill(temp);
  await erin.getByLabel("New password", { exact: true }).fill(ownPassword);
  await erin.getByLabel("Confirm new password").fill(ownPassword);
  await erin.getByRole("button", { name: /Update password/ }).click();
  await expect(erin.getByText("Security Overview")).toBeVisible();

  // Two-step sign-in from Settings.
  await erin.goto("/settings");
  await erin.getByRole("button", { name: /Set up two-step sign-in/ }).click();
  const setup = erin.getByRole("dialog", { name: "Set up two-step sign-in" });
  await setup.getByLabel("Password").fill(ownPassword);
  await setup.getByRole("button", { name: /Continue/ }).click();
  await expect(setup.getByRole("img", { name: /QR code/ })).toBeVisible();
  const secret = (await setup.getByLabel("Setup key").innerText()).replace(/\s/g, "");
  await setup.getByLabel("Code from the app").fill(totp(secret));
  await setup.getByRole("button", { name: /Turn on two-step sign-in/ }).click();
  await expect(setup.getByRole("list", { name: "Recovery codes" }).getByRole("listitem")).toHaveCount(10);
  const recovery = (await setup.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").first().innerText()).trim();
  await setup.getByRole("button", { name: "I've saved these codes" }).click();
  await expect(erin.getByText("10 of 10")).toBeVisible();

  // Signing in now takes a code; a recovery code works once.
  await erin.getByRole("button", { name: "Sign out", exact: true }).click();
  await signIn(erin, { email, password: ownPassword });
  await expect(erin.getByRole("heading", { name: "Two-step sign-in" })).toBeVisible();
  await erin.getByLabel("Code").fill(totp(secret, 1)); // the code used at setup can't be reused
  await erin.getByRole("button", { name: "Verify" }).click();
  await expect(erin.getByText("Security Overview")).toBeVisible();
  await erin.getByRole("button", { name: "Sign out", exact: true }).click();
  await signIn(erin, { email, password: ownPassword });
  await erin.getByRole("button", { name: "Use a recovery code" }).click();
  await erin.getByLabel("Recovery code").fill(recovery);
  await erin.getByRole("button", { name: "Verify" }).click();
  await expect(erin.getByText("Security Overview")).toBeVisible();
  await ctx.close();

  // The administrator sees it on the team page and in the audit log.
  await page.goto("/team?tab=audit");
  await expect(page.getByText(/turned on two-step sign-in/).first()).toBeVisible();
});
