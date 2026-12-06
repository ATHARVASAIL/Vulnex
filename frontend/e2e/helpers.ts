import { createHmac } from "node:crypto";

import { test as base, expect, type Page } from "@playwright/test";

/** Accounts created by e2e/start-stack.sh (override with E2E_*). */
export const USERS = {
  admin: { email: process.env.E2E_ADMIN_EMAIL ?? "ada@acme.test", password: process.env.E2E_ADMIN_PASSWORD ?? "admin passphrase 2026!" },
  analyst: { email: "tom@acme.test", password: "analyst passphrase 2026" },
  viewer: { email: "val@acme.test", password: "viewer passphrase 2026" },
} as const;

export const FIXTURES = new URL("../../backend/tests/fixtures/imports/", import.meta.url).pathname;

/** A name that doesn't collide with earlier runs on the same database. */
export const unique = (prefix: string) => `${prefix} ${Date.now().toString(36)}`;

/** RFC 6238 code for a base32 secret (what an authenticator app shows). */
export function totp(secretBase32: string, offsetSteps = 0): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secretBase32.replace(/[\s=]/g, "").toUpperCase();
  let bits = "";
  for (const ch of clean) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const step = BigInt(Math.floor(Date.now() / 30_000) + offsetSteps);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(step);
  const digest = createHmac("sha1", key).update(msg).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const value = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return value.toString().padStart(6, "0");
}

export async function signIn(page: Page, who: { email: string; password: string }) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(who.email);
  await page.getByLabel("Password").fill(who.password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

export async function signInAs(page: Page, who: { email: string; password: string }) {
  await signIn(page, who);
  await expect(page.getByText("Security Overview")).toBeVisible();
}

/**
 * Every journey fails on a browser console error or a Content-Security-Policy
 * violation, apart from failed requests the test itself provokes (listed with
 * `allowStatus`).
 */
export const test = base.extend<{ allowStatus: (...codes: number[]) => void; consoleProblems: string[] }>({
  consoleProblems: [
    async ({ page }, use) => {
      const problems: string[] = [];
      const allowed = new Set<number>();
      (page as Page & { __allowed?: Set<number> }).__allowed = allowed;
      page.on("console", (m) => {
        if (m.type() !== "error") return;
        const status = Number(/status of (\d{3})/.exec(m.text())?.[1] ?? 0);
        // The app asks "who am I?" before sign-in: a 401 there is expected.
        if (status === 401 && m.location().url.endsWith("/api/v1/auth/me")) return;
        if (status && allowed.has(status)) return;
        problems.push(`${m.text()} ${m.location().url}`);
      });
      page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
      await use(problems);
      expect(problems, "console errors or CSP violations").toEqual([]);
    },
    { auto: true },
  ],
  allowStatus: async ({ page }, use) => {
    await use((...codes) => {
      const set = (page as Page & { __allowed?: Set<number> }).__allowed;
      codes.forEach((c) => set?.add(c));
    });
  },
});
export { expect };
