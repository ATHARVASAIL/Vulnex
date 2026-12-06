import { defineConfig, devices } from "@playwright/test";

/**
 * Browser journeys (Phase 12). They run against a live stack: the development
 * one (e2e/start-stack.sh, http://127.0.0.1:5173) or a production one behind
 * TLS (E2E_BASE_URL=https://…). See e2e/README.md.
 */
const baseURL = process.env.E2E_BASE_URL ?? "http://127.0.0.1:5173";

export default defineConfig({
  testDir: "./e2e",
  // The journeys share one database and build on the seeded accounts.
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  retries: process.env.CI ? 1 : 0,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  outputDir: "test-results",
  use: {
    baseURL,
    ignoreHTTPSErrors: true, // a self-signed certificate in local production runs
    viewport: { width: 1440, height: 960 },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    acceptDownloads: true,
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1440, height: 960 },
        // Use an installed Chrome when browsers can't be downloaded.
        launchOptions: process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH, args: ["--no-sandbox"] } : {},
      },
    },
  ],
});
