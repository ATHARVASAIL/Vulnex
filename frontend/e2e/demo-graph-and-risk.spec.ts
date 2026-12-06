import { USERS, expect, signInAs, test } from "./helpers";

test("the demo workspace: dashboard, attack graph and risk, read-only", async ({ page }) => {
  await signInAs(page, USERS.analyst);
  await page.getByLabel("Workspace").selectOption({ label: "Demo Workspace (sample data) — demo" });
  await expect(page.getByText("Sample data", { exact: true })).toBeVisible();
  const ws = await page.getByLabel("Workspace").inputValue();
  const list = await (await page.request.get("/api/v1/assessments", { params: { workspace_id: ws, page_size: 50 } })).json();
  // The demo assessment with a drawn graph.
  let withGraph = "";
  for (const a of list.items as { id: string }[]) {
    const g = await (await page.request.get(`/api/v1/assessments/${a.id}/graph`)).json();
    if (g.nodes.length) {
      withGraph = a.id;
      break;
    }
  }
  expect(withGraph, "a demo assessment with an attack graph").not.toBe("");

  await page.goto(`/attack-graph?assessment=${withGraph}`);
  await expect(page.locator(".react-flow").first()).toBeVisible();
  await expect(page.getByText(/Potential attack paths/).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /Build from assessment data/ })).toHaveCount(0);

  await page.goto(`/vulnerabilities/risk?assessment=${withGraph}`);
  await expect(page.getByText(/not CVSS/).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /Recalculate and save/ })).toHaveCount(0);
});
