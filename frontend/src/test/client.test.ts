import { ApiError, apiGet, buildQuery } from "../api/client";

describe("api client", () => {
  it("builds queries with repeated array params and skips empties", () => {
    expect(buildQuery({ severity: ["high", "critical"], q: "", a: undefined, b: null, bucket: "week" })).toBe(
      "?severity=high&severity=critical&bucket=week",
    );
    expect(buildQuery({})).toBe("");
  });

  it("surfaces the backend error shape as ApiError", async () => {
    globalThis.fetch = vi.fn(async () =>
      new Response(JSON.stringify({ error: { code: "not_found", message: "Workspace not found.", request_id: "r1" } }), { status: 404 }),
    ) as typeof fetch;
    const err = await apiGet("/x").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 404, code: "not_found", message: "Workspace not found.", requestId: "r1" });
  });

  it("reports network failures clearly", async () => {
    globalThis.fetch = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    }) as typeof fetch;
    await expect(apiGet("/x")).rejects.toMatchObject({ code: "network_error" });
  });
});
