import { act, renderHook, waitFor } from "@testing-library/react";

import { useApi } from "../hooks/useApi";

describe("useApi", () => {
  it("ignores a slow response for a key that is no longer current", async () => {
    const resolvers: Record<string, (v: string) => void> = {};
    const fetcher = (key: string) => () => new Promise<string>((r) => (resolvers[key] = r));
    const { result, rerender } = renderHook(({ k }) => useApi(k, fetcher(k)), { initialProps: { k: "a" } });
    rerender({ k: "b" });
    await act(async () => resolvers.a!("A (stale)"));
    expect(result.current.data).toBeUndefined();
    expect(result.current.loading).toBe(true);
    await act(async () => resolvers.b!("B"));
    expect(result.current.data).toBe("B");
    expect(result.current.loading).toBe(false);
  });

  it("keepPrevious shows the last good data while the next key loads", async () => {
    let n = 0;
    const { result, rerender } = renderHook(({ k }) => useApi(k, async () => `v${++n}`, { keepPrevious: true }), {
      initialProps: { k: "x" },
    });
    await waitFor(() => expect(result.current.data).toBe("v1"));
    rerender({ k: "y" });
    expect(result.current.data).toBe("v1");
    await waitFor(() => expect(result.current.data).toBe("v2"));
  });

  it("does nothing for a null key", () => {
    const fetcher = vi.fn(async () => "x");
    const { result } = renderHook(() => useApi(null, fetcher));
    expect(fetcher).not.toHaveBeenCalled();
    expect(result.current.loading).toBe(false);
  });
});
