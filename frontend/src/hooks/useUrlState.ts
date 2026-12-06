import { useCallback, useLayoutEffect, useRef } from "react";
import { useSearchParams } from "react-router";

/** Read/write list filters in the URL. Changing any filter resets `page`. */
export function useUrlState() {
  const [sp, setSp] = useSearchParams();
  // React Router's functional update doesn't queue: two changes before the
  // next render would both start from the same parameters, and the second
  // would undo the first. Build each change on the latest one instead.
  const latest = useRef(sp);
  useLayoutEffect(() => {
    latest.current = sp;
  }, [sp]);
  const get = useCallback((k: string, d = "") => sp.get(k) ?? d, [sp]);
  const getList = useCallback((k: string) => (sp.get(k) ?? "").split(",").filter(Boolean), [sp]);
  const set = useCallback(
    (patch: Record<string, string | string[] | null>) => {
      const next = new URLSearchParams(latest.current);
      for (const [k, v] of Object.entries(patch)) {
        const val = Array.isArray(v) ? v.join(",") : v;
        if (val) next.set(k, val);
        else next.delete(k);
      }
      if (!("page" in patch)) next.delete("page");
      latest.current = next;
      setSp(next, { replace: true });
    },
    [setSp],
  );
  return { get, getList, set, page: Math.max(1, Number(sp.get("page")) || 1) };
}
