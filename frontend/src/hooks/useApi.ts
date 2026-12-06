import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

import { ApiError } from "../api/client";

export interface ApiState<T> {
  /** Data for the current key (or the last good data, with keepPrevious). */
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

interface Settled<T> {
  key: string;
  nonce: number;
  data?: T;
  error?: ApiError;
}

/**
 * Runs `fetcher` whenever `key` changes (or `reload` is called), aborting the
 * previous request so a slow response can never overwrite a newer one.
 *
 * State is only set from the request's own callbacks, and loading/data are
 * *derived* from whether the settled result belongs to the current key — so
 * a result for an old key (e.g. another workspace) is never shown as current.
 * `keepPrevious` keeps the last successful data visible while a new key loads;
 * callers must check that data still belongs to what they are showing.
 */
export function useApi<T>(
  key: string | null,
  fetcher: (signal: AbortSignal) => Promise<T>,
  { keepPrevious = false }: { keepPrevious?: boolean } = {},
): ApiState<T> {
  const fetcherRef = useRef(fetcher);
  useLayoutEffect(() => {
    fetcherRef.current = fetcher;
  });

  const [nonce, setNonce] = useState(0);
  const [settled, setSettled] = useState<Settled<T> | null>(null);
  const [lastGood, setLastGood] = useState<T>();

  useEffect(() => {
    if (key === null) return;
    const ctrl = new AbortController();
    fetcherRef
      .current(ctrl.signal)
      .then((data) => {
        if (ctrl.signal.aborted) return;
        setSettled({ key, nonce, data });
        setLastGood(data);
      })
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        setSettled({ key, nonce, error: e instanceof ApiError ? e : new ApiError(0, "unknown", "Unexpected error.") });
      });
    return () => ctrl.abort();
  }, [key, nonce]);

  const current = settled && settled.key === key && settled.nonce === nonce ? settled : null;
  const reload = useCallback(() => setNonce((n) => n + 1), []);

  return {
    data: current ? current.data : keepPrevious && key !== null ? lastGood : undefined,
    error: current?.error,
    loading: key !== null && current === null,
    reload,
  };
}
