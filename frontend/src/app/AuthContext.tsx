import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { Navigate, useLocation } from "react-router";

import { ACCOUNT_GATE_EVENT, ApiError, UNAUTHORIZED_EVENT } from "../api/client";
import { auth } from "../api/endpoints";
import type { Me, MfaChallenge } from "../api/types";

type Status = "loading" | "anonymous" | "authenticated" | "error";

interface AuthCtx {
  status: Status;
  me: Me | undefined;
  error: ApiError | undefined;
  /** Resolves with a challenge when the account uses two-step sign-in. */
  login: (email: string, password: string) => Promise<MfaChallenge | null>;
  completeMfa: (challenge: string, code: string) => Promise<void>;
  logout: () => Promise<void>;
  retry: () => void;
  /** Re-read who is signed in (after a password change, for example). */
  refresh: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ status: Status; me?: Me; error?: ApiError }>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const ctrl = new AbortController();
    auth
      .me(ctrl.signal)
      .then((me) => setState({ status: "authenticated", me }))
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        if (e instanceof ApiError && e.status === 401) setState({ status: "anonymous" });
        else setState({ status: "error", error: e instanceof ApiError ? e : undefined });
      });
    return () => ctrl.abort();
  }, [attempt]);

  // Any 401 from any request (expired/revoked session) signs the UI out.
  useEffect(() => {
    const onUnauthorized = () => setState({ status: "anonymous" });
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  // An account check started mid-session (two-step sign-in now required, a
  // new temporary password): re-read the account so the app shows the screen
  // that resolves it instead of an error on every page.
  useEffect(() => {
    let inFlight = false;
    const onGate = () => {
      if (inFlight) return;
      inFlight = true;
      auth
        .me()
        .then((me) => setState({ status: "authenticated", me }))
        .catch(() => undefined)
        .finally(() => {
          inFlight = false;
        });
    };
    window.addEventListener(ACCOUNT_GATE_EVENT, onGate);
    return () => window.removeEventListener(ACCOUNT_GATE_EVENT, onGate);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const r = await auth.login(email, password);
    if ("mfa_required" in r) return r;
    setState({ status: "authenticated", me: r });
    return null;
  }, []);

  const completeMfa = useCallback(async (challenge: string, code: string) => {
    const me = await auth.loginMfa(challenge, code);
    setState({ status: "authenticated", me });
  }, []);

  const logout = useCallback(async () => {
    try {
      await auth.logout();
    } catch {
      // Even if the server can't be reached, leave the signed-in UI. The
      // session cookie is httpOnly; it expires or is revoked server-side.
    } finally {
      setState({ status: "anonymous" });
    }
  }, []);

  const retry = useCallback(() => {
    setState({ status: "loading" });
    setAttempt((n) => n + 1);
  }, []);

  const refresh = useCallback(async () => {
    const me = await auth.me();
    setState({ status: "authenticated", me });
  }, []);

  return (
    <Ctx.Provider value={{ status: state.status, me: state.me, error: state.error, login, completeMfa, logout, retry, refresh }}>
      {children}
    </Ctx.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components -- hook lives beside its provider
export function useAuth(): AuthCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth must be used inside <AuthProvider>");
  return v;
}

/** Renders children only for signed-in users; otherwise redirects to /login. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { status, error, retry } = useAuth();
  const location = useLocation();
  if (status === "loading") {
    return (
      <div className="flex h-full items-center justify-center text-sm text-ink-muted" aria-busy="true">
        Checking your session…
      </div>
    );
  }
  if (status === "error") {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 text-sm" role="alert">
        <p className="text-ink">{error?.message ?? "Unable to reach VULNEX."}</p>
        <button type="button" onClick={retry} className="font-medium text-accent hover:underline">
          Try again
        </button>
      </div>
    );
  }
  if (status === "anonymous") {
    const next = location.pathname + location.search;
    return <Navigate to={`/login${next !== "/" ? `?next=${encodeURIComponent(next)}` : ""}`} replace />;
  }
  return <>{children}</>;
}
