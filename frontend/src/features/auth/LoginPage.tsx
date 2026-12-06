import { KeyRound, Lock } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";

import { ApiError } from "../../api/client";
import { useAuth } from "../../app/AuthContext";
import { Logo } from "../../components/layout/Sidebar";
import { Button } from "../../components/ui";
import { Field, TextInput } from "../../components/ui/form";
import { safeNext } from "../../lib/nav";

export function LoginPage() {
  const { status, login, completeMfa } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const next = safeNext(params.get("next"));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string>();
  const [pending, setPending] = useState(false);
  // Two-step sign-in (Phase 12): the password was right, a code is still due.
  const [challenge, setChallenge] = useState<string>();
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);

  if (status === "authenticated") return <Navigate to={next} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    if (!email.trim() || !password) {
      setError("Enter your email and password.");
      return;
    }
    setPending(true);
    try {
      const ch = await login(email.trim(), password);
      if (ch) {
        setPassword("");
        setChallenge(ch.challenge);
        return;
      }
      navigate(next, { replace: true });
    } catch (err) {
      setPassword("");
      if (err instanceof ApiError && err.status === 429) setError("Too many sign-in attempts. Wait a few minutes and try again.");
      else if (err instanceof ApiError && err.status === 401) setError(err.message);
      else if (err instanceof ApiError && err.status === 422) setError("Enter a valid email address.");
      else setError(err instanceof ApiError ? err.message : "Sign-in failed.");
    } finally {
      setPending(false);
    }
  };

  const submitCode = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    const value = code.trim();
    if (!value) {
      setError(useRecovery ? "Enter one of your recovery codes." : "Enter the 6-digit code from your app.");
      return;
    }
    setPending(true);
    try {
      await completeMfa(challenge!, value);
      navigate(next, { replace: true });
    } catch (err) {
      setCode("");
      if (err instanceof ApiError && err.status === 429) setError("Too many sign-in attempts. Wait a few minutes and try again.");
      else if (err instanceof ApiError && err.status === 401 && /expired/i.test(err.message)) {
        setChallenge(undefined);
        setError(err.message);
      } else setError(err instanceof ApiError ? err.message : "Sign-in failed.");
    } finally {
      setPending(false);
    }
  };

  if (challenge)
    return (
      <div className="flex min-h-full items-center justify-center px-4 py-12">
        <div className="w-full max-w-sm animate-fade-up">
          <div className="mb-8 flex justify-center">
            <Logo />
          </div>
          <form
            onSubmit={submitCode}
            noValidate
            className="space-y-4 rounded-xl border border-line bg-navy-900/80 p-6 shadow-card"
            aria-labelledby="mfa-title"
          >
            <div>
              <h1 id="mfa-title" className="text-lg font-semibold text-ink">
                Two-step sign-in
              </h1>
              <p className="mt-1 text-sm text-ink-muted">
                {useRecovery
                  ? "Enter one of the recovery codes you saved. Each works once."
                  : "Enter the 6-digit code your authenticator app shows for VULNEX."}
              </p>
            </div>
            {error && (
              <p role="alert" className="rounded-lg border border-sev-critical/30 bg-sev-critical/5 px-3 py-2 text-sm text-ink">
                {error}
              </p>
            )}
            <Field label={useRecovery ? "Recovery code" : "Code"} htmlFor="mfa-code">
              <TextInput
                id="mfa-code"
                autoComplete="one-time-code"
                inputMode={useRecovery ? "text" : "numeric"}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                autoFocus
                maxLength={useRecovery ? 24 : 7}
                placeholder={useRecovery ? "XXXX-XXXX-XXXX-XXXX" : "123456"}
              />
            </Field>
            <Button type="submit" variant="primary" className="w-full" disabled={pending}>
              <KeyRound size={14} /> {pending ? "Checking…" : "Verify"}
            </Button>
            <div className="flex justify-between text-xs">
              <button
                type="button"
                className="text-accent hover:underline"
                onClick={() => {
                  setUseRecovery(!useRecovery);
                  setCode("");
                  setError(undefined);
                }}
              >
                {useRecovery ? "Use the app's code instead" : "Use a recovery code"}
              </button>
              <button
                type="button"
                className="text-ink-muted hover:text-ink"
                onClick={() => {
                  setChallenge(undefined);
                  setCode("");
                  setError(undefined);
                }}
              >
                Start over
              </button>
            </div>
          </form>
        </div>
      </div>
    );

  return (
    <div className="flex min-h-full items-center justify-center px-4 py-12">
      <div className="w-full max-w-sm animate-fade-up">
        <div className="mb-8 flex justify-center">
          <Logo />
        </div>
        <form
          onSubmit={submit}
          noValidate
          className="space-y-4 rounded-xl border border-line bg-navy-900/80 p-6 shadow-card"
          aria-labelledby="login-title"
        >
          <div>
            <h1 id="login-title" className="text-lg font-semibold text-ink">
              Sign in
            </h1>
            <p className="mt-1 text-sm text-ink-muted">Use the account your administrator created for you.</p>
          </div>
          {error && (
            <p role="alert" className="rounded-lg border border-sev-critical/30 bg-sev-critical/5 px-3 py-2 text-sm text-ink">
              {error}
            </p>
          )}
          <Field label="Email" htmlFor="email">
            <TextInput
              id="email"
              type="email"
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoFocus
              maxLength={320}
            />
          </Field>
          <Field label="Password" htmlFor="password">
            <TextInput
              id="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              maxLength={128}
            />
          </Field>
          <Button type="submit" variant="primary" className="w-full" disabled={pending}>
            <Lock size={14} /> {pending ? "Signing in…" : "Sign in"}
          </Button>
        </form>
        <p className="mt-6 text-center text-xs text-ink-faint">Authorized security testing data only. All sign-ins are logged.</p>
      </div>
    </div>
  );
}
