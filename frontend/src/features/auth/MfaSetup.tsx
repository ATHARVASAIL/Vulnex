import { Copy, Download, KeyRound, LogOut, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ApiError } from "../../api/client";
import { auth } from "../../api/endpoints";
import type { MfaSetup } from "../../api/types";
import { useAuth } from "../../app/AuthContext";
import { Button } from "../../components/ui";
import { Field, TextInput } from "../../components/ui/form";

function fieldError(err: unknown, field: string): string | undefined {
  if (!(err instanceof ApiError)) return undefined;
  const d = err.fieldErrors?.[field];
  return d ?? undefined;
}

/** Set up two-step sign-in (Phase 12): confirm the password, scan the QR code,
 * type a code, save the recovery codes. */
export function MfaSetupFlow({ onDone }: { onDone: () => void }) {
  const [step, setStep] = useState<"password" | "scan" | "codes">("password");
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<MfaSetup>();
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [error, setError] = useState<string>();
  const [pending, setPending] = useState(false);

  const start = async (e: FormEvent) => {
    e.preventDefault();
    if (!password) return setError("Enter your password.");
    setPending(true);
    setError(undefined);
    try {
      setSetup(await auth.mfa.setup(password));
      setPassword("");
      setStep("scan");
    } catch (err) {
      setError(fieldError(err, "password") ?? (err instanceof ApiError ? err.message : "Couldn't start the setup."));
    } finally {
      setPending(false);
    }
  };

  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(code.replace(/\s/g, ""))) return setError("Enter the 6-digit code from the app.");
    setPending(true);
    setError(undefined);
    try {
      const r = await auth.mfa.enable(code.replace(/\s/g, ""));
      setCodes(r.recovery_codes);
      setStep("codes");
    } catch (err) {
      setCode("");
      setError(err instanceof ApiError ? err.message : "The code wasn't accepted.");
    } finally {
      setPending(false);
    }
  };

  if (step === "password")
    return (
      <form onSubmit={start} className="space-y-3" noValidate>
        <p className="text-sm text-ink-muted">
          You'll need an authenticator app on your phone (for example Google Authenticator, Microsoft Authenticator, 1Password or Aegis).
          Confirm your password to begin.
        </p>
        <Field label="Password" htmlFor="mfa-password" error={error}>
          <TextInput
            id="mfa-password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            maxLength={128}
          />
        </Field>
        <Button type="submit" variant="primary" disabled={pending}>
          <KeyRound size={14} /> {pending ? "Starting…" : "Continue"}
        </Button>
      </form>
    );

  if (step === "scan" && setup)
    return (
      <form onSubmit={confirm} className="space-y-3" noValidate>
        <p className="text-sm text-ink-muted">
          Scan this code with your authenticator app, or type the key into it. Then enter the 6-digit code it shows.
        </p>
        <div className="flex flex-wrap items-start gap-4">
          <img
            src={setup.qr_svg_data_uri}
            alt="QR code to add VULNEX to your authenticator app"
            className="h-44 w-44 rounded-lg bg-white p-1"
          />
          <div className="min-w-0 space-y-1">
            <p className="text-xs text-ink-faint">Key (if you can't scan)</p>
            <p className="break-all font-mono text-sm text-ink" aria-label="Setup key">
              {setup.secret}
            </p>
            <p className="text-xs text-ink-faint">Time-based, 6 digits, every 30 seconds.</p>
          </div>
        </div>
        <Field label="Code from the app" htmlFor="mfa-confirm" error={error}>
          <TextInput
            id="mfa-confirm"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            maxLength={7}
            placeholder="123456"
          />
        </Field>
        <Button type="submit" variant="primary" disabled={pending}>
          <ShieldCheck size={14} /> {pending ? "Checking…" : "Turn on two-step sign-in"}
        </Button>
      </form>
    );

  return (
    <div className="space-y-3">
      <p className="text-sm text-ink">Two-step sign-in is on. Your other sessions were signed out.</p>
      <RecoveryCodes codes={codes} />
      <Button variant="primary" onClick={onDone}>
        I've saved these codes
      </Button>
    </div>
  );
}

export function RecoveryCodes({ codes }: { codes: string[] }) {
  const [copied, setCopied] = useState(false);
  const text = `VULNEX recovery codes (each works once)\n\n${codes.join("\n")}\n`;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "vulnex-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="rounded-lg border border-sev-medium/30 bg-sev-medium/5 p-3">
      <p className="text-sm font-medium text-ink">Recovery codes — shown only now</p>
      <p className="mt-0.5 text-xs text-ink-muted">
        If you lose your phone, each of these signs you in once. Keep them somewhere safe, away from your phone.
      </p>
      <ul aria-label="Recovery codes" className="mt-2 grid grid-cols-2 gap-x-6 gap-y-1 font-mono text-sm text-ink">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="mt-3 flex gap-2">
        <Button size="sm" onClick={() => void copy()}>
          <Copy size={13} /> {copied ? "Copied" : "Copy"}
        </Button>
        <Button size="sm" onClick={download}>
          <Download size={13} /> Download
        </Button>
      </div>
    </div>
  );
}

/** Shown instead of the app while the workspace requires two-step sign-in and
 * this account hasn't set it up. The API refuses everything else meanwhile. */
export function ForcedMfaSetup() {
  const { me, logout, refresh } = useAuth();
  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <div className="w-full max-w-lg rounded-xl border border-line-strong bg-navy-900 p-6 shadow-card">
        <div className="mb-4 flex items-start gap-3">
          <span className="rounded-lg bg-accent/10 p-2 text-accent">
            <ShieldCheck size={18} />
          </span>
          <div>
            <h1 className="text-lg font-semibold text-ink">Set up two-step sign-in</h1>
            <p className="mt-1 text-sm text-ink-muted">
              {me?.organization.name ?? "Your workspace"} requires a code from an authenticator app at every sign-in. Set it up to continue.
            </p>
          </div>
        </div>
        <MfaSetupFlow onDone={() => void refresh()} />
        <div className="mt-4 border-t border-line pt-3 text-right">
          <Button size="sm" variant="ghost" onClick={() => void logout()}>
            <LogOut size={14} /> Sign out
          </Button>
        </div>
      </div>
    </div>
  );
}
