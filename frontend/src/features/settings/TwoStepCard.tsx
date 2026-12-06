import { KeyRound, ShieldCheck, ShieldOff } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ApiError } from "../../api/client";
import { auth } from "../../api/endpoints";
import { useAuth } from "../../app/AuthContext";
import { Button, Card, ErrorState, Pill, Skeleton } from "../../components/ui";
import { Dialog, Field, TextInput } from "../../components/ui/form";
import { useApi } from "../../hooks/useApi";
import { fmtDate } from "../../lib/format";
import { MfaSetupFlow, RecoveryCodes } from "../auth/MfaSetup";

/** Settings → two-step sign-in (Phase 12). */
export function TwoStepCard() {
  const { refresh } = useAuth();
  const st = useApi("mfa-status", (s) => auth.mfa.status(s));
  const [dialog, setDialog] = useState<"setup" | "disable" | "codes">();
  const close = () => {
    setDialog(undefined);
    st.reload();
    void refresh();
  };
  const d = st.data;
  return (
    <Card
      title="Two-step sign-in"
      subtitle="A code from an authenticator app at every sign-in, so a stolen password isn't enough."
      actions={d ? d.enabled ? <Pill className="text-sev-low">On</Pill> : <Pill className="text-ink-faint">Off</Pill> : undefined}
    >
      {st.error && <ErrorState message={st.error.message} onRetry={st.reload} />}
      {!d && !st.error && <Skeleton className="h-10" />}
      {d && !d.available && !d.enabled && (
        <p className="text-sm text-ink-muted">Not available on this server yet: the administrator must set DATA_ENCRYPTION_KEY.</p>
      )}
      {d && d.available && !d.enabled && (
        <div className="space-y-2">
          <p className="text-sm text-ink-muted">{d.required_by_workspace ? "Your workspace requires it." : "Recommended for everyone."}</p>
          <Button variant="primary" onClick={() => setDialog("setup")}>
            <ShieldCheck size={14} /> Set up two-step sign-in
          </Button>
        </div>
      )}
      {d && d.enabled && (
        <div className="space-y-3">
          <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs text-ink-faint">Turned on</dt>
              <dd className="text-ink">
                {d.enabled_at ? fmtDate(d.enabled_at, { year: "numeric", month: "short", day: "numeric" }) : "—"}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-ink-faint">Recovery codes left</dt>
              <dd className={d.recovery_codes_left <= 2 ? "text-sev-high" : "text-ink"}>{d.recovery_codes_left} of 10</dd>
            </div>
          </dl>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setDialog("codes")}>
              <KeyRound size={14} /> New recovery codes
            </Button>
            {d.required_by_workspace ? (
              <span className="self-center text-xs text-ink-faint">Required by your workspace, so it can't be turned off.</span>
            ) : (
              <Button onClick={() => setDialog("disable")}>
                <ShieldOff size={14} /> Turn off
              </Button>
            )}
          </div>
        </div>
      )}
      {dialog === "setup" && (
        <Dialog open title="Set up two-step sign-in" onClose={close} wide>
          <MfaSetupFlow onDone={close} />
        </Dialog>
      )}
      {(dialog === "disable" || dialog === "codes") && <ConfirmDialog mode={dialog} onClose={close} />}
    </Card>
  );
}

function ConfirmDialog({ mode, onClose }: { mode: "disable" | "codes"; onClose: () => void }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [pending, setPending] = useState(false);
  const [codes, setCodes] = useState<string[]>();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const local: Record<string, string> = {};
    if (!password) local.password = "Enter your password.";
    if (!code.trim()) local.code = "Enter a code from your app or a recovery code.";
    setErrors(local);
    if (Object.keys(local).length) return;
    setPending(true);
    try {
      if (mode === "disable") {
        await auth.mfa.disable(password, code.trim());
        onClose();
      } else setCodes((await auth.mfa.recoveryCodes(password, code.trim())).recovery_codes);
    } catch (err) {
      setCode("");
      if (err instanceof ApiError && Object.keys(err.fieldErrors).length) setErrors(err.fieldErrors);
      else setErrors({ form: err instanceof ApiError ? err.message : "That didn't work." });
    } finally {
      setPending(false);
    }
  };
  const title = mode === "disable" ? "Turn off two-step sign-in" : "New recovery codes";
  return (
    <Dialog open title={title} onClose={onClose}>
      {codes ? (
        <div className="space-y-3">
          <p className="text-sm text-ink-muted">Your previous recovery codes no longer work.</p>
          <RecoveryCodes codes={codes} />
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-3" noValidate>
          <p className="text-sm text-ink-muted">
            {mode === "disable" ? "Signing in will need only your password again." : "This replaces all your recovery codes, used or not."}
          </p>
          {errors.form && (
            <p role="alert" className="text-sm text-sev-critical">
              {errors.form}
            </p>
          )}
          <Field label="Password" htmlFor="tsc-password" error={errors.password}>
            <TextInput
              id="tsc-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              maxLength={128}
            />
          </Field>
          <Field label="Code from the app, or a recovery code" htmlFor="tsc-code" error={errors.code}>
            <TextInput id="tsc-code" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} maxLength={24} />
          </Field>
          <div className="flex justify-end gap-2">
            <Button onClick={onClose}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              {pending ? "Checking…" : mode === "disable" ? "Turn off" : "Make new codes"}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}
