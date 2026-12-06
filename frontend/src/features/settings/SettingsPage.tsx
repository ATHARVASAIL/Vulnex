import { KeyRound, LogOut, MonitorSmartphone } from "lucide-react";
import { useState, type FormEvent } from "react";

import { auth } from "../../api/endpoints";
import { useAuth } from "../../app/AuthContext";
import { Button, Card, ErrorState, Pill } from "../../components/ui";
import { Field, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { USER_ROLE_LABEL } from "../../lib/labels";

const MIN_LENGTH = 12;

import { TwoStepCard } from "./TwoStepCard";

export function SettingsPage() {
  const { me } = useAuth();
  if (!me) return null;
  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-ink">Settings</h1>
        <p className="mt-1 text-sm text-ink-muted">Your account and sign-in security.</p>
      </div>
      <Card title="Account">
        <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
          {[
            ["Name", me.user.full_name],
            ["Email", me.user.email],
            ["Role", USER_ROLE_LABEL[me.user.role]],
            ["Workspace", me.organization.name],
          ].map(([k, v]) => (
            <div key={k}>
              <dt className="text-xs text-ink-faint">{k}</dt>
              <dd className="text-sm text-ink">{v}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-4 text-xs text-ink-faint">Name, role and workspace are managed by an administrator.</p>
      </Card>
      <PasswordCard />
      <TwoStepCard />
      <SessionsCard />
    </div>
  );
}

function PasswordCard() {
  return (
    <Card title="Change password" subtitle="Changing your password signs you out of every other session.">
      <PasswordForm />
    </Card>
  );
}

/** Change-password form; `onChanged` runs after the server accepts it. */
export function PasswordForm({ onChanged, currentLabel = "Current password" }: { onChanged?: () => void; currentLabel?: string }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [local, setLocal] = useState<Record<string, string>>({});
  const [done, setDone] = useState(false);
  const { run, pending, error } = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setDone(false);
    const errs: Record<string, string> = {};
    if (!current) errs.current_password = "Enter your current password.";
    if (next.length < MIN_LENGTH) errs.new_password = `Use at least ${MIN_LENGTH} characters.`;
    if (next !== confirm) errs.confirm = "Passwords do not match.";
    setLocal(errs);
    if (Object.keys(errs).length) return;
    const ok = await run(async () => {
      await auth.changePassword(current, next);
      return true;
    });
    if (ok) {
      setCurrent("");
      setNext("");
      setConfirm("");
      setDone(true);
      onChanged?.();
    }
  };
  const server = error?.fieldErrors ?? {};
  const err = (k: string) => local[k] ?? server[k];

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      {done && (
        <p role="status" className="rounded-lg border border-sev-low/30 bg-sev-low/5 px-3 py-2 text-sm text-ink">
          Password changed. Other sessions were signed out.
        </p>
      )}
      {error && !Object.keys(server).length && <ErrorState message={error.message} />}
      <Field label={currentLabel} htmlFor="current_password" error={err("current_password")}>
        <TextInput
          id="current_password"
          type="password"
          autoComplete="current-password"
          value={current}
          invalid={!!err("current_password")}
          onChange={(e) => setCurrent(e.target.value)}
          maxLength={128}
        />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field
          label="New password"
          htmlFor="new_password"
          error={err("new_password")}
          hint={`At least ${MIN_LENGTH} characters. A passphrase works well.`}
        >
          <TextInput
            id="new_password"
            type="password"
            autoComplete="new-password"
            value={next}
            invalid={!!err("new_password")}
            onChange={(e) => setNext(e.target.value)}
            maxLength={128}
          />
        </Field>
        <Field label="Confirm new password" htmlFor="confirm" error={err("confirm")}>
          <TextInput
            id="confirm"
            type="password"
            autoComplete="new-password"
            value={confirm}
            invalid={!!err("confirm")}
            onChange={(e) => setConfirm(e.target.value)}
            maxLength={128}
          />
        </Field>
      </div>
      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={pending}>
          <KeyRound size={14} /> {pending ? "Updating…" : "Update password"}
        </Button>
      </div>
    </form>
  );
}

function SessionsCard() {
  const list = useApi("sessions", (s) => auth.sessions(s));
  const { run, pending, error } = useAction();
  const others = (list.data ?? []).filter((s) => !s.current).length;
  const revoke = async () => {
    if (await run(() => auth.revokeOthers().then(() => true))) list.reload();
  };
  return (
    <Card
      title="Active sessions"
      subtitle="Sessions end after inactivity or at their maximum lifetime."
      actions={
        <Button size="sm" onClick={revoke} disabled={pending || others === 0}>
          <LogOut size={14} /> Sign out other sessions
        </Button>
      }
    >
      {(error || list.error) && <ErrorState message={(error ?? list.error)!.message} onRetry={list.error ? list.reload : undefined} />}
      <ul className="divide-y divide-line/60">
        {(list.data ?? []).map((s) => (
          <li key={s.id} className="flex items-center gap-3 py-2.5">
            <MonitorSmartphone size={16} className="shrink-0 text-ink-faint" />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm text-ink" title={s.user_agent ?? undefined}>
                {s.user_agent ?? "Unknown device"}
              </div>
              <div className="text-xs text-ink-faint">
                {s.ip_address ?? "unknown IP"} · signed in {fmtRelative(s.created_at)} · active {fmtRelative(s.last_seen_at)}
              </div>
            </div>
            {s.current && <Pill className="text-accent">This session</Pill>}
          </li>
        ))}
      </ul>
    </Card>
  );
}
