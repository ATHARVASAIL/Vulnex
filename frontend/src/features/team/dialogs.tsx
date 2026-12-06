import { Check, Copy, KeyRound } from "lucide-react";
import { useState, type FormEvent } from "react";

import { team } from "../../api/endpoints";
import type { AssignableAssessment, CreatedUser, MemberRole, TeamUserDetail, UserRole } from "../../api/types";
import { Button, ErrorState, Select } from "../../components/ui";
import { Dialog, Field, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { MEMBER_ROLE_LABEL, USER_ROLE_LABEL } from "../../lib/labels";

const ROLES: UserRole[] = ["security_analyst", "security_manager", "viewer", "administrator"];
const MIN_PASSWORD = 12;

export function NewUserDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (u: CreatedUser) => void }) {
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<UserRole>("security_analyst");
  const [mode, setMode] = useState<"generate" | "set">("generate");
  const [password, setPassword] = useState("");
  const [local, setLocal] = useState<Record<string, string>>({});
  const { run, pending, error } = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim())) errs.email = "Enter a valid e-mail address.";
    if (!name.trim()) errs.full_name = "Enter the person's name.";
    if (mode === "set" && password.length < MIN_PASSWORD) errs.password = `Use at least ${MIN_PASSWORD} characters.`;
    setLocal(errs);
    if (Object.keys(errs).length) return;
    const u = await run(() => team.create({ email: email.trim(), full_name: name.trim(), role, ...(mode === "set" ? { password } : {}) }));
    if (u) onCreated(u);
  };
  const server = error?.fieldErrors ?? {};
  const err = (k: string) => local[k] ?? server[k];
  return (
    <Dialog open title="New user" onClose={onClose}>
      <form onSubmit={submit} noValidate className="space-y-4">
        {error && !Object.keys(server).length && <ErrorState message={error.message} />}
        <Field label="E-mail" htmlFor="nu-email" error={err("email")} required>
          <TextInput
            id="nu-email"
            type="email"
            autoComplete="off"
            value={email}
            invalid={!!err("email")}
            onChange={(e) => setEmail(e.target.value)}
            maxLength={320}
          />
        </Field>
        <Field label="Full name" htmlFor="nu-name" error={err("full_name")} required>
          <TextInput id="nu-name" value={name} invalid={!!err("full_name")} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field label="Role" htmlFor="nu-role" hint={ROLE_HINT[role]}>
          <Select id="nu-role" className="w-full" value={role} onChange={(e) => setRole(e.target.value as UserRole)}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {USER_ROLE_LABEL[r]}
              </option>
            ))}
          </Select>
        </Field>
        <fieldset className="space-y-2">
          <legend className="mb-1 text-xs font-medium text-ink-muted">First password</legend>
          <label className="flex items-start gap-2 text-sm text-ink">
            <input type="radio" name="nu-mode" checked={mode === "generate"} onChange={() => setMode("generate")} className="mt-1" />
            <span>
              Generate a temporary password
              <span className="block text-xs text-ink-faint">Shown once, for you to pass on securely.</span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm text-ink">
            <input type="radio" name="nu-mode" checked={mode === "set"} onChange={() => setMode("set")} className="mt-1" />
            Set one myself
          </label>
          {mode === "set" && (
            <Field label="Temporary password" htmlFor="nu-password" error={err("password")}>
              <TextInput
                id="nu-password"
                type="password"
                autoComplete="new-password"
                value={password}
                invalid={!!err("password")}
                onChange={(e) => setPassword(e.target.value)}
                maxLength={128}
              />
            </Field>
          )}
          <p className="text-xs text-ink-faint">Either way, the person must choose their own password at the first sign-in.</p>
        </fieldset>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={pending}>
            {pending ? "Creating…" : "Create user"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const ROLE_HINT: Record<UserRole, string> = {
  administrator: "Everything, including people, integrations and the audit log.",
  security_manager: "Every assessment in the workspace, its team and the audit log; not people's accounts.",
  security_analyst: "Assessments they are on, with the role they have there (lead, tester, reviewer).",
  viewer: "Read-only; observer on the assessments they are added to.",
};

export function TemporaryPasswordDialog({ name, password, onClose }: { name: string; password: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(password);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <Dialog open title="Temporary password" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-ink-muted">
          Give this to {name} through a channel only they can read. It is shown once and isn't stored anywhere readable; {name} must replace
          it at the next sign-in.
        </p>
        <div className="flex items-center gap-2 rounded-lg border border-line bg-navy-850 px-3 py-2">
          <KeyRound size={14} className="shrink-0 text-accent" />
          <code aria-label="Temporary password" className="flex-1 select-all break-all font-mono text-sm text-ink">
            {password}
          </code>
          <Button size="sm" onClick={copy}>
            {copied ? <Check size={14} /> : <Copy size={14} />} {copied ? "Copied" : "Copy"}
          </Button>
        </div>
        <div className="flex justify-end">
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function EditUserDialog({ user, onClose, onSaved }: { user: TeamUserDetail; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(user.full_name);
  const [role, setRole] = useState<UserRole>(user.role);
  const { run, pending, error } = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const body: { full_name?: string; role?: UserRole } = {};
    if (name.trim() !== user.full_name) body.full_name = name.trim();
    if (role !== user.role) body.role = role;
    if (!Object.keys(body).length) return onClose();
    if (await run(() => team.update(user.id, body))) onSaved();
  };
  const server = error?.fieldErrors ?? {};
  return (
    <Dialog open title={`Edit ${user.full_name}`} onClose={onClose}>
      <form onSubmit={submit} noValidate className="space-y-4">
        {error && !Object.keys(server).length && <ErrorState message={error.message} />}
        <Field label="Full name" htmlFor="eu-name" error={server.full_name}>
          <TextInput id="eu-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field
          label="Role"
          htmlFor="eu-role"
          hint={role !== user.role ? "Changing the role signs the person out everywhere." : ROLE_HINT[role]}
        >
          <Select id="eu-role" className="w-full" value={role} onChange={(e) => setRole(e.target.value as UserRole)}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {USER_ROLE_LABEL[r]}
              </option>
            ))}
          </Select>
        </Field>
        {role === "viewer" && user.role !== "viewer" && (
          <p className="rounded-lg border border-sev-medium/30 bg-sev-medium/5 px-3 py-2 text-xs text-ink-muted">
            Read-only viewers can only be observers: their assessment roles become observer.
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={pending || !name.trim()}>
            {pending ? "Saving…" : "Save"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const MEMBER_ROLES: MemberRole[] = ["tester", "lead", "reviewer", "observer"];

export function AssignDialog({
  user,
  onClose,
  onAssign,
}: {
  user: TeamUserDetail;
  onClose: () => void;
  onAssign: (assessment: AssignableAssessment, role: MemberRole) => Promise<boolean>;
}) {
  const options = useApi(`assignable:${user.id}`, (s) => team.assignable(user.id, s));
  const viewerOnly = user.role === "viewer";
  const [assessmentId, setAssessmentId] = useState("");
  const [role, setRole] = useState<MemberRole>(viewerOnly ? "observer" : "tester");
  const [pending, setPending] = useState(false);
  const chosen = options.data?.find((a) => a.id === assessmentId);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!chosen) return;
    setPending(true);
    const ok = await onAssign(chosen, role);
    setPending(false);
    if (ok) onClose();
  };
  return (
    <Dialog open title={`Assign ${user.full_name} to an assessment`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        {options.error && <ErrorState message={options.error.message} onRetry={options.reload} />}
        <Field label="Assessment" htmlFor="as-assessment" hint="Active assessments the person isn't on yet.">
          <Select id="as-assessment" className="w-full" value={assessmentId} onChange={(e) => setAssessmentId(e.target.value)}>
            <option value="">{options.data ? (options.data.length ? "Choose…" : "No other active assessments") : "Loading…"}</option>
            {options.data?.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
                {a.client_name ? ` — ${a.client_name}` : ""}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Role on the assessment" htmlFor="as-role" hint={viewerOnly ? "Read-only viewers can only be observers." : undefined}>
          <Select
            id="as-role"
            className="w-full"
            value={role}
            disabled={viewerOnly}
            onChange={(e) => setRole(e.target.value as MemberRole)}
          >
            {MEMBER_ROLES.map((r) => (
              <option key={r} value={r}>
                {MEMBER_ROLE_LABEL[r]}
              </option>
            ))}
          </Select>
        </Field>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={!chosen || pending}>
            {pending ? "Assigning…" : "Assign"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
