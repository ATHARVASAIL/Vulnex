import { ArrowLeft, KeyRound, LogOut, Pencil, Plus, ShieldOff, UserCheck, UserX } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";

import { assessments, auditLog, team } from "../../api/endpoints";
import type { AssignableAssessment, MemberRole, TeamMembership } from "../../api/types";
import { useAuth } from "../../app/AuthContext";
import { ConfirmDialog } from "../attack-graph/dialogs";
import { Button, Card, EmptyState, ErrorState, Pill, Select, Skeleton } from "../../components/ui";
import { Pagination } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtDate, fmtRelative } from "../../lib/format";
import { ASSESSMENT_STATUS_LABEL, MEMBER_ROLE_LABEL, USER_ROLE_LABEL } from "../../lib/labels";
import { AccountStatus } from "./TeamPage";
import { AssignDialog, EditUserDialog, TemporaryPasswordDialog } from "./dialogs";

const MEMBER_ROLES: MemberRole[] = ["lead", "tester", "reviewer", "observer"];
type Confirm = "deactivate" | "reactivate" | "reset" | "signout" | "mfa" | null;

/** One person: account, assignments, owned findings and recent activity. */
export function UserPage() {
  const { id = "" } = useParams();
  const { me } = useAuth();
  const user = useApi(`team-user:${id}`, (s) => team.get(id, s));
  const [editing, setEditing] = useState(false);
  const [assigning, setAssigning] = useState(false);
  const [confirm, setConfirm] = useState<Confirm>(null);
  const [temp, setTemp] = useState<string>();
  const [flash, setFlash] = useState<string>();
  const { run, pending, error, clearError } = useAction();

  if (user.error)
    return (
      <div className="space-y-4">
        <BackLink />
        <ErrorState
          message={user.error.message}
          requestId={user.error.requestId}
          onRetry={user.error.status === 404 ? undefined : user.reload}
        />
      </div>
    );
  if (!user.data) return <Skeleton className="h-96" />;
  const u = user.data;
  const p = u.permissions;
  const done = (message: string) => {
    setFlash(message);
    user.reload();
  };

  const act = async (kind: Exclude<Confirm, null>) => {
    clearError();
    if (kind === "reset") {
      const r = await run(() => team.resetPassword(u.id));
      if (r) {
        setTemp(r.temporary_password);
        done(`Temporary password set; ${r.sessions_revoked} session(s) ended.`);
      }
    } else if (kind === "signout") {
      const r = await run(() => team.signOut(u.id));
      if (r) done(`${r.sessions_revoked} session(s) ended.`);
    } else if (kind === "mfa") {
      const r = await run(() => team.resetMfa(u.id));
      if (r) done(`Two-step sign-in turned off; ${r.sessions_revoked} session(s) ended.`);
    } else {
      const active = kind === "reactivate";
      if (await run(() => team.update(u.id, { is_active: active })))
        done(active ? `${u.full_name} can sign in again.` : `${u.full_name} was deactivated and signed out.`);
    }
    setConfirm(null);
  };

  const changeMembership = async (m: TeamMembership, role: MemberRole | null) => {
    clearError();
    const ok = await run(() =>
      role ? assessments.updateMember(m.assessment_id, u.id, role) : assessments.removeMember(m.assessment_id, u.id),
    );
    if (ok) done(role ? `Role on “${m.assessment_name}” changed.` : `Removed from “${m.assessment_name}”.`);
  };
  const assign = async (a: AssignableAssessment, role: MemberRole) => {
    clearError();
    const ok = await run(() => assessments.addMember(a.id, u.id, role));
    if (ok) done(`Assigned to “${a.name}” as ${MEMBER_ROLE_LABEL[role].toLowerCase()}.`);
    return !!ok;
  };

  return (
    <div className="space-y-5">
      <BackLink />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink">{u.full_name}</h1>
          <p className="mt-1 text-sm text-ink-muted">
            {u.email} · {USER_ROLE_LABEL[u.role]}
            {u.id === me?.user.id && " · you"}
          </p>
          <div className="mt-2">
            <AccountStatus
              active={u.is_active}
              locked={u.locked}
              temporary={u.must_change_password}
              expired={!!u.temporary_password_expired}
              mfa={!!u.mfa_enabled}
            />
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {p.edit && (
            <Button onClick={() => setEditing(true)}>
              <Pencil size={14} /> Edit
            </Button>
          )}
          {p.reset_password && (
            <Button onClick={() => setConfirm("reset")}>
              <KeyRound size={14} /> Reset password
            </Button>
          )}
          {p.reset_mfa && (
            <Button onClick={() => setConfirm("mfa")}>
              <ShieldOff size={14} /> Reset two-step sign-in
            </Button>
          )}
          {p.sign_out && (
            <Button onClick={() => setConfirm("signout")} disabled={u.active_sessions === 0}>
              <LogOut size={14} /> Sign out everywhere
            </Button>
          )}
          {p.deactivate &&
            (u.is_active ? (
              <Button onClick={() => setConfirm("deactivate")}>
                <UserX size={14} /> Deactivate
              </Button>
            ) : (
              <Button onClick={() => setConfirm("reactivate")}>
                <UserCheck size={14} /> Reactivate
              </Button>
            ))}
        </div>
      </div>
      {flash && (
        <p role="status" className="rounded-lg border border-sev-low/30 bg-sev-low/5 px-3 py-2 text-sm text-ink">
          {flash}
        </p>
      )}
      {error && <ErrorState message={error.message} requestId={error.requestId} />}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Account">
          <dl className="space-y-2 text-sm">
            {[
              ["Last sign-in", u.last_login_at ? fmtRelative(u.last_login_at) : "Never"],
              ["Active sessions", String(u.active_sessions)],
              ["Password changed", u.password_changed_at ? fmtRelative(u.password_changed_at) : "—"],
              ["Account created", fmtDate(u.created_at, { year: "numeric", month: "short", day: "numeric" })],
            ].map(([k, v]) => (
              <div key={k} className="flex justify-between gap-3">
                <dt className="text-ink-faint">{k}</dt>
                <dd className="text-ink">{v}</dd>
              </div>
            ))}
          </dl>
        </Card>
        <Card title="Findings owned" subtitle="Open, confirmed or awaiting retest.">
          <div className="flex items-end gap-6">
            <div>
              <div className="text-2xl font-semibold text-ink">{u.open_findings}</div>
              <div className="text-xs text-ink-faint">open</div>
            </div>
            <div>
              <div className={`text-2xl font-semibold ${u.overdue_findings ? "text-sev-critical" : "text-ink"}`}>{u.overdue_findings}</div>
              <div className="text-xs text-ink-faint">past their due date</div>
            </div>
          </div>
          {u.open_findings > 0 && (
            <Link to={`/vulnerabilities?owner=${u.id}`} className="mt-3 inline-block text-xs text-accent hover:underline">
              Show these findings
            </Link>
          )}
        </Card>
        <Card title="Role">
          <p className="text-sm text-ink-muted">{ROLE_TEXT[u.role]}</p>
        </Card>
      </div>

      <Card
        title="Assessment assignments"
        subtitle="What the person can do inside each assessment."
        actions={
          p.assign && (
            <Button size="sm" onClick={() => setAssigning(true)}>
              <Plus size={14} /> Assign to assessment
            </Button>
          )
        }
      >
        {u.memberships.length === 0 ? (
          <p className="text-sm text-ink-muted">Not on any assessment's team.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-ink-faint">
              <tr>
                <th className="py-1.5 font-medium">Assessment</th>
                <th className="py-1.5 font-medium">Status</th>
                <th className="py-1.5 font-medium">Role</th>
                <th className="py-1.5" />
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {u.memberships.map((m) => (
                <tr key={m.assessment_id}>
                  <td className="py-2">
                    <Link to={`/assessments/${m.assessment_id}`} className="text-ink hover:text-accent">
                      {m.assessment_name}
                    </Link>
                    {m.client_name && <span className="block text-[11px] text-ink-faint">{m.client_name}</span>}
                  </td>
                  <td className="py-2 text-ink-muted">{ASSESSMENT_STATUS_LABEL[m.status]}</td>
                  <td className="py-2">
                    {m.can_manage ? (
                      <Select
                        aria-label={`Role on ${m.assessment_name}`}
                        value={m.role}
                        disabled={pending}
                        onChange={(e) => void changeMembership(m, e.target.value as MemberRole)}
                      >
                        {MEMBER_ROLES.filter((r) => u.role !== "viewer" || r === "observer").map((r) => (
                          <option key={r} value={r}>
                            {MEMBER_ROLE_LABEL[r]}
                          </option>
                        ))}
                      </Select>
                    ) : (
                      <Pill>{MEMBER_ROLE_LABEL[m.role]}</Pill>
                    )}
                  </td>
                  <td className="py-2 text-right">
                    {m.can_manage && (
                      <Button size="sm" variant="ghost" disabled={pending} onClick={() => void changeMembership(m, null)}>
                        Remove
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {u.memberships.some((m) => !m.can_manage) && (
          <p className="mt-2 text-xs text-ink-faint">Archived assessments keep their team as it was.</p>
        )}
      </Card>

      {me?.permissions.view_audit_log && <UserActivity userId={u.id} />}

      {editing && <EditUserDialog user={u} onClose={() => setEditing(false)} onSaved={() => (setEditing(false), done("Saved."))} />}
      {assigning && <AssignDialog user={u} onClose={() => setAssigning(false)} onAssign={assign} />}
      {confirm && (
        <ConfirmDialog
          open
          title={CONFIRM[confirm].title}
          confirmLabel={CONFIRM[confirm].label}
          onClose={() => setConfirm(null)}
          onConfirm={() => void act(confirm)}
          pending={pending}
          error={error?.message}
        >
          {CONFIRM[confirm].text(u.full_name)}
        </ConfirmDialog>
      )}
      {temp && <TemporaryPasswordDialog name={u.full_name} password={temp} onClose={() => setTemp(undefined)} />}
    </div>
  );
}

function BackLink() {
  return (
    <Link to="/team" className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink">
      <ArrowLeft size={13} /> Team
    </Link>
  );
}

const ROLE_TEXT: Record<string, string> = {
  administrator: "Administrator: everything in the workspace, including people's accounts, integrations and the audit log.",
  security_manager: "Security Manager: every assessment, its team and reports, and the audit log; not people's accounts.",
  security_analyst: "Security Analyst: the assessments they are on, with the role they have there.",
  viewer: "Read-only Viewer: reads the assessments they observe; changes nothing.",
};

const CONFIRM: Record<Exclude<Confirm, null>, { title: string; label: string; text: (n: string) => string }> = {
  reset: {
    title: "Reset password",
    label: "Set a temporary password",
    text: (n) =>
      `${n} will be signed out everywhere and given a temporary password, shown to you once. They must choose their own at the next sign-in.`,
  },
  mfa: {
    title: "Reset two-step sign-in",
    label: "Turn it off",
    text: (n) =>
      `For a lost or replaced phone: ${n}'s two-step sign-in is turned off and every session ends. If the workspace requires it, they set it up again at the next sign-in.`,
  },
  signout: {
    title: "Sign out everywhere",
    label: "Sign out",
    text: (n) => `Every session of ${n} ends now. Their password doesn't change.`,
  },
  deactivate: {
    title: "Deactivate account",
    label: "Deactivate",
    text: (n) =>
      `${n} can no longer sign in, and is signed out now. Their work, comments and audit history stay. You can reactivate the account later.`,
  },
  reactivate: { title: "Reactivate account", label: "Reactivate", text: (n) => `${n} can sign in again with their current password.` },
};

function UserActivity({ userId }: { userId: string }) {
  const [page, setPage] = useState(1);
  const list = useApi(`user-activity:${userId}:${page}`, (s) => auditLog.list({ actor_id: userId }, page, s), { keepPrevious: true });
  return (
    <Card
      title="Recent activity"
      subtitle="What this person did, from the audit log."
      actions={
        <Link to={`/team?tab=audit&actor=${userId}`} className="text-xs text-accent hover:underline">
          Open in the audit log
        </Link>
      }
    >
      {list.error && <ErrorState message={list.error.message} onRetry={list.reload} />}
      {!list.data && !list.error && <Skeleton className="h-24" />}
      {list.data && list.data.total === 0 && <EmptyState title="Nothing recorded yet" />}
      <ul className="divide-y divide-line/60">
        {list.data?.items.map((e) => (
          <li key={e.id} className="flex gap-3 py-2 text-sm">
            <span className="w-28 shrink-0 text-xs text-ink-faint" title={e.created_at}>
              {fmtRelative(e.created_at)}
            </span>
            <span className="min-w-0 flex-1 text-ink">
              {e.summary}
              {e.assessment_name && <span className="block text-[11px] text-ink-faint">{e.assessment_name}</span>}
            </span>
          </li>
        ))}
      </ul>
      {list.data && <Pagination page={page} pageSize={50} total={list.data.total} onPage={setPage} />}
    </Card>
  );
}
