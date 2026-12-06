import { ClipboardList, ScrollText, UserPlus, Users } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { ApiError } from "../../api/client";

import { assessments, team, vulnerabilities } from "../../api/endpoints";
import type { UserRole, WorkspaceSecurity } from "../../api/types";
import { useAuth } from "../../app/AuthContext";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Pill, Select, SeverityBadge, Skeleton } from "../../components/ui";
import { Dialog } from "../../components/ui/form";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtNumber, fmtRelative } from "../../lib/format";
import { ASSESSMENT_STATUS_LABEL, MEMBER_ROLE_LABEL, USER_ROLE_LABEL } from "../../lib/labels";
import { AuditLogTab } from "./AuditLogTab";
import { NewUserDialog, TemporaryPasswordDialog } from "./dialogs";

const PAGE_SIZE = 25;
const ROLES: UserRole[] = ["administrator", "security_manager", "security_analyst", "viewer"];
type Tab = "people" | "audit" | "mine";

/** Team Management (Phase 11): people and roles, the audit log, and your own work. */
export function TeamPage() {
  const { me } = useAuth();
  const { get, set } = useUrlState();
  const canTeam = !!me?.permissions.view_team;
  const canAudit = !!me?.permissions.view_audit_log;
  const tabs: { key: Tab; label: string; icon: typeof Users }[] = [
    ...(canTeam ? [{ key: "people" as Tab, label: "People", icon: Users }] : []),
    ...(canAudit ? [{ key: "audit" as Tab, label: "Audit log", icon: ScrollText }] : []),
    { key: "mine", label: "My work", icon: ClipboardList },
  ];
  const raw = get("tab") as Tab;
  const tab: Tab = tabs.some((t) => t.key === raw) ? raw : tabs[0]!.key;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-ink">Team Management</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">
          {canTeam
            ? "The people in your workspace, their roles and assessment assignments, and the audit log of every change. Roles decide what each person can do; the server checks them on every request."
            : "Your assessment assignments and the findings you own. Administrators and security managers manage the team."}
        </p>
      </div>
      <div role="tablist" aria-label="Team sections" className="flex gap-1 border-b border-line">
        {tabs.map((t) => (
          <button
            key={t.key}
            role="tab"
            type="button"
            aria-selected={tab === t.key}
            onClick={() => set({ tab: t.key === tabs[0]!.key ? null : t.key })}
            className={`-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm ${
              tab === t.key ? "border-accent text-ink" : "border-transparent text-ink-muted hover:text-ink"
            }`}
          >
            <t.icon size={14} /> {t.label}
          </button>
        ))}
      </div>
      <div role="tabpanel">
        {tab === "people" && <PeopleTab />}
        {tab === "audit" && <AuditLogTab />}
        {tab === "mine" && <MyWorkTab />}
      </div>
    </div>
  );
}

function PeopleTab() {
  const { me } = useAuth();
  const { get, set, page } = useUrlState();
  const navigate = useNavigate();
  const q = get("q");
  const roleRaw = get("role");
  const role = (ROLES as string[]).includes(roleRaw) ? (roleRaw as UserRole) : undefined;
  const statusRaw = get("status", "active");
  const status = (["active", "inactive", "all"] as const).find((s) => s === statusRaw) ?? "active";
  const [creating, setCreating] = useState(false);
  const [temp, setTemp] = useState<{ name: string; password: string; id: string }>();
  const list = useApi(
    `team:${q}:${role ?? ""}:${status}:${page}`,
    (s) => team.list({ q: q || undefined, role, status, page, page_size: PAGE_SIZE }, s),
    { keepPrevious: true },
  );
  const isAdmin = !!me?.permissions.manage_users;

  return (
    <div className="space-y-4">
      <WorkspaceSecurityCard onChanged={list.reload} />
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-[14rem] flex-1">
          <SearchInput
            value={q}
            onChange={(v) => set({ q: v || null })}
            label="Search people"
            placeholder="Search names and e-mail addresses"
          />
        </div>
        <Select aria-label="Role" value={role ?? ""} onChange={(e) => set({ role: e.target.value || null })}>
          <option value="">All roles</option>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {USER_ROLE_LABEL[r]}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Account status"
          value={status}
          onChange={(e) => set({ status: e.target.value === "active" ? null : e.target.value })}
        >
          <option value="active">Active</option>
          <option value="inactive">Deactivated</option>
          <option value="all">All accounts</option>
        </Select>
        {isAdmin && (
          <Button variant="primary" onClick={() => setCreating(true)}>
            <UserPlus size={14} /> New user
          </Button>
        )}
      </div>
      {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
      {!list.data && !list.error && <Skeleton className="h-64" />}
      {list.data && list.data.total === 0 && (
        <EmptyState icon={<Users size={22} />} title="Nobody matches">
          Change or clear the filters.
        </EmptyState>
      )}
      {list.data && list.data.total > 0 && (
        <div className="overflow-x-auto rounded-xl border border-line" aria-busy={list.loading}>
          <table className="w-full text-sm">
            <thead className="bg-navy-900 text-left text-xs text-ink-faint">
              <tr>
                <th className="px-3 py-2 font-medium">Person</th>
                <th className="px-3 py-2 font-medium">Role</th>
                <th className="px-3 py-2 text-right font-medium">Assessments</th>
                <th className="px-3 py-2 text-right font-medium">Open findings owned</th>
                <th className="px-3 py-2 font-medium">Last sign-in</th>
                <th className="px-3 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {list.data.items.map((u) => (
                <tr key={u.id} className="cursor-pointer hover:bg-navy-850/60" onClick={() => navigate(`/team/users/${u.id}`)}>
                  <td className="px-3 py-2">
                    <Link to={`/team/users/${u.id}`} className="text-ink hover:text-accent" onClick={(e) => e.stopPropagation()}>
                      {u.full_name}
                    </Link>
                    <span className="block text-[11px] text-ink-faint">{u.email}</span>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 text-ink-muted">{USER_ROLE_LABEL[u.role]}</td>
                  <td className="px-3 py-2 text-right text-ink-muted">{u.assessments}</td>
                  <td className="px-3 py-2 text-right text-ink-muted">{u.open_findings}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-ink-faint">{u.last_login_at ? fmtRelative(u.last_login_at) : "Never"}</td>
                  <td className="px-3 py-2">
                    <AccountStatus
                      active={u.is_active}
                      locked={u.locked}
                      temporary={u.must_change_password}
                      expired={!!u.temporary_password_expired}
                      mfa={!!u.mfa_enabled}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list.data && (
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-ink-faint">
          <span>
            {fmtNumber(list.data.total)} {list.data.total === 1 ? "person" : "people"}
          </span>
          <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={(p) => set({ page: String(p) })} />
        </div>
      )}
      {creating && (
        <NewUserDialog
          onClose={() => setCreating(false)}
          onCreated={(u) => {
            setCreating(false);
            list.reload();
            if (u.temporary_password) setTemp({ name: u.full_name, password: u.temporary_password, id: u.id });
            else navigate(`/team/users/${u.id}`);
          }}
        />
      )}
      {temp && (
        <TemporaryPasswordDialog
          name={temp.name}
          password={temp.password}
          onClose={() => {
            const id = temp.id;
            setTemp(undefined);
            navigate(`/team/users/${id}`);
          }}
        />
      )}
    </div>
  );
}

/** Workspace-wide sign-in policy (Phase 12): require two-step sign-in. */
function WorkspaceSecurityCard({ onChanged }: { onChanged: () => void }) {
  const sec = useApi("team-security", (s) => team.security(s));
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();
  const [confirming, setConfirming] = useState(false);
  // The change's own answer is the new state: no refetch, no flicker.
  const [latest, setLatest] = useState<WorkspaceSecurity>();
  if (sec.error) return <ErrorState message={sec.error.message} onRetry={sec.reload} />;
  const d = latest ?? sec.data;
  if (!d) return <Skeleton className="h-16" />;
  const change = async (require: boolean) => {
    setPending(true);
    setError(undefined);
    try {
      setLatest(await team.setSecurity(require));
      onChanged();
      setConfirming(false);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The setting wasn't changed.");
    } finally {
      setPending(false);
    }
  };
  return (
    <Card title="Sign-in security" subtitle="Applies to everyone in this workspace.">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-sm">
          <p className="text-ink">
            Two-step sign-in is <strong>{d.require_mfa ? "required" : "optional"}</strong>.
          </p>
          <p className="text-xs text-ink-faint">
            {d.people_without_mfa === 0
              ? "Everyone has set it up."
              : `${d.people_without_mfa} active ${d.people_without_mfa === 1 ? "person hasn't" : "people haven't"} set it up${
                  d.require_mfa ? " — they will be asked to at their next sign-in." : "."
                }`}
            {!d.mfa_available && " Not available until the server has DATA_ENCRYPTION_KEY."}
          </p>
        </div>
        {d.can_manage && (
          <Button
            onClick={() => (d.require_mfa ? void change(false) : setConfirming(true))}
            disabled={pending || (!d.require_mfa && !d.mfa_available)}
            aria-pressed={d.require_mfa}
          >
            {d.require_mfa ? "Stop requiring it" : "Require two-step sign-in"}
          </Button>
        )}
      </div>
      {error && (
        <p role="alert" className="mt-2 text-sm text-sev-critical">
          {error}
        </p>
      )}
      {confirming && (
        <Dialog open title="Require two-step sign-in" onClose={() => setConfirming(false)}>
          <p className="text-sm text-ink-muted">
            Everyone without it will have to set it up at their next request before they can use VULNEX. You need it on your own account
            first.
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setConfirming(false)}>Cancel</Button>
            <Button variant="primary" disabled={pending} onClick={() => void change(true)}>
              Require it
            </Button>
          </div>
        </Dialog>
      )}
    </Card>
  );
}

export function AccountStatus({
  active,
  locked,
  temporary,
  expired = false,
  mfa = false,
}: {
  active: boolean;
  locked: boolean;
  temporary: boolean;
  expired?: boolean;
  mfa?: boolean;
}) {
  if (!active) return <Pill className="text-ink-faint">Deactivated</Pill>;
  return (
    <span className="flex flex-wrap gap-1">
      <Pill className="text-sev-low">Active</Pill>
      {temporary &&
        (expired ? (
          <Pill className="text-sev-high">Temporary password expired — reset it</Pill>
        ) : (
          <Pill className="text-sev-medium">Temporary password</Pill>
        ))}
      {locked && <Pill className="text-sev-high">Locked after failed sign-ins</Pill>}
      {mfa && <Pill className="text-accent">Two-step on</Pill>}
    </span>
  );
}

function MyWorkTab() {
  const { me } = useAuth();
  const { current } = useWorkspace();
  const mine = useApi(current ? `my-assessments:${current.id}` : null, (s) =>
    assessments.list({ workspace_id: current!.id, sort: "updated", page_size: 100 }, s),
  );
  const owned = useApi(current ? `my-findings:${current.id}` : null, (s) =>
    vulnerabilities.list(
      { workspace_id: current!.id, assigned_to_me: true, status: ["open", "confirmed", "retest_required"], sort: "due", page_size: 10 },
      s,
    ),
  );
  const memberOf = (mine.data?.items ?? []).filter((a) => a.my_role);
  if (current?.is_demo)
    return (
      <EmptyState icon={<ClipboardList size={22} />} title="Nothing assigned in the demo workspace">
        Switch to your own workspace to see your assignments.
      </EmptyState>
    );
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card
        title="Your assessments"
        subtitle={me?.permissions.view_all_assessments ? "Assessments where you have a team role." : undefined}
      >
        {mine.error && <ErrorState message={mine.error.message} onRetry={mine.reload} />}
        {!mine.data && !mine.error && <Skeleton className="h-24" />}
        {mine.data && memberOf.length === 0 && <p className="text-sm text-ink-muted">You're not on any assessment's team yet.</p>}
        <ul className="divide-y divide-line/60">
          {memberOf.map((a) => (
            <li key={a.id} className="flex items-center justify-between gap-3 py-2">
              <Link to={`/assessments/${a.id}`} className="truncate text-sm text-ink hover:text-accent">
                {a.name}
              </Link>
              <span className="flex shrink-0 gap-1">
                <Pill>{MEMBER_ROLE_LABEL[a.my_role!]}</Pill>
                <Pill className="text-ink-faint">{ASSESSMENT_STATUS_LABEL[a.status]}</Pill>
              </span>
            </li>
          ))}
        </ul>
      </Card>
      <Card
        title="Findings you own"
        subtitle="Open, confirmed or awaiting retest; earliest due first."
        actions={
          <Link to="/vulnerabilities?mine=1" className="text-xs text-accent hover:underline">
            All of them
          </Link>
        }
      >
        {owned.error && <ErrorState message={owned.error.message} onRetry={owned.reload} />}
        {!owned.data && !owned.error && <Skeleton className="h-24" />}
        {owned.data && owned.data.total === 0 && <p className="text-sm text-ink-muted">No open findings are assigned to you.</p>}
        <ul className="divide-y divide-line/60">
          {owned.data?.items.map((v) => (
            <li key={v.id} className="flex items-center gap-2 py-2">
              <SeverityBadge severity={v.severity} />
              <Link to={`/vulnerabilities/${v.id}`} className="min-w-0 flex-1 truncate text-sm text-ink hover:text-accent">
                <span className="font-mono text-xs text-ink-faint">{v.finding_ref}</span> {v.title}
              </Link>
              {v.remediation_due_date && (
                <span className={`shrink-0 text-xs ${v.overdue ? "text-sev-critical" : "text-ink-faint"}`}>
                  {v.overdue ? "Overdue · " : "Due "}
                  {v.remediation_due_date}
                </span>
              )}
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}
