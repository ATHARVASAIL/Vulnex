import { ArrowLeft, Pencil, Trash2, UserMinus, UserPlus } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { assessments as api, users as usersApi } from "../../api/endpoints";
import type { ActivityItem, AssessmentDetail, AssessmentStatus, Member, MemberRole } from "../../api/types";
import { Button, Card, EmptyState, ErrorState, Pill, Select, Skeleton } from "../../components/ui";
import { Dialog, Field, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtDate, fmtRelative } from "../../lib/format";
import {
  ASSESSMENT_STATUS_LABEL,
  ASSESSMENT_TYPE_LABEL,
  ENVIRONMENT_LABEL,
  MEMBER_ROLE_LABEL,
  USER_ROLE_LABEL,
} from "../../lib/labels";
import { ImportsTable } from "../imports/ImportsTable";
import { FindingsTable } from "../vulnerabilities/FindingsTable";
import { RemediationCard } from "./RemediationCard";
import { StatusBadge } from "./StatusBadge";

const ROLES = Object.keys(MEMBER_ROLE_LABEL) as MemberRole[];
const dateLong = (d: string | null) => (d ? fmtDate(d, { month: "short", day: "numeric", year: "numeric" }) : "—");

export function AssessmentDetailPage() {
  const { id = "" } = useParams();
  const res = useApi(`assessment:${id}`, (s) => api.get(id, s), { keepPrevious: true });
  const [activityKey, setActivityKey] = useState(0);

  if (res.error) {
    return (
      <div className="space-y-4">
        <BackLink />
        <ErrorState
          message={res.error.status === 404 ? "This assessment doesn't exist or you don't have access to it." : res.error.message}
          requestId={res.error.requestId}
          onRetry={res.error.status === 404 ? undefined : res.reload}
        />
      </div>
    );
  }
  const a = res.data?.id === id ? res.data : undefined;
  if (!a) return <Skeleton className="h-96 rounded-xl" />;

  const refresh = () => {
    res.reload();
    setActivityKey((k) => k + 1);
  };

  return (
    <div className="space-y-5">
      <Header a={a} onChanged={refresh} />
      <div className="grid items-start gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <Overview a={a} />
          <Card
            title="Active findings"
            actions={
              <div className="flex items-center gap-3 text-xs">
                {a.permissions.manage_assets && (
                  <Link className="text-accent hover:underline" to={`/assets/new?assessment=${a.id}`}>
                    Add asset
                  </Link>
                )}
                {a.permissions.write_findings && (
                  <Link className="text-accent hover:underline" to={`/vulnerabilities/new?assessment=${a.id}`}>
                    New finding
                  </Link>
                )}
                <Link className="text-accent hover:underline" to={`/vulnerabilities/duplicates?assessment=${a.id}`}>
                  Duplicates & correlation
                </Link>
                <Link className="text-accent hover:underline" to={`/vulnerabilities/risk?assessment=${a.id}`}>
                  Risk intelligence
                </Link>
                <Link className="text-accent hover:underline" to={`/attack-graph?assessment=${a.id}`}>
                  Attack graph
                </Link>
                <Link className="text-accent hover:underline" to={`/vulnerabilities?assessment=${a.id}`}>
                  All findings →
                </Link>
              </div>
            }
          >
            <FindingsTable params={{ assessment_id: a.id, status: ["open", "confirmed", "retest_required"], page_size: 10 }} compact />
          </Card>
          <RemediationCard assessmentId={a.id} />
          <Card
            title="Scan imports"
            bodyClassName="p-0"
            actions={
              a.permissions.write_findings && a.permissions.manage_assets ? (
                <Link className="text-xs text-accent hover:underline" to={`/vulnerabilities/import?assessment=${a.id}`}>
                  Import scan results
                </Link>
              ) : undefined
            }
          >
            <ImportsTable assessmentId={a.id} pageSize={5} compact />
          </Card>
          <Members a={a} onChanged={refresh} />
        </div>
        <Activity id={a.id} refreshKey={activityKey} />
      </div>
    </div>
  );
}

function BackLink() {
  return (
    <Link to="/assessments" className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink">
      <ArrowLeft size={13} /> Assessments
    </Link>
  );
}

// ------------------------------------------------------------------ header
function Header({ a, onChanged }: { a: AssessmentDetail; onChanged: () => void }) {
  const navigate = useNavigate();
  const status = useAction();
  const [confirmDelete, setConfirmDelete] = useState(false);

  const changeStatus = async (s: AssessmentStatus) => {
    if (s === a.status) return;
    if (await status.run(() => api.update(a.id, { status: s }))) onChanged();
  };

  return (
    <div className="space-y-3">
      <BackLink />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate text-xl font-semibold text-ink">{a.name}</h1>
            <StatusBadge status={a.status} />
            {a.my_role && <Pill>You: {MEMBER_ROLE_LABEL[a.my_role]}</Pill>}
          </div>
          <p className="mt-1 text-sm text-ink-muted">
            {a.client_name}
            {a.application_name ? ` · ${a.application_name}` : ""} · {ASSESSMENT_TYPE_LABEL[a.assessment_type]}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {a.permissions.edit && (
            <>
              <Select aria-label="Change status" value={a.status} disabled={status.pending} onChange={(e) => changeStatus(e.target.value as AssessmentStatus)}>
                {Object.entries(ASSESSMENT_STATUS_LABEL).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </Select>
              <Button onClick={() => navigate(`/assessments/${a.id}/edit`)}>
                <Pencil size={14} /> Edit
              </Button>
            </>
          )}
          {a.permissions.delete && (
            <Button onClick={() => setConfirmDelete(true)} className="hover:!border-sev-critical/50 hover:!text-sev-critical">
              <Trash2 size={14} /> Delete
            </Button>
          )}
        </div>
      </div>
      {status.error && <ErrorState message={status.error.message} requestId={status.error.requestId} />}
      {!a.permissions.edit && (
        <p className="text-xs text-ink-faint">Read-only: you can view this assessment but not change it.</p>
      )}
      <DeleteDialog a={a} open={confirmDelete} onClose={() => setConfirmDelete(false)} />
    </div>
  );
}

function DeleteDialog({ a, open, onClose }: { a: AssessmentDetail; open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [typed, setTyped] = useState("");
  const del = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (typed !== a.name) return;
    const done = await del.run(async () => {
      await api.remove(a.id);
      return true;
    });
    if (done) navigate("/assessments", { replace: true });
  };
  return (
    <Dialog open={open} title="Delete assessment" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-ink-muted">
          This permanently deletes <span className="font-medium text-ink">{a.name}</span> with its {a.asset_count} assets,{" "}
          {a.vulnerability_count} findings, evidence and reports. The audit trail is kept. This cannot be undone.
        </p>
        <Field label={`Type the assessment name to confirm`} htmlFor="confirm-name">
          <TextInput id="confirm-name" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
        </Field>
        {del.error && <ErrorState message={del.error.message} requestId={del.error.requestId} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={typed !== a.name || del.pending} className="!border-sev-critical/50 !bg-sev-critical/15 !text-sev-critical">
            {del.pending ? "Deleting…" : "Delete permanently"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- overview
function Overview({ a }: { a: AssessmentDetail }) {
  const rows: [string, string][] = [
    ["Client / organization", a.client_name],
    ["Application", a.application_name ?? "—"],
    ["Assessment type", ASSESSMENT_TYPE_LABEL[a.assessment_type]],
    ["Environment", ENVIRONMENT_LABEL[a.environment]],
    ["Start date", dateLong(a.start_date)],
    ["End date", dateLong(a.end_date)],
    ["Created by", a.created_by_name ?? "—"],
    ["Last updated", fmtRelative(a.updated_at)],
  ];
  return (
    <Card title="Overview">
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs text-ink-faint">{k}</dt>
            <dd className="text-sm text-ink">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-5 grid gap-4 sm:grid-cols-3">
        {(
          [
            ["Assets", a.asset_count, `/assets?assessment=${a.id}`],
            ["Findings", a.vulnerability_count, `/vulnerabilities?assessment=${a.id}&status=all`],
            ["Team members", a.member_count, undefined],
          ] as const
        ).map(([k, v, to]) => {
          const body = (
            <>
              <div className="tabular text-xl font-semibold text-ink">{v}</div>
              <div className="text-xs text-ink-muted">{k}</div>
            </>
          );
          const cls = "rounded-lg border border-line bg-navy-850/50 px-4 py-3";
          return to ? (
            <Link key={k} to={to} className={`${cls} hover:border-accent/50`}>
              {body}
            </Link>
          ) : (
            <div key={k} className={cls}>
              {body}
            </div>
          );
        })}
      </div>
      {(["scope", "description"] as const).map((k) => (
        <div key={k} className="mt-5">
          <h3 className="text-xs text-ink-faint">{k === "scope" ? "Scope" : "Description"}</h3>
          {a[k] ? (
            <p className="mt-1 whitespace-pre-wrap break-words text-sm text-ink">{a[k]}</p>
          ) : (
            <p className="mt-1 text-sm text-ink-faint">Not provided.</p>
          )}
        </div>
      ))}
    </Card>
  );
}

// ----------------------------------------------------------------- members
function Members({ a, onChanged }: { a: AssessmentDetail; onChanged: () => void }) {
  const action = useAction();
  const canManage = a.permissions.manage_members;
  const directory = useApi(canManage ? `users` : null, (s) => usersApi.list(s));
  const candidates = useMemo(
    () => (directory.data ?? []).filter((u) => !a.members.some((m) => m.user_id === u.id)),
    [directory.data, a.members],
  );
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState<MemberRole>("tester");
  const selectedIsViewer = candidates.find((u) => u.id === userId)?.role === "viewer";
  const effectiveRole: MemberRole = selectedIsViewer ? "observer" : role;

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!userId) return;
    if (await action.run(() => api.addMember(a.id, userId, effectiveRole))) {
      setUserId("");
      onChanged();
    }
  };
  const changeRole = async (m: Member, r: MemberRole) => {
    if (await action.run(() => api.updateMember(a.id, m.user_id, r))) onChanged();
  };
  const remove = async (m: Member) => {
    if (await action.run(() => api.removeMember(a.id, m.user_id))) onChanged();
  };

  return (
    <Card title="Assigned team" subtitle="Members can see this assessment. Leads can edit it and manage the team.">
      {action.error && (
        <div className="mb-4">
          <ErrorState message={action.error.message} requestId={action.error.requestId} />
        </div>
      )}
      {a.members.length === 0 ? (
        <EmptyState title="No members yet" />
      ) : (
        <ul className="divide-y divide-line/60">
          {a.members.map((m) => (
            <li key={m.user_id} className="flex flex-wrap items-center gap-3 py-2.5">
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium text-ink">
                  {m.full_name}
                  {!m.is_active && <span className="ml-2 text-xs text-ink-faint">(deactivated)</span>}
                </div>
                <div className="truncate text-xs text-ink-faint">
                  {m.email} · {USER_ROLE_LABEL[m.user_role]}
                </div>
              </div>
              {canManage ? (
                <>
                  <Select
                    aria-label={`Role for ${m.full_name}`}
                    value={m.role}
                    disabled={action.pending || m.user_role === "viewer"}
                    title={m.user_role === "viewer" ? "Read-only Viewers can only be observers" : undefined}
                    onChange={(e) => changeRole(m, e.target.value as MemberRole)}
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {MEMBER_ROLE_LABEL[r]}
                      </option>
                    ))}
                  </Select>
                  <Button variant="ghost" size="sm" aria-label={`Remove ${m.full_name}`} disabled={action.pending} onClick={() => remove(m)}>
                    <UserMinus size={15} />
                  </Button>
                </>
              ) : (
                <Pill>{MEMBER_ROLE_LABEL[m.role]}</Pill>
              )}
            </li>
          ))}
        </ul>
      )}
      {canManage && (
        <form onSubmit={add} className="mt-4 flex flex-wrap items-end gap-2 border-t border-line/60 pt-4">
          <Field label="Add a team member" htmlFor="add-user" className="min-w-[14rem] flex-1">
            <Select id="add-user" className="w-full" value={userId} onChange={(e) => setUserId(e.target.value)} disabled={!directory.data}>
              <option value="">{directory.loading ? "Loading users…" : candidates.length ? "Choose a person…" : "Everyone is already a member"}</option>
              {candidates.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.full_name} — {USER_ROLE_LABEL[u.role]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Role" htmlFor="add-role" hint={selectedIsViewer ? "Viewers can only observe." : undefined}>
            <Select id="add-role" value={effectiveRole} disabled={selectedIsViewer} onChange={(e) => setRole(e.target.value as MemberRole)}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {MEMBER_ROLE_LABEL[r]}
                </option>
              ))}
            </Select>
          </Field>
          <Button type="submit" variant="primary" disabled={!userId || action.pending}>
            <UserPlus size={14} /> Add
          </Button>
        </form>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- activity
function Activity({ id, refreshKey }: { id: string; refreshKey: number }) {
  const [pages, setPages] = useState(1);
  return (
    <Card title="Activity history" subtitle="Every change to this assessment" bodyClassName="max-h-[40rem] overflow-y-auto">
      <ol className="relative space-y-4 border-l border-line pl-4">
        {Array.from({ length: pages }, (_, i) => (
          <ActivityPage key={`${refreshKey}:${i}`} id={id} page={i + 1} last={i + 1 === pages} onMore={() => setPages((p) => p + 1)} />
        ))}
      </ol>
    </Card>
  );
}

function ActivityPage({ id, page, last, onMore }: { id: string; page: number; last: boolean; onMore: () => void }) {
  const res = useApi(`activity:${id}:${page}`, (s) => api.activity(id, page, s));
  if (res.error) return <li className="text-sm text-sev-critical">{res.error.message}</li>;
  if (!res.data) return <li className="text-sm text-ink-faint">Loading…</li>;
  const { items, total, page_size } = res.data;
  if (page === 1 && items.length === 0) return <li className="text-sm text-ink-faint">No activity yet.</li>;
  return (
    <>
      {items.map((x: ActivityItem) => (
        <li key={x.id} className="relative">
          <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-accent/70 ring-4 ring-navy-900" />
          <p className="text-sm text-ink">{x.summary}</p>
          <p className="mt-0.5 text-xs text-ink-faint">
            {x.actor_name ?? "System"} · <time dateTime={x.created_at}>{fmtRelative(x.created_at)}</time>
          </p>
        </li>
      ))}
      {last && page * page_size < total && (
        <li>
          <Button size="sm" variant="ghost" onClick={onMore}>
            Load older activity
          </Button>
        </li>
      )}
    </>
  );
}
