import { ChevronDown, ChevronRight, Download, ScrollText } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { ApiError, saveBlob } from "../../api/client";
import { auditLog, team } from "../../api/endpoints";
import type { AuditEntry, AuditFilters } from "../../api/types";
import { useAuth } from "../../app/AuthContext";
import { Button, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { TextInput } from "../../components/ui/form";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtNumber } from "../../lib/format";

const PAGE_SIZE = 50;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const ENTITY_LINK: Record<string, (id: string) => string> = {
  vulnerability: (id) => `/vulnerabilities/${id}`,
  assessment: (id) => `/assessments/${id}`,
  asset: (id) => `/assets/${id}`,
  evidence: (id) => `/evidence/${id}`,
  report: (id) => `/reports/${id}`,
  user: (id) => `/team/users/${id}`,
};

/** The workspace's audit log, for administrators and security managers. */
export function AuditLogTab() {
  // Always the signed-in person's own workspace, whichever is selected.
  const { me } = useAuth();
  const { get, set, page } = useUrlState();
  const facets = useApi("audit-facets", (s) => auditLog.facets(s));
  const people = useApi("audit-people", (s) => team.list({ status: "all", page_size: 100 }, s));
  const choices = useAssessmentChoices(me?.organization.id);
  const actor = get("actor");
  const filters: AuditFilters = {
    q: get("q") || undefined,
    action: get("action") || undefined,
    entity_type: get("entity") || undefined,
    actor_id: actor && actor !== "system" ? actor : undefined,
    system_only: actor === "system" || undefined,
    assessment_id: get("assessment") || undefined,
    date_from: DATE.test(get("from")) ? get("from") : undefined,
    date_to: DATE.test(get("to")) ? get("to") : undefined,
  };
  const key = `audit:${JSON.stringify(filters)}:${page}`;
  const list = useApi(key, (s) => auditLog.list(filters, page, s), { keepPrevious: true });
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string>();
  const filtered = Object.values(filters).some(Boolean);

  const exportCsv = async () => {
    setExporting(true);
    setExportError(undefined);
    try {
      const { blob, filename } = await auditLog.exportCsv(filters);
      saveBlob(blob, filename);
    } catch (e) {
      setExportError(e instanceof ApiError ? e.message : "The export failed.");
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-4">
      <p className="text-xs text-ink-faint">
        Every change in {me?.organization.name ?? "your workspace"} is recorded here and can't be edited or deleted. Notes are shown with
        credentials masked.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-[14rem] flex-1">
          <SearchInput
            value={get("q")}
            onChange={(v) => set({ q: v || null })}
            label="Search the audit log"
            placeholder="Search summaries"
          />
        </div>
        <Select aria-label="Action" value={filters.action ?? ""} onChange={(e) => set({ action: e.target.value || null })}>
          <option value="">All actions</option>
          {groups(facets.data?.actions.map((a) => a.value) ?? []).map((g) => (
            <optgroup key={g.prefix} label={g.prefix}>
              <option value={`${g.prefix}.`}>Any {g.prefix} action</option>
              {g.actions.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </optgroup>
          ))}
        </Select>
        <Select aria-label="Person" value={actor} onChange={(e) => set({ actor: e.target.value || null })}>
          <option value="">Anyone</option>
          <option value="system">System (no person)</option>
          {people.data?.items.map((u) => (
            <option key={u.id} value={u.id}>
              {u.full_name}
            </option>
          ))}
          {/* Chosen from a user's page but past the first 100 names: keep it selectable. */}
          {actor && actor !== "system" && people.data && !people.data.items.some((u) => u.id === actor) && (
            <option value={actor}>Chosen person</option>
          )}
        </Select>
        <Select aria-label="Assessment" value={filters.assessment_id ?? ""} onChange={(e) => set({ assessment: e.target.value || null })}>
          <option value="">Any assessment</option>
          {choices.items.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </Select>
        <label className="text-xs text-ink-faint">
          From
          <TextInput
            type="date"
            aria-label="From date"
            className="mt-1 block w-40"
            value={filters.date_from ?? ""}
            onChange={(e) => set({ from: e.target.value || null })}
          />
        </label>
        <label className="text-xs text-ink-faint">
          To
          <TextInput
            type="date"
            aria-label="To date"
            className="mt-1 block w-40"
            value={filters.date_to ?? ""}
            onChange={(e) => set({ to: e.target.value || null })}
          />
        </label>
        <Button onClick={exportCsv} disabled={exporting || !list.data?.total}>
          <Download size={14} /> {exporting ? "Exporting…" : "Export CSV"}
        </Button>
      </div>
      {exportError && <ErrorState message={exportError} />}
      {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
      {!list.data && !list.error && <Skeleton className="h-64" />}
      {list.data && list.data.total === 0 && (
        <EmptyState icon={<ScrollText size={22} />} title={filtered ? "No entries match" : "Nothing recorded yet"}>
          {filtered ? "Change or clear the filters." : "Changes in the workspace will appear here."}
        </EmptyState>
      )}
      {list.data && list.data.total > 0 && (
        <div className="overflow-x-auto rounded-xl border border-line" aria-busy={list.loading}>
          <table className="w-full text-sm">
            <thead className="bg-navy-900 text-left text-xs text-ink-faint">
              <tr>
                <th className="w-6 px-2 py-2" />
                <th className="px-3 py-2 font-medium">Time (UTC)</th>
                <th className="px-3 py-2 font-medium">Person</th>
                <th className="px-3 py-2 font-medium">Action</th>
                <th className="px-3 py-2 font-medium">What happened</th>
                <th className="px-3 py-2 font-medium">IP address</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {list.data.items.map((e) => (
                <Row key={e.id} e={e} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list.data && (
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-ink-faint">
          <span>
            {fmtNumber(list.data.total)} entr{list.data.total === 1 ? "y" : "ies"}
            {list.data.total > 50_000 && " · exports hold the newest 50,000"}
          </span>
          <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={(p) => set({ page: String(p) })} />
        </div>
      )}
    </div>
  );
}

function groups(actions: string[]): { prefix: string; actions: string[] }[] {
  const by = new Map<string, string[]>();
  for (const a of [...actions].sort()) {
    const prefix = a.split(".")[0] ?? a;
    by.set(prefix, [...(by.get(prefix) ?? []), a]);
  }
  return [...by.entries()].map(([prefix, list]) => ({ prefix, actions: list }));
}

function Row({ e }: { e: AuditEntry }) {
  const [open, setOpen] = useState(false);
  const hasDetails = Object.keys(e.details).length > 0;
  const link = e.entity_id && ENTITY_LINK[e.entity_type]?.(e.entity_id);
  return (
    <>
      <tr className="align-top">
        <td className="px-2 py-2">
          {hasDetails && (
            <button
              type="button"
              aria-expanded={open}
              aria-label={open ? "Hide details" : "Show details"}
              onClick={() => setOpen(!open)}
              className="rounded p-0.5 text-ink-faint hover:text-ink"
            >
              {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            </button>
          )}
        </td>
        <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-ink-muted">{e.created_at.replace("T", " ").slice(0, 19)}</td>
        <td className="px-3 py-2 text-ink-muted">
          {e.actor ? (
            <>
              {e.actor.name}
              <span className="block text-[11px] text-ink-faint">{e.actor.email}</span>
            </>
          ) : (
            <span className="text-ink-faint">System</span>
          )}
        </td>
        <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-ink-muted">{e.action}</td>
        <td className="px-3 py-2 text-ink">
          {link ? (
            <Link to={link} className="hover:text-accent">
              {e.summary}
            </Link>
          ) : (
            e.summary
          )}
          {e.assessment_name && <span className="block text-[11px] text-ink-faint">{e.assessment_name}</span>}
        </td>
        <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-ink-faint">{e.ip_address ?? "—"}</td>
      </tr>
      {open && (
        <tr>
          <td />
          <td colSpan={5} className="px-3 pb-3">
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-navy-850 p-3 font-mono text-xs text-ink-muted">
              {JSON.stringify(e.details, null, 2)}
            </pre>
          </td>
        </tr>
      )}
    </>
  );
}
