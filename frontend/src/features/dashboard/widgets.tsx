import clsx from "clsx";
import { Link } from "react-router";
import { Activity, ArrowRight, Boxes, ClipboardList, Gauge, Route, ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";

import type { Dashboard, SeverityCounts } from "../../api/types";
import { EmptyState, Pill, SeverityBadge, ValidationBadge } from "../../components/ui";
import { fmtNumber, fmtRelative, humanize } from "../../lib/format";
import { BAND_BAR, BAND_LABEL, BAND_ORDER } from "../risk/riskLabels";
import {
  FINDING_STATUS_LABEL,
  SEVERITIES,
  SEVERITY_CLASS,
  SEVERITY_HEX,
  SEVERITY_LABEL,
  VALIDATION_META,
  VALIDATION_STATUSES,
  type Severity,
} from "../../lib/severity";

// ------------------------------------------------------------------ KPIs
function Stat({ label, value, hint, icon, accent }: { label: string; value: number; hint?: ReactNode; icon: ReactNode; accent?: string }) {
  return (
    <div className="animate-fade-up rounded-xl border border-line bg-gradient-to-b from-navy-900 to-navy-900/70 p-4 shadow-card">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-ink-faint">{label}</span>
        <span className={clsx("text-ink-faint", accent)}>{icon}</span>
      </div>
      <div className="tabular mt-2 text-2xl font-semibold text-ink">{fmtNumber(value)}</div>
      {hint && <div className="mt-1 text-xs text-ink-muted">{hint}</div>}
    </div>
  );
}

export function KpiGrid({
  totals,
  selected,
  onToggleSeverity,
}: {
  totals: Dashboard["totals"];
  selected: Severity[];
  onToggleSeverity: (s: Severity) => void;
}) {
  const sevCards: Severity[] = ["critical", "high", "medium", "low"];
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
      <Stat label="Assessments" value={totals.assessments} icon={<ClipboardList size={16} />} />
      <Stat label="Assets" value={totals.assets} icon={<Boxes size={16} />} />
      <Stat
        label="Vulnerabilities"
        value={totals.vulnerabilities}
        icon={<ShieldAlert size={16} />}
        hint={`${fmtNumber(totals.active_vulnerabilities)} active · ${fmtNumber(totals.severity.info)} informational`}
      />
      {sevCards.map((s) => {
        const c = SEVERITY_CLASS[s];
        const on = selected.includes(s);
        return (
          <button
            key={s}
            type="button"
            aria-pressed={on}
            onClick={() => onToggleSeverity(s)}
            title={on ? `Remove ${SEVERITY_LABEL[s]} filter` : `Show only ${SEVERITY_LABEL[s]} (combine with others)`}
            className={clsx(
              "animate-fade-up group relative overflow-hidden rounded-xl border bg-gradient-to-b from-navy-900 to-navy-900/70 p-4 text-left shadow-card transition-colors",
              on ? clsx("ring-1 ring-inset", c.ring, "border-transparent") : "border-line hover:border-line-strong",
            )}
          >
            <span className={clsx("absolute inset-x-0 top-0 h-0.5", c.dot)} />
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-ink-faint">{SEVERITY_LABEL[s]}</span>
              <span className={clsx("h-2 w-2 rounded-full", c.dot)} />
            </div>
            <div className={clsx("tabular mt-2 text-2xl font-semibold", c.text)}>{fmtNumber(totals.severity[s])}</div>
            <div className="mt-1 text-xs text-ink-faint group-hover:text-ink-muted">{on ? "Filter on" : "Click to filter"}</div>
          </button>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------- Severity mini-bar
export function SeverityBar({ counts }: { counts: SeverityCounts }) {
  const total = SEVERITIES.reduce((n, s) => n + counts[s], 0) || 1;
  return (
    <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-navy-800" aria-hidden>
      {SEVERITIES.map((s) =>
        counts[s] ? <div key={s} style={{ width: `${(counts[s] / total) * 100}%`, background: SEVERITY_HEX[s] }} /> : null,
      )}
    </div>
  );
}

// -------------------------------------------------------------- Assets
export function AssetsTable({ rows }: { rows: Dashboard["most_vulnerable_assets"] }) {
  if (rows.length === 0) return <EmptyState title="No affected assets">Findings linked to assets will rank here.</EmptyState>;
  return (
    <table className="w-full min-w-[28rem] text-sm">
      <thead>
        <tr className="text-left text-[11px] uppercase tracking-wider text-ink-faint">
          <th className="pb-2 font-medium">Asset</th>
          <th className="hidden pb-2 font-medium sm:table-cell">Severity mix</th>
          <th className="pb-2 text-right font-medium">Findings</th>
          <th className="pb-2 text-right font-medium" title="Critical×10 + High×5 + Medium×2 + Low×1">
            Weight
          </th>
        </tr>
      </thead>
      <tbody className="divide-y divide-line/60">
        {rows.map((r) => (
          <tr key={r.asset_id}>
            <td className="py-2.5 pr-3">
              <div className="truncate font-medium text-ink" title={r.name}>
                {r.name}
              </div>
              <div className="truncate text-xs text-ink-faint">
                {humanize(r.asset_type)} · {r.assessment_name}
              </div>
            </td>
            <td className="hidden w-40 py-2.5 pr-3 sm:table-cell">
              <SeverityBar counts={r.severity} />
              <div className="mt-1 flex gap-2 text-[11px] text-ink-faint">
                {r.severity.critical > 0 && <span className="text-sev-critical">{r.severity.critical}C</span>}
                {r.severity.high > 0 && <span className="text-sev-high">{r.severity.high}H</span>}
                {r.severity.medium > 0 && <span className="text-sev-medium">{r.severity.medium}M</span>}
                {r.severity.low > 0 && <span className="text-sev-low">{r.severity.low}L</span>}
              </div>
            </td>
            <td className="tabular py-2.5 text-right text-ink-muted">{r.total}</td>
            <td className="tabular py-2.5 text-right font-medium text-ink">{r.weighted_score}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// -------------------------------------------------------- Applications
export function AppsTable({ rows }: { rows: Dashboard["top_applications"] }) {
  if (rows.length === 0) return <EmptyState title="No affected applications" />;
  return (
    <ul className="divide-y divide-line/60">
      {rows.map((r) => (
        <li key={r.application_name} className="flex items-center gap-3 py-2.5">
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm font-medium text-ink">{r.application_name}</div>
            <div className="text-xs text-ink-faint">
              {r.assessments} assessment{r.assessments === 1 ? "" : "s"} · {r.total} findings
            </div>
          </div>
          {r.critical > 0 && <SeverityBadge severity="critical" count={r.critical} />}
          {r.high > 0 && <SeverityBadge severity="high" count={r.high} />}
        </li>
      ))}
    </ul>
  );
}

// ------------------------------------------------------------ Categories
export function CategoryBars({ rows }: { rows: Dashboard["top_categories"] }) {
  if (rows.length === 0) return <EmptyState title="No categories yet" />;
  const max = Math.max(...rows.map((r) => r.count), 1);
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => (
        <li key={r.category}>
          <div className="mb-1 flex justify-between text-xs">
            <span className="truncate text-ink">{r.category}</span>
            <span className="tabular text-ink-muted">{r.count}</span>
          </div>
          <div className="h-1.5 rounded-full bg-navy-800">
            <div className="h-1.5 rounded-full bg-accent/70" style={{ width: `${(r.count / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function StatusList({ rows }: { rows: Dashboard["status_breakdown"] }) {
  const total = rows.reduce((n, r) => n + r.count, 0);
  if (total === 0) return <EmptyState title="No findings" />;
  return (
    <ul className="grid grid-cols-1 gap-x-8 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
      {rows.map((r) => (
        <li key={r.status} className="flex justify-between border-b border-line/40 pb-1.5">
          <span className="text-ink-muted">{FINDING_STATUS_LABEL[r.status]}</span>
          <span className="tabular font-medium text-ink">{r.count}</span>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------- Attack paths
export function AttackPaths({ data }: { data: Dashboard["attack_paths"] }) {
  const prefix = data.capped ? "≥ " : "";
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {VALIDATION_STATUSES.map((s) => {
          const m = VALIDATION_META[s];
          return (
            <div key={s} className={clsx("rounded-lg border bg-navy-850/60 p-3", m.border)} title={m.hint}>
              <div className={clsx("tabular text-xl font-semibold", m.text)}>
                {prefix}
                {data.by_status[s]}
              </div>
              <div className="mt-0.5 text-[11px] text-ink-muted">{m.label}</div>
            </div>
          );
        })}
      </div>
      {data.total === 0 ? (
        <EmptyState icon={<Route size={22} />} title="No potential attack paths mapped">
          {data.entry_points === 0 || data.sensitive_resources === 0
            ? "Paths need at least one entry point and one sensitive resource in an assessment's attack graph."
            : "Entry points and sensitive resources exist, but no relationships through a weakness connect them yet."}
        </EmptyState>
      ) : (
        <ul className="space-y-2.5">
          {data.examples.map((p, i) => (
            <li key={i} className={clsx("rounded-lg border bg-navy-850/40 p-3", VALIDATION_META[p.validation_status].border)}>
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <ValidationBadge status={p.validation_status} />
                <Pill>{p.hops} hops</Pill>
                <Link to={`/attack-graph?assessment=${p.assessment_id}`} className="truncate text-xs text-ink-faint hover:text-accent">
                  {p.assessment_name} · open graph
                </Link>
              </div>
              <ol className="flex flex-wrap items-center gap-1 text-xs text-ink">
                {p.node_labels.map((label, j) => (
                  <li key={j} className="flex items-center gap-1">
                    {j > 0 && <ArrowRight size={12} className="text-ink-faint" aria-hidden />}
                    <span className="rounded bg-navy-800 px-1.5 py-0.5">{label}</span>
                  </li>
                ))}
              </ol>
            </li>
          ))}
        </ul>
      )}
      <p className="text-[11px] leading-relaxed text-ink-faint">
        Potential paths only — not evidence of successful exploitation. A path is rated by its weakest hop; any
        AI-suggested hop keeps the whole path AI-suggested. Each path passes through at least one weakness; findings
        that are false positives, fixed or closed are left out.
      </p>
    </div>
  );
}

// --------------------------------------------------------------- Activity
export function ActivityFeed({ rows }: { rows: Dashboard["recent_activity"] }) {
  if (rows.length === 0)
    return (
      <EmptyState icon={<Activity size={22} />} title="No activity in this period">
        Assessment, finding and report changes are recorded in the audit log.
      </EmptyState>
    );
  return (
    <ol className="relative space-y-4 border-l border-line pl-4">
      {rows.map((r) => (
        <li key={r.id} className="relative">
          <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-accent/70 ring-4 ring-navy-900" />
          <p className="text-sm text-ink">{r.summary}</p>
          <p className="mt-0.5 text-xs text-ink-faint">
            {r.actor_name ?? "System"}
            {r.assessment_name ? ` · ${r.assessment_name}` : ""} · <time dateTime={r.created_at}>{fmtRelative(r.created_at)}</time>
          </p>
        </li>
      ))}
    </ol>
  );
}

// ----------------------------------------------------- contextual risk (P8)
export function ContextualRisk({ data, assessmentId }: { data: Dashboard["contextual_risk"]; assessmentId?: string }) {
  const total = BAND_ORDER.reduce((n, b) => n + data.by_band[b], 0);
  const max = Math.max(1, ...BAND_ORDER.map((b) => data.by_band[b]));
  return (
    <div className="space-y-2" aria-label="Contextual risk">
      <p className="flex items-center gap-1.5 text-xs font-medium text-ink">
        <Gauge size={13} className="text-accent" /> Contextual risk (VULNEX 0–100, saved scores)
      </p>
      {total === 0 ? (
        <p className="text-xs text-ink-muted">
          {data.not_calculated > 0 ? `${fmtNumber(data.not_calculated)} live finding(s) have no saved contextual score yet.` : "No live findings."}
        </p>
      ) : (
        <ul className="space-y-1">
          {BAND_ORDER.map((b) => (
            <li key={b} className="flex items-center gap-2 text-xs">
              <span className="w-24 shrink-0 text-ink-muted">
                <span className="font-mono">{b}</span> {BAND_LABEL[b]}
              </span>
              <span className="h-2 flex-1 overflow-hidden rounded bg-navy-800">
                <span className={clsx("block h-full", BAND_BAR[b])} style={{ width: `${(data.by_band[b] / max) * 100}%` }} />
              </span>
              <span className="tabular w-8 text-right text-ink">{fmtNumber(data.by_band[b])}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="text-[11px] text-ink-faint">
        {total > 0 && data.not_calculated > 0 && `${fmtNumber(data.not_calculated)} not saved yet · `}
        {data.stale_model > 0 && `${fmtNumber(data.stale_model)} from an older model · `}
        {data.last_calculated_at ? `saved ${fmtRelative(data.last_calculated_at)} · ` : ""}
        <Link to={`/vulnerabilities/risk${assessmentId ? `?assessment=${assessmentId}` : ""}`} className="text-accent hover:underline">
          Risk intelligence
        </Link>
      </p>
    </div>
  );
}
