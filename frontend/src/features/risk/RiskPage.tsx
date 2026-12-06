import clsx from "clsx";
import { CheckCircle2, Gauge, Info, RefreshCw, Route, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { risk as api } from "../../api/endpoints";
import type { AcceptanceState, RiskFactorKey, RiskSummary } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, SeverityBadge, Skeleton, ValidationBadge } from "../../components/ui";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { useUrlState } from "../../hooks/useUrlState";
import { fmtDate, fmtRelative } from "../../lib/format";
import { StatusBadge } from "../vulnerabilities/FindingBadges";
import { AcceptanceBadge, BandBadge, ContextualScore } from "./riskBadges";
import { ACCEPTANCE_LABEL, BAND_BAR, BAND_LABEL, BAND_ORDER, MISSING_INPUT_LABEL, MODEL_FACTORS } from "./riskLabels";

const TABS = [
  { id: "findings", label: "Ranked findings" },
  { id: "paths", label: "Attack-path risk" },
  { id: "acceptances", label: "Risk acceptances" },
] as const;
type Tab = (typeof TABS)[number]["id"];

/** Risk intelligence for one assessment (Phase 8). */
export function RiskPage() {
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const { get, set } = useUrlState();
  const assessment = choices.items.find((a) => a.id === get("assessment"));
  const tab: Tab = TABS.find((t) => t.id === get("tab"))?.id ?? "findings";
  const [flash, setFlash] = useState<string>();
  const [version, setVersion] = useState(0);

  return (
    <div className="space-y-5">
      <div>
        <Link to="/vulnerabilities" className="text-xs text-ink-muted hover:text-ink">
          ← Vulnerability Management
        </Link>
        <h1 className="mt-2 text-xl font-semibold text-ink">Risk intelligence</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">
          VULNEX ranks findings by a <strong className="font-medium text-ink">contextual risk score</strong> (0–100) built from the
          official CVSS, the asset, the analyst's knowledge and the attack graph. It is shown next to the official CVSS score,
          never instead of it, and every score lists the factors behind it.
        </p>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <label className="text-xs text-ink-faint">
          Assessment
          <Select
            aria-label="Assessment"
            className="mt-1 block min-w-[16rem]"
            value={assessment?.id ?? ""}
            onChange={(e) => {
              setFlash(undefined);
              set({ assessment: e.target.value || null, band: null, q: null, state: null });
            }}
          >
            <option value="">Choose…</option>
            {choices.items.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </Select>
        </label>
      </div>
      {choices.error && <ErrorState message={choices.error.message} requestId={choices.error.requestId} onRetry={choices.reload} />}
      {!assessment ? (
        choices.data ? (
          <EmptyState icon={<Gauge size={22} />} title="Choose an assessment">
            Risk is calculated within one assessment, from its own findings, assets and attack graph.
          </EmptyState>
        ) : (
          <Skeleton className="h-40" />
        )
      ) : (
        <>
          <Summary
            assessmentId={assessment.id}
            version={version}
            onRecalculated={(m) => {
              setFlash(m);
              setVersion((x) => x + 1);
            }}
          />
          {flash && (
            <p role="status" className="flex items-center gap-2 rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink">
              <CheckCircle2 size={15} className="text-accent" /> {flash}
            </p>
          )}
          <div role="tablist" aria-label="Views" className="flex flex-wrap gap-1 border-b border-line">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => set({ tab: t.id === "findings" ? null : t.id })}
                className={clsx(
                  "-mb-px border-b-2 px-3 py-2 text-sm",
                  tab === t.id ? "border-accent text-ink" : "border-transparent text-ink-muted hover:text-ink",
                )}
              >
                {t.label}
              </button>
            ))}
          </div>
          {tab === "findings" && <FindingsTab assessmentId={assessment.id} version={version} />}
          {tab === "paths" && <PathsTab assessmentId={assessment.id} version={version} />}
          {tab === "acceptances" && <AcceptancesTab assessmentId={assessment.id} version={version} />}
          <ModelNote />
        </>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ summary
function Summary({ assessmentId, version, onRecalculated }: { assessmentId: string; version: number; onRecalculated: (m: string) => void }) {
  const res = useApi(`risk-summary:${assessmentId}:${version}`, (s) => api.summary(assessmentId, s), { keepPrevious: true });
  const act = useAction();
  const { get, set } = useUrlState();
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  const s = res.data;
  if (!s) return <Skeleton className="h-36" />;
  const recalc = async () => {
    const out = await act.run(() => api.recalculate(assessmentId));
    if (out) onRecalculated(`Saved the contextual scores of ${out.scored} finding(s); ${out.changed} changed.`);
  };
  const band = get("band");
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="Business priority" subtitle={`${s.scored} live finding(s) scored · ${s.not_live} fixed, closed or false positive`} className="xl:col-span-2">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {BAND_ORDER.map((code) => (
            <button
              key={code}
              type="button"
              aria-pressed={band === code}
              onClick={() => set({ band: band === code ? null : code, tab: null })}
              className={clsx(
                "rounded-lg border px-3 py-2.5 text-left transition-colors",
                band === code ? "border-accent bg-accent/10" : "border-line hover:border-line-strong",
              )}
            >
              <span className="flex items-center gap-2 text-xs text-ink-muted">
                <span className={clsx("h-2 w-2 rounded-full", BAND_BAR[code])} />
                <span className="font-mono">{code}</span> {BAND_LABEL[code]}
              </span>
              <span className="tabular mt-1 block text-2xl font-semibold text-ink">{s.by_band[code]}</span>
            </button>
          ))}
        </div>
        <Distribution s={s} />
      </Card>
      <Card title="Saved scores and inputs">
        <div className="space-y-3 text-sm">
          <p className="text-ink-muted">
            {s.last_calculated_at ? `Last saved ${fmtRelative(s.last_calculated_at)}.` : "No scores saved yet."}{" "}
            {s.stale > 0 ? (
              <span className="text-sev-medium">{s.stale} saved score(s) differ from the current data.</span>
            ) : (
              s.last_calculated_at && "All saved scores are current."
            )}
          </p>
          {s.can_recalculate && (
            <Button size="sm" variant={s.stale ? "primary" : "subtle"} disabled={act.pending} onClick={recalc}>
              <RefreshCw size={13} className={act.pending ? "animate-spin" : ""} /> {act.pending ? "Saving…" : "Recalculate and save"}
            </Button>
          )}
          {act.error && <ErrorState message={act.error.message} requestId={act.error.requestId} />}
          <p className="text-[11px] text-ink-faint">
            Scores on this page are always current. Saving keeps a copy on each finding (with the model version) for lists, the
            dashboard and reports. Saving never edits a finding or its CVSS.
          </p>
          <Missing s={s} />
        </div>
      </Card>
    </div>
  );
}

function Distribution({ s }: { s: RiskSummary }) {
  const max = Math.max(1, ...s.distribution.map((b) => b.count));
  return (
    <figure className="mt-4">
      <figcaption className="mb-2 text-[11px] text-ink-faint">Contextual score distribution (VULNEX 0–100, not CVSS)</figcaption>
      <div className="flex h-24 items-end gap-1" role="img" aria-label={s.distribution.map((b) => `${b.label}: ${b.count}`).join(", ")}>
        {s.distribution.map((b) => (
          <div key={b.label} className="flex flex-1 flex-col items-center justify-end gap-1">
            <span className="tabular text-[10px] text-ink-muted">{b.count || ""}</span>
            <div className="w-full rounded-t bg-accent/70" style={{ height: `${(b.count / max) * 72}px` }} />
          </div>
        ))}
      </div>
      <div className="mt-1 flex gap-1 text-[9px] text-ink-faint">
        {s.distribution.map((b) => (
          <span key={b.label} className="flex-1 text-center">
            {b.label}
          </span>
        ))}
      </div>
    </figure>
  );
}

function Missing({ s }: { s: RiskSummary }) {
  const rows = (Object.entries(s.unrecorded) as [RiskFactorKey, number][]).filter(([, n]) => n > 0);
  if (!s.scored) return null;
  if (!rows.length) return <p className="text-xs text-ink-muted">Every factor has an input for every live finding.</p>;
  return (
    <div>
      <p className="text-xs font-medium text-ink-muted">Inputs not recorded (add nothing to the score)</p>
      <ul className="mt-1 space-y-0.5 text-xs text-ink-muted">
        {rows.map(([k, n]) => (
          <li key={k} className="flex justify-between gap-2">
            <span>{MISSING_INPUT_LABEL[k]}</span>
            <span className="tabular">
              {n} of {s.scored}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ------------------------------------------------------------------ findings
function FindingsTab({ assessmentId, version }: { assessmentId: string; version: number }) {
  const { get, set, page } = useUrlState();
  // Only known values reach the API: a mangled link falls back to the defaults.
  const band = BAND_ORDER.find((b) => b === get("band"));
  const sort = (["score", "cvss", "ref"] as const).find((x) => x === get("sort")) ?? "score";
  const params = {
    q: get("q") || undefined,
    band,
    include_not_live: get("all") === "1" || undefined,
    sort,
    page,
    page_size: 25,
  };
  const res = useApi(`risk-findings:${assessmentId}:${version}:${JSON.stringify(params)}`, (s) => api.findings(assessmentId, params, s), {
    keepPrevious: true,
  });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="w-64">
          <SearchInput value={get("q")} onChange={(q) => set({ q: q || null })} placeholder="Search ID or title" label="Search findings" />
        </div>
        <label className="text-xs text-ink-faint">
          Sort{" "}
          <Select aria-label="Sort" value={params.sort} onChange={(e) => set({ sort: e.target.value === "score" ? null : e.target.value })}>
            <option value="score">Contextual risk</option>
            <option value="cvss">Official CVSS</option>
            <option value="ref">Finding ID</option>
          </Select>
        </label>
        <label className="inline-flex items-center gap-1.5 text-sm text-ink-muted">
          <input type="checkbox" checked={!!params.include_not_live} onChange={(e) => set({ all: e.target.checked ? "1" : null })} /> Include
          fixed, closed and false positives
        </label>
        {band && (
          <Button size="sm" variant="ghost" onClick={() => set({ band: null })}>
            Showing {band} only · show all
          </Button>
        )}
      </div>
      {res.error && <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />}
      {!res.data && !res.error && <Skeleton className="h-64" />}
      {res.data && res.data.items.length === 0 && (
        <EmptyState icon={<Gauge size={20} />} title="No findings to rank">
          {page > 1 ? "There's nothing on this page." : "No live findings match these filters."}
        </EmptyState>
      )}
      {res.data && res.data.items.length > 0 && (
        <Card bodyClassName="p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-faint">
                  <th className="px-4 py-2.5 font-medium">Finding</th>
                  <th className="px-3 py-2.5 font-medium">Severity</th>
                  <th className="px-3 py-2.5 text-right font-medium">CVSS (official)</th>
                  <th className="px-3 py-2.5 text-right font-medium">Contextual risk</th>
                  <th className="px-3 py-2.5 font-medium">Priority</th>
                  <th className="px-3 py-2.5 font-medium">Inputs</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {res.data.items.map((r) => (
                  <tr key={r.finding_id}>
                    <td className="max-w-md px-4 py-2.5">
                      <Link to={`/vulnerabilities/${r.finding_id}`} className="font-mono text-xs text-accent hover:underline">
                        {r.finding_ref}
                      </Link>{" "}
                      <span className="text-ink">{r.title}</span>
                      {r.asset && <span className="block truncate text-xs text-ink-faint">{r.asset}</span>}
                    </td>
                    <td className="px-3 py-2.5">
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td className="tabular px-3 py-2.5 text-right text-ink-muted">
                      {r.official_cvss != null ? `${r.official_cvss.toFixed(1)}${r.cvss_version ? ` v${r.cvss_version}` : ""}` : "—"}
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      <ContextualScore score={r.score} />
                    </td>
                    <td className="px-3 py-2.5">
                      <BandBadge band={r.band} />
                    </td>
                    <td className="tabular px-3 py-2.5 text-xs text-ink-muted" title="Factors with a recorded input">
                      {r.score != null ? `${r.recorded}/${MODEL_FACTORS.length}` : "—"}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusBadge status={r.status} />
                        {r.acceptance_state && r.acceptance_state !== "active" && <AcceptanceBadge state={r.acceptance_state} />}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="px-4 py-3">
            <Pagination page={page} pageSize={res.data.page_size} total={res.data.total} onPage={(p) => set({ page: String(p) })} />
          </div>
        </Card>
      )}
    </div>
  );
}

// --------------------------------------------------------------------- paths
function PathsTab({ assessmentId, version }: { assessmentId: string; version: number }) {
  const res = useApi(`risk-paths:${assessmentId}:${version}`, (s) => api.paths(assessmentId, s), { keepPrevious: true });
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="h-48" />;
  const d = res.data;
  return (
    <div className="space-y-3">
      <p className="flex items-start gap-2 text-xs text-ink-muted">
        <Info size={13} className="mt-0.5 shrink-0" />
        A path's risk is its highest contextual finding score, weighted by how far its weakest step is validated (evidence-confirmed
        × 1.0, analyst-validated × 0.9, unverified × 0.6, AI-suggested × 0.5). These are potential paths: nothing here says an attack was
        carried out.
      </p>
      {d.items.length === 0 ? (
        <EmptyState icon={<Route size={20} />} title="No potential attack paths">
          <Link to={`/attack-graph?assessment=${assessmentId}`} className="text-accent hover:underline">
            Open the attack graph
          </Link>{" "}
          to map entry points, weaknesses and sensitive resources.
        </EmptyState>
      ) : (
        <>
          <p className="text-sm text-ink">
            {d.capped ? `At least ${d.total.toLocaleString()}` : d.total.toLocaleString()} potential path(s)
            {d.listed < d.total && ` · the ${d.listed} highest are listed`}
          </p>
          <ul className="space-y-2">
            {d.items.map((p) => (
              <li key={p.relationship_ids.join()} className="rounded-xl border border-line bg-navy-900/60 px-4 py-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <ContextualScore score={p.score} />
                  <BandBadge band={p.band} />
                  <ValidationBadge status={p.status} />
                  <span className="text-xs text-ink-faint">
                    {p.hops} step(s) · weight × {p.weight}
                  </span>
                </div>
                <p className="mt-1.5 break-words text-ink">{p.labels.join(" → ")}</p>
                {p.findings.length > 0 ? (
                  <p className="mt-1 text-xs text-ink-muted">
                    Findings on it:{" "}
                    {p.findings.map((f, i) => (
                      <span key={f.finding_id}>
                        {i > 0 && ", "}
                        <Link to={`/vulnerabilities/${f.finding_id}`} className="font-mono text-accent hover:underline">
                          {f.finding_ref}
                        </Link>
                        {f.score != null && ` (${f.score.toFixed(1)})`}
                      </span>
                    ))}
                  </p>
                ) : (
                  <p className="mt-1 text-xs text-ink-faint">No finding is linked to this path's steps, so it has no score.</p>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

// --------------------------------------------------------------- acceptances
function AcceptancesTab({ assessmentId, version }: { assessmentId: string; version: number }) {
  const { get, set, page } = useUrlState();
  const state = (["active", "expiring", "expired"] as const).find((x): x is AcceptanceState => x === get("state"));
  const params = { state, page, page_size: 25 };
  const res = useApi(`risk-acceptances:${assessmentId}:${version}:${JSON.stringify(params)}`, (s) => api.acceptances(assessmentId, params, s), {
    keepPrevious: true,
  });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {([undefined, "expired", "expiring", "active"] as const).map((st) => (
          <Button key={st ?? "all"} size="sm" variant={state === st ? "primary" : "subtle"} aria-pressed={state === st} onClick={() => set({ state: st ?? null })}>
            {st ? ACCEPTANCE_LABEL[st] : "All"}
            {res.data && st && <span className="tabular ml-1 opacity-80">{res.data.counts[st]}</span>}
          </Button>
        ))}
      </div>
      {res.error && <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />}
      {!res.data && !res.error && <Skeleton className="h-40" />}
      {res.data && res.data.items.length === 0 && (
        <EmptyState icon={<ShieldCheck size={20} />} title="No risk acceptances here">
          A finding's risk is accepted from its status workflow, with a justification and an optional expiry date.
        </EmptyState>
      )}
      {res.data && res.data.items.length > 0 && (
        <Card bodyClassName="p-0">
          <ul className="divide-y divide-line/60">
            {res.data.items.map((a) => (
              <li key={a.acceptance_id} className="px-4 py-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Link to={`/vulnerabilities/${a.finding_id}`} className="font-mono text-xs text-accent hover:underline">
                    {a.finding_ref}
                  </Link>
                  <span className="text-ink">{a.title}</span>
                  <SeverityBadge severity={a.severity} />
                  <AcceptanceBadge state={a.state} daysLeft={a.days_left} />
                </div>
                <p className="mt-1 whitespace-pre-wrap break-words text-xs text-ink-muted">{a.justification}</p>
                <p className="mt-0.5 text-[11px] text-ink-faint">
                  {a.accepted_by ?? "Unknown user"} · {fmtDate(a.accepted_at, { year: "numeric", month: "short", day: "numeric" })}
                  {a.expires_at
                    ? ` · ${a.state === "expired" ? "expired" : "until"} ${fmtDate(a.expires_at, { year: "numeric", month: "short", day: "numeric" })}`
                    : " · no expiry date"}
                </p>
              </li>
            ))}
          </ul>
          <div className="px-4 py-3">
            <Pagination page={page} pageSize={res.data.page_size} total={res.data.total} onPage={(p) => set({ page: String(p) })} />
          </div>
        </Card>
      )}
    </div>
  );
}

// --------------------------------------------------------------------- model
function ModelNote() {
  return (
    <details className="rounded-xl border border-line bg-navy-900/60 px-4 py-3 text-sm">
      <summary className="cursor-pointer text-ink">How the contextual score is calculated</summary>
      <div className="mt-2 space-y-2 text-xs text-ink-muted">
        <p>
          The score is the sum of eight factors (maximum 100). A factor with no recorded input adds 0 and is shown as “not recorded”,
          so a score is never raised by a guess. The official CVSS score and the severity are inputs only: VULNEX never changes them.
        </p>
        <ul className="grid gap-x-6 gap-y-0.5 sm:grid-cols-2">
          {MODEL_FACTORS.map(([label, max, from]) => (
            <li key={label} className="flex justify-between gap-2">
              <span>
                {label} <span className="text-ink-faint">· {from}</span>
              </span>
              <span className="tabular">up to {max}</span>
            </li>
          ))}
        </ul>
        <p>Business priority: P1 Immediate 75+, P2 High 55+, P3 Medium 35+, P4 Low below 35.</p>
      </div>
    </details>
  );
}
