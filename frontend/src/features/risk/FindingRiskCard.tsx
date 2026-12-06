import { Gauge, Info, Pencil } from "lucide-react";
import { useState, type FormEvent } from "react";

import { risk as api } from "../../api/endpoints";
import type {
  AuthRequirement,
  BusinessImpactLevel,
  DataSensitivity,
  ExploitMaturity,
  FindingRisk,
  RiskContext,
  VulnerabilityDetail,
} from "../../api/types";
import { Button, Card, ErrorState, SeverityBadge, Skeleton } from "../../components/ui";
import { Dialog, Field, TextArea } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { BandBadge, ContextualScore } from "./riskBadges";
import { AUTH_LABEL, IMPACT_LABEL, MATURITY_LABEL, SENSITIVITY_LABEL, SOURCE_LABEL } from "./riskLabels";

/** Official CVSS next to VULNEX's contextual score, with every factor (Phase 8). */
export function FindingRiskCard({ v }: { v: VulnerabilityDetail }) {
  // updated_at changes with status changes and edits, which can change the score.
  const key = `risk-finding:${v.id}:${v.updated_at}`;
  const res = useApi(key, (s) => api.finding(v.id, s), { keepPrevious: true });
  // A saved context returns the new risk; use it until the finding itself changes.
  const [fresh, setFresh] = useState<{ key: string; r: FindingRisk }>();
  const [editing, setEditing] = useState(false);
  const r = fresh?.key === key ? fresh.r : res.data?.finding_id === v.id ? res.data : undefined;

  return (
    <Card
      title="Risk"
      subtitle="Official CVSS as recorded, and VULNEX's contextual score with the factors behind it"
      actions={
        r?.can_edit && r.live ? (
          <Button size="sm" onClick={() => setEditing(true)}>
            <Pencil size={13} /> Risk context
          </Button>
        ) : undefined
      }
    >
      {res.error && <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />}
      {!r && !res.error && <Skeleton className="h-48" />}
      {r && <RiskBody r={r} />}
      {r && editing && (
        <ContextDialog
          r={r}
          onClose={() => setEditing(false)}
          onSaved={(x) => {
            setFresh({ key, r: x });
            setEditing(false);
          }}
        />
      )}
    </Card>
  );
}

function RiskBody({ r }: { r: FindingRisk }) {
  const o = r.official;
  return (
    <div className="space-y-4 text-sm">
      <div className="grid gap-3 sm:grid-cols-2">
        <section aria-label="Official CVSS" className="rounded-lg border border-line px-3 py-2.5">
          <h3 className="text-[11px] font-medium uppercase tracking-wide text-ink-faint">Official CVSS</h3>
          <p className="mt-1 flex flex-wrap items-center gap-2">
            <span className="tabular text-lg font-semibold text-ink">{o.score != null ? o.score.toFixed(1) : "—"}</span>
            {o.version && <span className="text-xs text-ink-faint">v{o.version}</span>}
            <SeverityBadge severity={o.severity} />
          </p>
          {o.vector && <p className="mt-1 break-all font-mono text-[11px] text-ink-muted">{o.vector}</p>}
          {!o.severity_matches_cvss && (
            <p className="mt-1 text-[11px] text-sev-medium">The severity is an analyst override of the CVSS band.</p>
          )}
          <p className="mt-1 text-[11px] text-ink-faint">As imported or entered. VULNEX never changes it.</p>
        </section>
        <section aria-label="Contextual risk" className="rounded-lg border border-accent/30 bg-accent/5 px-3 py-2.5">
          <h3 className="text-[11px] font-medium uppercase tracking-wide text-ink-faint">Contextual risk (VULNEX)</h3>
          {r.live ? (
            <>
              <p className="mt-1 flex flex-wrap items-center gap-2">
                <ContextualScore score={r.score} className="text-lg" />
                <BandBadge band={r.band} />
              </p>
              <p className="mt-1 text-[11px] text-ink-faint">
                Business priority · {r.recorded} of {r.total} factors have an input · model {r.model_version}
              </p>
            </>
          ) : (
            <p className="mt-1 text-xs text-ink-muted">{r.note}</p>
          )}
        </section>
      </div>
      {r.live && r.note && (
        <p className="flex items-start gap-2 text-xs text-ink-muted">
          <Info size={13} className="mt-0.5 shrink-0" /> {r.note}
        </p>
      )}
      {r.live && (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <caption className="sr-only">Contributing factors</caption>
            <thead>
              <tr className="border-b border-line text-left text-[10px] uppercase tracking-wider text-ink-faint">
                <th className="py-1.5 pr-3 font-medium">Factor</th>
                <th className="py-1.5 pr-3 font-medium">Why</th>
                <th className="py-1.5 pr-3 font-medium">Source</th>
                <th className="py-1.5 text-right font-medium">Points</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/50">
              {r.factors.map((f) => (
                <tr key={f.key} className={!f.recorded && f.points === 0 ? "text-ink-faint" : ""}>
                  <td className="whitespace-nowrap py-1.5 pr-3 font-medium text-ink">{f.label}</td>
                  <td className="py-1.5 pr-3">{f.detail}</td>
                  <td className="whitespace-nowrap py-1.5 pr-3">{SOURCE_LABEL[f.source] ?? f.source}</td>
                  <td className="whitespace-nowrap py-1.5 text-right">
                    <span className="tabular text-ink">{f.points.toFixed(1)}</span>
                    <span className="text-ink-faint"> / {f.max_points}</span>
                    <span className="ml-2 inline-block h-1.5 w-12 overflow-hidden rounded bg-navy-800 align-middle" aria-hidden>
                      <span className="block h-full bg-accent" style={{ width: `${(f.points / f.max_points) * 100}%` }} />
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
            <tfoot>
              <tr className="border-t border-line">
                <td className="py-1.5 pr-3 font-medium text-ink" colSpan={3}>
                  Contextual score (sum)
                </td>
                <td className="py-1.5 text-right">
                  <ContextualScore score={r.score} />
                </td>
              </tr>
            </tfoot>
          </table>
        </div>
      )}
      {r.live && (
        <p className="text-[11px] text-ink-faint">
          <Gauge size={12} className="mr-1 inline" />
          {r.stored.score == null
            ? "No saved score yet: recalculate on the Risk page to save one for lists and reports."
            : `Saved score ${r.stored.score.toFixed(1)}${r.stored.calculated_at ? ` · ${fmtRelative(r.stored.calculated_at)}` : ""}${r.stored.stale ? " · differs from the current data, recalculate to update it" : ""}.`}
        </p>
      )}
      {(r.context.updated_by || r.context.note) && (
        <p className="text-[11px] text-ink-faint">
          Risk context{r.context.updated_by && ` recorded by ${r.context.updated_by}`}
          {r.context.updated_at && ` · ${fmtRelative(r.context.updated_at)}`}
          {r.context.note && <span className="block whitespace-pre-wrap text-ink-muted">“{r.context.note}”</span>}
        </p>
      )}
    </div>
  );
}

function Choice<T extends string>({
  id,
  label,
  hint,
  value,
  options,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  value: T | null;
  options: Record<T, string>;
  onChange: (v: T | null) => void;
}) {
  return (
    <Field label={label} htmlFor={id} hint={hint}>
      <select
        id={id}
        className="w-full rounded-lg border border-line bg-navy-900 px-3 py-2 text-sm text-ink"
        value={value ?? ""}
        onChange={(e) => onChange((e.target.value || null) as T | null)}
      >
        <option value="">Not recorded</option>
        {(Object.keys(options) as T[]).map((k) => (
          <option key={k} value={k}>
            {options[k]}
          </option>
        ))}
      </select>
    </Field>
  );
}

function ContextDialog({ r, onClose, onSaved }: { r: FindingRisk; onClose: () => void; onSaved: (r: FindingRisk) => void }) {
  const [ctx, setCtx] = useState<RiskContext>({
    data_sensitivity: r.context.data_sensitivity,
    exploit_maturity: r.context.exploit_maturity,
    business_impact: r.context.business_impact,
    authentication: r.context.authentication,
    note: r.context.note,
  });
  const act = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const out = await act.run(() => api.setContext(r.finding_id, { ...ctx, note: ctx.note?.trim() || null }));
    if (out) onSaved(out);
  };
  const set = <K extends keyof RiskContext>(k: K) => (val: RiskContext[K]) => setCtx((c) => ({ ...c, [k]: val }));
  return (
    <Dialog open title={`Risk context — ${r.finding_ref}`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <p className="text-xs text-ink-muted">
          Record what you know. Anything left as “not recorded” adds nothing to the score. These inputs never change the official CVSS score or the severity.
        </p>
        <Choice<DataSensitivity>
          id="risk-sensitivity"
          label="Data at stake"
          hint="What the weakness could expose."
          value={ctx.data_sensitivity}
          options={SENSITIVITY_LABEL}
          onChange={set("data_sensitivity")}
        />
        <Choice<ExploitMaturity>
          id="risk-maturity"
          label="Exploit maturity"
          hint="What you know about public exploits. VULNEX has no threat feed."
          value={ctx.exploit_maturity}
          options={MATURITY_LABEL}
          onChange={set("exploit_maturity")}
        />
        <Choice<BusinessImpactLevel>
          id="risk-impact"
          label="Business impact"
          hint="Agreed with the application owner, ideally."
          value={ctx.business_impact}
          options={IMPACT_LABEL}
          onChange={set("business_impact")}
        />
        <Choice<AuthRequirement>
          id="risk-auth"
          label="Login required"
          hint="Overrides what the CVSS vector says."
          value={ctx.authentication}
          options={AUTH_LABEL}
          onChange={set("authentication")}
        />
        <Field label="Note (optional)" htmlFor="risk-note" error={act.error?.fieldErrors.note}>
          <TextArea id="risk-note" rows={3} maxLength={500} value={ctx.note ?? ""} onChange={(e) => set("note")(e.target.value)} />
        </Field>
        {act.error && !act.error.fieldErrors.note && <ErrorState message={act.error.message} requestId={act.error.requestId} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={act.pending}>
            {act.pending ? "Saving…" : "Save risk context"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
