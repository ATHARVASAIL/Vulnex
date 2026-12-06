import { History, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";

import { risk as api } from "../../api/endpoints";
import type { VulnerabilityDetail } from "../../api/types";
import { Button, ErrorState, Skeleton } from "../../components/ui";
import { Dialog, Field, TextArea, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtDate } from "../../lib/format";
import { AcceptanceBadge } from "./riskBadges";
import { isoDay } from "./riskLabels";

const DAY = { year: "numeric", month: "short", day: "numeric" } as const;
const ENDED: Record<string, string> = { renewed: "Replaced by a renewal", status_changed: "Ended by a status change" };

/** The active risk acceptance, its expiry, renewal and history (Phase 8). */
export function AcceptancePanel({ v, onChanged }: { v: VulnerabilityDetail; onChanged: () => void }) {
  const r = v.risk_acceptance!;
  const [renewing, setRenewing] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const canRenew = v.permissions.triage && v.status === "accepted_risk";
  return (
    <div
      className={
        r.state === "expired"
          ? "rounded-xl border border-sev-critical/40 bg-sev-critical/5 px-4 py-3 text-sm"
          : "rounded-xl border border-val-ai/30 bg-val-ai/5 px-4 py-3 text-sm"
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex flex-wrap items-center gap-2 font-medium text-ink">
          <ShieldCheck size={15} className="text-val-ai" /> <span>Risk accepted</span>
          <AcceptanceBadge state={r.state} daysLeft={r.days_left} />
          <span className="text-xs font-normal text-ink-muted">
            by {r.accepted_by ?? "unknown user"} · {fmtDate(r.accepted_at, DAY)}
            {r.expires_at ? ` · ${r.state === "expired" ? "expired" : "expires"} ${fmtDate(r.expires_at, DAY)}` : " · no expiry date"}
          </span>
        </p>
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" aria-expanded={showHistory} onClick={() => setShowHistory((x) => !x)}>
            <History size={13} /> History
          </Button>
          {canRenew && (
            <Button size="sm" onClick={() => setRenewing(true)}>
              Review / renew
            </Button>
          )}
        </div>
      </div>
      <p className="mt-1 whitespace-pre-wrap break-words text-ink-muted">{r.justification}</p>
      {r.state === "expired" && (
        <p className="mt-1 text-xs text-sev-critical">
          This acceptance has expired. Renew it with a new justification, or reopen the finding. VULNEX doesn't change the status by itself.
        </p>
      )}
      {showHistory && <AcceptanceHistory id={v.id} version={v.updated_at} />}
      {renewing && (
        <RenewDialog
          id={v.id}
          findingRef={v.finding_ref}
          onClose={() => setRenewing(false)}
          onDone={() => {
            setRenewing(false);
            onChanged();
          }}
        />
      )}
    </div>
  );
}

function AcceptanceHistory({ id, version }: { id: string; version: string }) {
  const res = useApi(`risk-acc-history:${id}:${version}`, (s) => api.history(id, s));
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="mt-2 h-16" />;
  return (
    <ol className="mt-3 space-y-2 border-t border-line/60 pt-3 text-xs" aria-label="Acceptance history">
      {res.data.items.map((a) => (
        <li key={a.id}>
          <p className="text-ink">
            {fmtDate(a.accepted_at, DAY)} · {a.accepted_by ?? "unknown user"}
            {a.expires_at && ` · until ${fmtDate(a.expires_at, DAY)}`}
            {a.state ? (
              <span className="ml-2">
                <AcceptanceBadge state={a.state} daysLeft={a.days_left} />
              </span>
            ) : (
              <span className="ml-2 text-ink-faint">
                {ENDED[a.ended_reason ?? ""] ?? "Ended"}
                {a.ended_at && ` ${fmtDate(a.ended_at, DAY)}`}
                {a.ended_by && ` by ${a.ended_by}`}
              </span>
            )}
          </p>
          <p className="whitespace-pre-wrap break-words text-ink-muted">{a.justification}</p>
        </li>
      ))}
      {res.data.total > res.data.items.length && (
        <li className="text-ink-faint">The newest {res.data.items.length} of {res.data.total} are shown.</li>
      )}
    </ol>
  );
}

function RenewDialog({ id, findingRef, onClose, onDone }: { id: string; findingRef: string; onClose: () => void; onDone: () => void }) {
  const [text, setText] = useState("");
  const [until, setUntil] = useState(isoDay(90));
  const act = useAction();
  const short = text.trim().length < 10;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (short) return;
    if (await act.run(() => api.renew(id, text.trim(), until || undefined))) onDone();
  };
  return (
    <Dialog open title={`Renew risk acceptance — ${findingRef}`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <p className="text-xs text-ink-muted">
          The current acceptance ends and a new one starts with this justification. Both stay in the history.
        </p>
        <Field
          label="Justification"
          htmlFor="renew-text"
          required
          error={act.error?.fieldErrors.justification ?? (text.trim() && short ? "At least 10 characters." : undefined)}
        >
          <TextArea id="renew-text" rows={4} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} />
        </Field>
        <Field label="Accepted until (optional)" htmlFor="renew-until" hint="Leave empty for no expiry. At most two years ahead." error={act.error?.fieldErrors.expires_on}>
          <TextInput id="renew-until" type="date" min={isoDay(0)} max={isoDay(730)} value={until} onChange={(e) => setUntil(e.target.value)} />
        </Field>
        {act.error && !act.error.fieldErrors.justification && !act.error.fieldErrors.expires_on && (
          <ErrorState message={act.error.message} requestId={act.error.requestId} />
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={act.pending || short}>
            {act.pending ? "Saving…" : "Renew acceptance"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
