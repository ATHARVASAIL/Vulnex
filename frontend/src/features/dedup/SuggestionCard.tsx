import clsx from "clsx";
import { AlertTriangle, GitMerge, Split } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";

import { dedup, vulnerabilities } from "../../api/endpoints";
import type { DuplicateSuggestion, FindingBrief } from "../../api/types";
import { Button, ErrorState, SeverityBadge } from "../../components/ui";
import { Dialog, Field, TextArea } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { fmtDate } from "../../lib/format";
import { SOURCE_LABEL } from "../../lib/labels";
import { MERGE_REASON_MIN, moreSevere } from "../../lib/severity";
import { StatusBadge } from "../vulnerabilities/FindingBadges";

type Row = { label: string; value: (f: FindingBrief) => ReactNode; key: (f: FindingBrief) => string };

const ROWS: Row[] = [
  { label: "Severity", value: (f) => <SeverityBadge severity={f.severity} />, key: (f) => f.severity },
  {
    label: "Official CVSS",
    value: (f) => (f.cvss_score != null ? `${f.cvss_score.toFixed(1)} (v${f.cvss_version})` : "—"),
    key: (f) => String(f.cvss_score ?? ""),
  },
  { label: "Status", value: (f) => <StatusBadge status={f.status} />, key: (f) => f.status },
  { label: "Asset", value: (f) => f.asset?.name ?? "—", key: (f) => f.asset?.id ?? "" },
  {
    label: "Endpoint",
    value: (f) => (f.endpoint ? `${f.http_method ? `${f.http_method} ` : ""}${f.endpoint}` : "—"),
    key: (f) => `${f.http_method ?? ""} ${f.endpoint ?? ""}`,
  },
  { label: "Parameter", value: (f) => f.parameter ?? "—", key: (f) => (f.parameter ?? "").toLowerCase() },
  { label: "Weakness", value: (f) => [f.cwe, f.category].filter(Boolean).join(" · ") || "—", key: (f) => f.cwe ?? f.category ?? "" },
  { label: "Reported by", value: (f) => f.scanners.map((s) => SOURCE_LABEL[s]).join(", "), key: () => "" },
  { label: "First seen", value: (f) => fmtDate(f.first_seen_at), key: () => "" },
];

/** One suggested pair: side-by-side comparison, the scoring reasons, and the
 * merge / not-a-duplicate decisions. */
export function SuggestionCard({
  s,
  assessmentId,
  canTriage,
  onDone,
}: {
  s: DuplicateSuggestion;
  assessmentId: string;
  canTriage: boolean;
  onDone: (message: string) => void;
}) {
  const [keepId, setKeepId] = useState(s.keep_id);
  const [dialog, setDialog] = useState<"merge" | "dismiss">();
  const [first, second] = s.findings as [FindingBrief, FindingBrief];
  const [keep, other] = keepId === second.id ? [second, first] : [first, second];
  // A finding that already has merged duplicates must be the one kept.
  const locked = s.findings.find((f) => f.merged_duplicates > 0);
  return (
    <article className="rounded-xl border border-line bg-navy-900/70" aria-label={`Possible duplicate: ${first.finding_ref} and ${second.finding_ref}`}>
      <header className="flex flex-wrap items-center gap-3 border-b border-line/70 px-4 py-3">
        <span
          className={clsx(
            "rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ring-inset",
            s.strength === "strong" ? "bg-accent/15 text-accent ring-accent/40" : "bg-navy-800 text-ink ring-line-strong",
          )}
        >
          {s.score} · {s.strength === "strong" ? "Strong match" : "Likely match"}
        </span>
        <span className="text-xs text-ink-muted">Suggested to keep: {s.keep_reason}.</span>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[36rem] text-sm">
          <thead>
            <tr className="border-b border-line/60 text-left">
              <th className="w-32 px-4 py-2 text-[11px] font-medium uppercase tracking-wider text-ink-faint">Finding</th>
              {s.findings.map((f) => (
                <th key={f.id} className="px-3 py-2 align-top font-normal">
                  <Link to={`/vulnerabilities/${f.id}`} className="font-mono text-xs text-accent hover:underline">
                    {f.finding_ref}
                  </Link>
                  <div className="font-medium text-ink">{f.title}</div>
                  {canTriage && (
                    <label className="mt-1 inline-flex items-center gap-1.5 text-xs text-ink-muted">
                      <input
                        type="radio"
                        name={`keep-${s.key}`}
                        checked={keep.id === f.id}
                        disabled={!!locked && locked.id !== f.id}
                        onChange={() => setKeepId(f.id)}
                      />
                      Keep {f.finding_ref}
                      {f.merged_duplicates > 0 && ` (has ${f.merged_duplicates} merged)`}
                    </label>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line/40">
            {ROWS.map((row) => {
              const differs = row.key(first) !== row.key(second);
              return (
                <tr key={row.label}>
                  <th scope="row" className="px-4 py-1.5 text-left text-xs font-normal text-ink-faint">
                    {row.label}
                    {differs && (
                      <span className="ml-1 text-sev-medium" title="Different">
                        ≠
                      </span>
                    )}
                  </th>
                  {s.findings.map((f) => (
                    <td key={f.id} className="break-all px-3 py-1.5 text-ink">
                      {row.value(f)}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="space-y-2 border-t border-line/60 px-4 py-3">
        <ul className="flex flex-wrap gap-1.5" aria-label="Why these look alike">
          {s.reasons.map((r) => (
            <li
              key={r.code}
              className={clsx(
                "rounded-md px-2 py-0.5 text-xs ring-1 ring-inset",
                r.points >= 0 ? "bg-sev-low/10 text-ink ring-sev-low/30" : "bg-sev-critical/10 text-ink ring-sev-critical/30",
              )}
            >
              {r.label} <span className="tabular text-ink-faint">{r.points >= 0 ? `+${r.points}` : r.points}</span>
            </li>
          ))}
        </ul>
        {s.warnings.map((w) => (
          <p key={w} className="flex items-start gap-1.5 text-xs text-sev-medium">
            <AlertTriangle size={13} className="mt-0.5 shrink-0" /> {w}
          </p>
        ))}
      </div>
      {canTriage && (
        <footer className="flex flex-wrap justify-end gap-2 border-t border-line/60 px-4 py-3">
          <Button size="sm" onClick={() => setDialog("dismiss")}>
            <Split size={14} /> Not a duplicate
          </Button>
          <Button size="sm" variant="primary" onClick={() => setDialog("merge")}>
            <GitMerge size={14} /> Merge {other.finding_ref} into {keep.finding_ref}
          </Button>
        </footer>
      )}
      <MergeDialog
        open={dialog === "merge"}
        keep={keep}
        other={other}
        warnings={s.warnings}
        onClose={() => setDialog(undefined)}
        onDone={() => onDone(`${other.finding_ref} merged into ${keep.finding_ref}.`)}
      />
      <DismissDialog
        open={dialog === "dismiss"}
        assessmentId={assessmentId}
        pair={[first, second]}
        onClose={() => setDialog(undefined)}
        onDone={() => onDone(`${first.finding_ref} and ${second.finding_ref} marked as not duplicates.`)}
      />
    </article>
  );
}

function MergeDialog({
  open,
  keep,
  other,
  warnings,
  onClose,
  onDone,
}: {
  open: boolean;
  keep: FindingBrief;
  other: FindingBrief;
  warnings: string[];
  onClose: () => void;
  onDone: () => void;
}) {
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string>();
  const act = useAction();
  // Hiding a finding rated worse than the kept one needs a stated reason.
  const needsReason = moreSevere(other.severity, keep.severity);
  const close = () => {
    setNote("");
    setNoteError(undefined);
    act.clearError();
    onClose();
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (needsReason && note.trim().length < MERGE_REASON_MIN) {
      setNoteError(`Give a reason of at least ${MERGE_REASON_MIN} characters.`);
      return;
    }
    if (await act.run(() => vulnerabilities.merge(keep.id, [other.id], note.trim()))) {
      close();
      onDone();
    }
  };
  return (
    <Dialog open={open} title={`Merge ${other.finding_ref} into ${keep.finding_ref}`} onClose={close}>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <ul className="list-disc space-y-1 pl-5 text-ink-muted">
          <li>
            {keep.finding_ref} stays as the finding to work on. Its severity, CVSS and text don't change.
          </li>
          <li>
            {other.finding_ref} keeps all its data but leaves lists, counts and the dashboard. Its scanner sources and evidence show on {keep.finding_ref}.
          </li>
          <li>You can unmerge at any time. The merge is recorded in both findings' history.</li>
        </ul>
        {warnings.map((w) => (
          <p key={w} className="text-xs text-sev-medium">
            {w}
          </p>
        ))}
        {needsReason && (
          <p className="rounded-md border border-sev-high/40 bg-sev-high/10 px-3 py-2 text-xs text-ink" role="note">
            {other.finding_ref} is rated {other.severity}, higher than {keep.finding_ref} ({keep.severity}). Merging takes it out of counts and the dashboard,
            so a reason is required — or keep {other.finding_ref} instead.
          </p>
        )}
        <Field
          label={needsReason ? "Reason" : "Note"}
          htmlFor="merge-note"
          required={needsReason}
          hint={needsReason ? `At least ${MERGE_REASON_MIN} characters. Saved in both findings' history.` : "Optional, for example why these are the same issue."}
          error={noteError ?? act.error?.fieldErrors.note}
        >
          <TextArea id="merge-note" rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {act.error && !act.error.fieldErrors.note && <ErrorState message={act.error.message} requestId={act.error.requestId} />}
        <div className="flex justify-end gap-2">
          <Button onClick={close}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={act.pending}>
            {act.pending ? "Merging…" : "Merge"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function DismissDialog({
  open,
  assessmentId,
  pair,
  onClose,
  onDone,
}: {
  open: boolean;
  assessmentId: string;
  pair: [FindingBrief, FindingBrief];
  onClose: () => void;
  onDone: () => void;
}) {
  const [note, setNote] = useState("");
  const act = useAction();
  const close = () => {
    setNote("");
    act.clearError();
    onClose();
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await act.run(() => dedup.dismiss(assessmentId, [pair[0].id, pair[1].id], note.trim()))) {
      close();
      onDone();
    }
  };
  return (
    <Dialog open={open} title={`${pair[0].finding_ref} and ${pair[1].finding_ref} are not duplicates`} onClose={close}>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <p className="text-ink-muted">This pair won't be suggested again. Both findings stay as they are. You can undo this under Not duplicates.</p>
        <Field label="Note" htmlFor="dismiss-note" hint="Optional, for example what makes them different." error={act.error?.fieldErrors.note}>
          <TextArea id="dismiss-note" rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {act.error && !act.error.fieldErrors.note && <ErrorState message={act.error.message} requestId={act.error.requestId} />}
        <div className="flex justify-end gap-2">
          <Button onClick={close}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={act.pending}>
            {act.pending ? "Saving…" : "Not a duplicate"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
