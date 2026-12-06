import { GitMerge, Link2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { vulnerabilities as api } from "../../api/endpoints";
import type { GroupFinding, MergedDuplicate, VulnerabilityDetail } from "../../api/types";
import { Button, Card, ErrorState, SeverityBadge, Skeleton } from "../../components/ui";
import { Dialog, Field, TextArea } from "../../components/ui/form";
import { SearchInput } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtDate } from "../../lib/format";
import { MERGE_REASON_MIN, moreSevere } from "../../lib/severity";
import { UnmergeDialog } from "../dedup/UnmergeDialog";
import { StatusBadge } from "./FindingBadges";

const dedupLink = (v: VulnerabilityDetail) => `/vulnerabilities/duplicates?assessment=${v.assessment_id}&finding=${v.id}`;

/** Shown on a finding that was merged into another one. */
export function DuplicateBanner({ v, onChanged }: { v: VulnerabilityDetail; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  if (!v.duplicate_of) return null;
  const keptRef = v.duplicate_of.name.split(" ")[0] ?? "";
  return (
    <div
      className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-accent/30 bg-accent/10 px-4 py-3 text-sm"
      role="note"
    >
      <p className="flex items-start gap-2 text-ink">
        <GitMerge size={15} className="mt-0.5 shrink-0 text-accent" />
        <span>
          Merged into{" "}
          <Link className="font-medium text-accent hover:underline" to={`/vulnerabilities/${v.duplicate_of.id}`}>
            {v.duplicate_of.name}
          </Link>{" "}
          as a duplicate{v.duplicate_marked_by ? ` by ${v.duplicate_marked_by}` : ""}
          {v.duplicate_marked_at ? ` on ${fmtDate(v.duplicate_marked_at, { dateStyle: "medium" })}` : ""}. It is left out of lists and
          counts; its sources and evidence show on {keptRef}.
        </span>
      </p>
      {v.permissions.triage && (
        <Button size="sm" onClick={() => setOpen(true)}>
          Unmerge
        </Button>
      )}
      <UnmergeDialog open={open} duplicate={v} keptRef={keptRef} onClose={() => setOpen(false)} onDone={onChanged} />
    </div>
  );
}

/** Findings merged into this one. */
export function MergedDuplicatesCard({ v, onChanged }: { v: VulnerabilityDetail; onChanged: () => void }) {
  const [target, setTarget] = useState<MergedDuplicate>();
  if (v.duplicates.length === 0) return null;
  const worse = v.duplicates.filter((d) => moreSevere(d.severity, v.severity));
  return (
    <Card title={`Merged duplicates (${v.merged_duplicates})`} subtitle="Their sources and evidence are included on this page.">
      {worse.length > 0 && (
        <p className="mb-3 rounded-md border border-sev-high/40 bg-sev-high/10 px-3 py-2 text-xs text-ink" role="note">
          {worse.map((d) => d.finding_ref).join(", ")} {worse.length === 1 ? "is" : "are"} rated higher than this finding ({v.severity}).
          Check this finding's severity, or unmerge.
        </p>
      )}
      <ul className="space-y-3 text-sm">
        {v.duplicates.map((d) => (
          <li key={d.id} className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <Link to={`/vulnerabilities/${d.id}`} className="font-mono text-xs text-accent hover:underline">
                {d.finding_ref}
              </Link>{" "}
              <span className="text-ink">{d.title}</span>
              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-ink-faint">
                <SeverityBadge severity={d.severity} />
                <StatusBadge status={d.status} />
                {d.merged_by && <span>by {d.merged_by}</span>}
                {d.merged_at && <span>{fmtDate(d.merged_at, { dateStyle: "medium" })}</span>}
              </div>
            </div>
            {v.permissions.triage && (
              <Button size="sm" onClick={() => setTarget(d)}>
                Unmerge
              </Button>
            )}
          </li>
        ))}
      </ul>
      {v.merged_duplicates > v.duplicates.length && (
        <p className="mt-3 text-xs text-ink-faint">
          Showing {v.duplicates.length} of {v.merged_duplicates}. The Merged tab under Duplicates & correlation lists them all.
        </p>
      )}
      {target && <UnmergeDialog open duplicate={target} keptRef={v.finding_ref} onClose={() => setTarget(undefined)} onDone={onChanged} />}
    </Card>
  );
}

/** Merge this finding into another one the analyst picks. */
export function MarkDuplicateButton({ v }: { v: VulnerabilityDetail }) {
  const [open, setOpen] = useState(false);
  // A finding with duplicates of its own is a kept finding; it can't be merged away.
  if (!v.permissions.triage || v.is_duplicate || v.duplicates.length > 0) return null;
  return (
    <>
      <Button onClick={() => setOpen(true)}>
        <GitMerge size={14} /> Mark as duplicate
      </Button>
      {open && <MarkDuplicateDialog v={v} onClose={() => setOpen(false)} />}
    </>
  );
}

function MarkDuplicateDialog({ v, onClose }: { v: VulnerabilityDetail; onClose: () => void }) {
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [pick, setPick] = useState<string>();
  const [note, setNote] = useState("");
  const act = useAction();
  const params = { assessment_id: v.assessment_id, q: q || undefined, page_size: 8, sort: "ref" as const };
  const res = useApi(`dup-pick:${JSON.stringify(params)}`, (s) => api.list(params, s), { keepPrevious: true });
  const options = (res.data?.items ?? []).filter((o) => o.id !== v.id);
  const picked = options.find((o) => o.id === pick);
  const needsReason = !!picked && moreSevere(v.severity, picked.severity);
  const [noteError, setNoteError] = useState<string>();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!pick) return;
    if (needsReason && note.trim().length < MERGE_REASON_MIN) {
      setNoteError(`Give a reason of at least ${MERGE_REASON_MIN} characters.`);
      return;
    }
    const kept = await act.run(() => api.merge(pick, [v.id], note.trim()));
    if (kept) navigate(`/vulnerabilities/${kept.id}`);
  };
  return (
    <Dialog open title={`Mark ${v.finding_ref} as a duplicate`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <p className="text-ink-muted">
          Choose the finding to keep. {v.finding_ref} keeps its data but leaves lists and counts; its sources and evidence show on the kept
          finding. You can unmerge at any time.
        </p>
        <SearchInput value={q} onChange={setQ} label="Search findings" placeholder="Search by ID, title, CWE or endpoint" />
        <fieldset className="max-h-56 space-y-1 overflow-y-auto" aria-label="Finding to keep">
          {!res.data && <Skeleton className="h-24" />}
          {res.data && options.length === 0 && <p className="text-xs text-ink-faint">No other findings match.</p>}
          {options.map((o) => (
            <label key={o.id} className="flex cursor-pointer items-start gap-2 rounded-md px-2 py-1.5 hover:bg-navy-850">
              <input type="radio" name="keep" className="mt-1" checked={pick === o.id} onChange={() => setPick(o.id)} />
              <span className="min-w-0">
                <span className="font-mono text-xs text-ink-faint">{o.finding_ref}</span> <span className="text-ink">{o.title}</span>
                <span className="block text-xs text-ink-faint">
                  {[o.asset?.name, o.endpoint, o.merged_duplicates ? `${o.merged_duplicates} merged` : ""].filter(Boolean).join(" · ")}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        {needsReason && picked && (
          <p className="rounded-md border border-sev-high/40 bg-sev-high/10 px-3 py-2 text-xs text-ink" role="note">
            {v.finding_ref} is rated {v.severity}, higher than {picked.finding_ref} ({picked.severity}). Merging takes it out of counts and
            the dashboard, so a reason is required.
          </p>
        )}
        <Field
          label={needsReason ? "Reason" : "Note"}
          htmlFor="mark-note"
          required={needsReason}
          hint={needsReason ? `At least ${MERGE_REASON_MIN} characters.` : "Optional."}
          error={noteError ?? act.error?.fieldErrors.note}
        >
          <TextArea id="mark-note" rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {act.error && !act.error.fieldErrors.note && <ErrorState message={act.error.message} requestId={act.error.requestId} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={!pick || act.pending}>
            {act.pending ? "Merging…" : "Merge into the chosen finding"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Possible duplicates, and other findings at the same endpoint or with the same weakness. */
export function RelatedCard({ v }: { v: VulnerabilityDetail }) {
  // Re-query after merges (the finding's updated_at and duplicates change).
  const res = useApi(`related:${v.id}:${v.updated_at}:${v.duplicates.length}`, (s) => api.related(v.id, s), { keepPrevious: true });
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="h-32" />;
  const r = res.data;
  if (r.possible_duplicates.length + r.same_endpoint_total + r.same_weakness_total === 0) return null;
  return (
    <Card title="Related findings">
      <div className="space-y-4 text-sm">
        {r.possible_duplicates.length > 0 && (
          <section>
            <h3 className="mb-1.5 text-xs font-medium uppercase tracking-wider text-ink-faint">Possible duplicates</h3>
            <ul className="space-y-1.5">
              {r.possible_duplicates.map((s) => {
                const other = s.findings.find((f) => f.id !== v.id) ?? s.findings[0]!;
                return (
                  <li key={s.key} className="flex items-start gap-2">
                    <span className="tabular shrink-0 rounded bg-navy-800 px-1.5 text-xs text-ink">{s.score}</span>
                    <span className="min-w-0">
                      <Link to={`/vulnerabilities/${other.id}`} className="font-mono text-xs text-accent hover:underline">
                        {other.finding_ref}
                      </Link>{" "}
                      <span className="text-ink">{other.title}</span>
                    </span>
                  </li>
                );
              })}
            </ul>
            <Link to={dedupLink(v)} className="mt-1.5 inline-flex items-center gap-1 text-xs text-accent hover:underline">
              <Link2 size={12} /> Compare and decide
            </Link>
          </section>
        )}
        <RelatedList title="Same endpoint" items={r.same_endpoint} total={r.same_endpoint_total} />
        <RelatedList title={`Same weakness${v.cwe ? ` (${v.cwe})` : ""}`} items={r.same_weakness} total={r.same_weakness_total} />
      </div>
    </Card>
  );
}

function RelatedList({ title, items, total }: { title: string; items: GroupFinding[]; total: number }) {
  if (total === 0) return null;
  return (
    <section>
      <h3 className="mb-1.5 text-xs font-medium uppercase tracking-wider text-ink-faint">
        {title} · {total}
      </h3>
      <ul className="space-y-1.5">
        {items.map((f) => (
          <li key={f.id} className="flex items-start gap-2">
            <SeverityBadge severity={f.severity} />
            <span className="min-w-0">
              <Link to={`/vulnerabilities/${f.id}`} className="font-mono text-xs text-accent hover:underline">
                {f.finding_ref}
              </Link>{" "}
              <span className="text-ink">{f.title}</span>
              {f.asset && <span className="block text-xs text-ink-faint">{[f.asset.name, f.endpoint].filter(Boolean).join(" · ")}</span>}
            </span>
          </li>
        ))}
      </ul>
      {total > items.length && <p className="mt-1 text-xs text-ink-faint">and {total - items.length} more.</p>}
    </section>
  );
}
