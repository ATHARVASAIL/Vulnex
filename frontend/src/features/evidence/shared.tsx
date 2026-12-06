import { Download, Eye, EyeOff, ImageOff, Lock, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { evidence, vulnerabilities } from "../../api/endpoints";
import type { EvidenceItem, EvidenceKind } from "../../api/types";
import { Button, ErrorState, Pill, Select, Skeleton } from "../../components/ui";
import { Dialog } from "../../components/ui/form";
import { SearchInput } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { SOURCE_LABEL } from "../../lib/labels";
import { KIND_LABEL } from "./evidenceMeta";

export function RestrictedNotice({ compact }: { compact?: boolean }) {
  return (
    <p className="flex items-start gap-1.5 text-xs text-ink-muted">
      <Lock size={13} className="mt-0.5 shrink-0 text-sev-medium" />
      {compact
        ? "Restricted evidence. Testers, reviewers, the lead and managers can open it."
        : "This evidence is restricted. Its content is shown only to people who may reveal sensitive evidence on this assessment (testers, reviewers, the lead and managers); it is never sent to the AI analyst."}
    </p>
  );
}

export function EvidenceFlags({ restricted, sensitive, masked }: { restricted?: boolean; sensitive?: boolean; masked?: boolean }) {
  return (
    <>
      {restricted && (
        <Pill className="border-sev-high/40 text-sev-high">
          <Lock size={11} className="mr-1 inline" />
          Restricted
        </Pill>
      )}
      {(masked || sensitive) && <Pill className="border-sev-medium/40 text-sev-medium">Masked</Pill>}
    </>
  );
}

/**
 * An image stored as evidence. Restricted images load only after an explicit
 * click, because every opening of restricted evidence is written to the audit
 * log and a page view shouldn't do that silently.
 */
export function ImagePreview({
  id,
  title,
  restricted,
  version,
}: {
  id: string;
  title: string;
  restricted: boolean;
  version?: number;
}) {
  const [show, setShow] = useState(!restricted);
  const [failed, setFailed] = useState(false);
  if (!show) {
    return (
      <div className="flex flex-col items-start gap-2">
        <RestrictedNotice compact />
        <Button size="sm" onClick={() => setShow(true)}>
          <Eye size={13} /> Show image
        </Button>
        <p className="text-[11px] text-ink-faint">Opening restricted evidence is recorded in the audit log.</p>
      </div>
    );
  }
  if (failed) {
    return (
      <p className="flex items-center gap-1.5 text-xs text-ink-muted">
        <ImageOff size={13} /> The image couldn't be loaded. It may have been replaced or you may no longer have access.
      </p>
    );
  }
  return (
    <img
      src={evidence.fileUrl(id, version, true)}
      alt={title}
      loading="lazy"
      decoding="async"
      onError={() => setFailed(true)}
      className="max-h-[32rem] max-w-full rounded-lg border border-line bg-navy-950 object-contain"
    />
  );
}

/** The body of an evidence item shown on a finding or in the graph inspector. */
export function EvidenceBody({ e, maxHeight = "max-h-96" }: { e: EvidenceItem; maxHeight?: string }) {
  if (e.hidden) return <RestrictedNotice />;
  const kind: EvidenceKind = e.kind ?? "text";
  if (kind === "image") return <ImagePreview id={e.id} title={e.title} restricted={e.restricted} />;
  if (kind === "pdf") {
    return (
      <a href={evidence.fileUrl(e.id)} className="inline-flex items-center gap-1.5 text-xs text-accent hover:underline">
        <Download size={13} /> Download PDF{e.restricted && " (recorded in the audit log)"}
      </a>
    );
  }
  return (
    <>
      {e.content != null ? (
        <pre className={`${maxHeight} overflow-auto whitespace-pre-wrap break-all font-mono text-xs text-ink`}>{e.content}</pre>
      ) : (
        <p className="text-xs text-ink-faint">This item has no text content.</p>
      )}
      {e.truncated && <p className="mt-2 text-xs text-ink-faint">Display limited to the first 20,000 characters. Open it in the Evidence Library to download it.</p>}
    </>
  );
}

export function KindLabel({ kind }: { kind: EvidenceKind }) {
  return <span className="text-xs text-ink-faint">{KIND_LABEL[kind]}</span>;
}

/**
 * The record a scanner produced for this finding, masked; people who may
 * reveal sensitive evidence can show it unmasked (audited).
 */
export function ScannerRecordDialog({
  sourceId,
  canReveal,
  onClose,
}: {
  sourceId: string | null;
  canReveal: boolean;
  onClose: () => void;
}) {
  const res = useApi(sourceId ? `scanner-record:${sourceId}` : null, (s) => evidence.sourceRecord(sourceId!, s));
  const reveal = useAction();
  const [revealed, setRevealed] = useState<{ id: string; text: string }>();
  const unmasked = revealed && revealed.id === sourceId ? revealed.text : undefined;
  const doReveal = async () => {
    if (!sourceId) return;
    const out = await reveal.run(() => evidence.revealSourceRecord(sourceId));
    if (out) setRevealed({ id: sourceId, text: out.text });
  };
  return (
    <Dialog open={!!sourceId} title="Scanner record" onClose={onClose}>
      <div className="space-y-3">
        {res.error && <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />}
        {!res.data && !res.error && <Skeleton className="h-40" />}
        {res.data && (
          <>
            <p className="text-xs text-ink-muted">
              What {SOURCE_LABEL[res.data.scanner as keyof typeof SOURCE_LABEL] ?? res.data.scanner} reported
              {res.data.scanner_ref && <> as <span className="font-mono">{res.data.scanner_ref}</span></>}, stored exactly as imported.
            </p>
            {!unmasked && res.data.masked && (
              <p className="flex items-start gap-1.5 text-xs text-ink-muted">
                <EyeOff size={13} className="mt-0.5 shrink-0" /> Cookies, tokens and passwords are masked.
              </p>
            )}
            {unmasked && (
              <p className="flex items-start gap-1.5 text-xs text-sev-high">
                <ShieldAlert size={13} className="mt-0.5 shrink-0" /> Unmasked. This viewing was recorded in the audit log.
              </p>
            )}
            <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-navy-950 p-3 font-mono text-[11px] text-ink">
              {unmasked ?? res.data.text}
            </pre>
            {res.data.truncated && !unmasked && <p className="text-xs text-ink-faint">Long record: only the beginning is shown.</p>}
            {reveal.error && <p role="alert" className="text-xs text-sev-critical">{reveal.error.message}</p>}
            <div className="flex justify-end gap-2">
              {canReveal && res.data.masked && !unmasked && (
                <Button size="sm" disabled={reveal.pending} onClick={doReveal}>
                  <Eye size={13} /> {reveal.pending ? "Revealing…" : "Reveal unmasked"}
                </Button>
              )}
              {unmasked && (
                <Button size="sm" variant="ghost" onClick={() => setRevealed(undefined)}>
                  <EyeOff size={13} /> Mask again
                </Button>
              )}
              <Button size="sm" variant="ghost" onClick={onClose}>
                Done
              </Button>
            </div>
          </>
        )}
      </div>
    </Dialog>
  );
}

/** Pick a finding of one assessment (or none), by search. */
export function FindingSelect({
  id,
  assessmentId,
  value,
  onChange,
  disabled,
  current,
}: {
  id: string;
  assessmentId: string;
  value: string;
  onChange: (id: string) => void;
  disabled?: boolean;
  /** The finding already chosen, so it stays listed whatever the search. */
  current?: { id: string; label: string } | null;
}) {
  const [q, setQ] = useState("");
  const res = useApi(disabled ? null : `ev-findings:${assessmentId}:${q}`, (s) =>
    vulnerabilities.list({ assessment_id: assessmentId, q: q || undefined, sort: "severity", page_size: 50 }, s),
  );
  const items = (res.data?.items ?? []).map((v) => ({ id: v.id, label: `${v.finding_ref} · ${v.title}` }));
  if (current && !items.some((i) => i.id === current.id)) items.unshift(current);
  return (
    <div className="space-y-1.5">
      {!disabled && <SearchInput value={q} onChange={setQ} label="Search findings" placeholder="Search findings by ID or title" />}
      <Select id={id} className="w-full" value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        <option value="">No finding</option>
        {items.map((i) => (
          <option key={i.id} value={i.id}>
            {i.label}
          </option>
        ))}
      </Select>
      {res.error && <p className="text-xs text-sev-critical">{res.error.message}</p>}
      {res.data && res.data.total > res.data.items.length && (
        <p className="text-[11px] text-ink-faint">Showing the first {res.data.items.length} of {res.data.total}; search to narrow.</p>
      )}
    </div>
  );
}
