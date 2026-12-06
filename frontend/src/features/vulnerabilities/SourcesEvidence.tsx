import { ExternalLink, EyeOff, FileSearch, FileText, Image as ImageIcon, Plus } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import type { VulnerabilityDetail } from "../../api/types";
import { Button, Card } from "../../components/ui";
import { fmtNumber, fmtRelative } from "../../lib/format";
import { EVIDENCE_TYPE_LABEL, SOURCE_LABEL } from "../../lib/labels";
import { UploadDialog } from "../evidence/dialogs";
import { EvidenceBody, EvidenceFlags, ScannerRecordDialog } from "../evidence/shared";
import { formatBytes } from "../imports/guess";

/** Every scanner run or manual entry that reported this finding. */
export function SourcesCard({ v }: { v: VulnerabilityDetail }) {
  const [record, setRecord] = useState<string | null>(null);
  if (v.sources.length === 0) return null;
  return (
    <Card title={`Reported by (${v.source_count})`}>
      <ul className="space-y-3 text-sm">
        {v.sources.map((s, i) => (
          <li key={i}>
            <div className="flex flex-wrap items-baseline justify-between gap-x-2">
              <span className="font-medium text-ink">{SOURCE_LABEL[s.scanner]}</span>
              <span className="text-xs text-ink-faint">{fmtRelative(s.imported_at)}</span>
            </div>
            {s.import_id && s.file_name ? (
              <Link to={`/imports/${s.import_id}`} className="break-all text-xs text-accent hover:underline">
                {s.file_name}
              </Link>
            ) : (
              <div className="text-xs text-ink-faint">{s.import_id ? "Import record removed" : "Entered manually"}</div>
            )}
            {s.scanner_ref && <div className="break-all font-mono text-[11px] text-ink-muted">{s.scanner_ref}</div>}
            {s.via_finding_ref && <div className="text-[11px] text-ink-faint">via merged duplicate {s.via_finding_ref}</div>}
            {s.has_record && (
              <button
                type="button"
                className="mt-0.5 inline-flex items-center gap-1 text-[11px] text-accent hover:underline"
                onClick={() => setRecord(s.id)}
              >
                <FileSearch size={11} /> View scanner record
              </button>
            )}
          </li>
        ))}
      </ul>
      {v.source_count > v.sources.length && <p className="mt-3 text-xs text-ink-faint">Showing the {v.sources.length} most recent.</p>}
      <ScannerRecordDialog sourceId={record} canReveal={v.permissions.reveal_evidence} onClose={() => setRecord(null)} />
    </Card>
  );
}

/**
 * Evidence attached to the finding (and its merged duplicates), newest first.
 * Credential-like values are masked by the server before they reach the
 * browser; restricted evidence arrives without content for people who may not
 * reveal it. The stored evidence is unchanged.
 */
export function EvidenceCard({ v }: { v: VulnerabilityDetail }) {
  const [adding, setAdding] = useState(false);
  const navigate = useNavigate();
  const canAdd = v.permissions.add_evidence;
  if (v.evidence_count === 0 && !canAdd) return null;
  const anyMasked = v.evidence.some((e) => e.masked);
  const library = `/evidence?assessment=${v.assessment_id}&finding=${v.id}`;
  return (
    <Card
      title={`Evidence (${fmtNumber(v.evidence_count)})`}
      actions={
        <>
          {v.evidence_count > 0 && (
            <Link to={library} className="text-xs text-accent hover:underline">
              Open in library
            </Link>
          )}
          {canAdd && (
            <Button size="sm" onClick={() => setAdding(true)}>
              <Plus size={13} /> Add evidence
            </Button>
          )}
        </>
      }
    >
      {v.evidence_count === 0 && (
        <p className="text-sm text-ink-muted">No evidence yet. Add the request and response, a screenshot or your reproduction notes.</p>
      )}
      {anyMasked && (
        <p className="mb-3 flex items-start gap-1.5 text-xs text-ink-muted">
          <EyeOff size={13} className="mt-0.5 shrink-0" />
          Cookies, tokens, passwords and authorization headers are masked for display. The original evidence is stored unchanged.
        </p>
      )}
      <ul className="space-y-2">
        {v.evidence.map((e) => {
          const Icon = e.kind === "image" ? ImageIcon : FileText;
          return (
            <li key={e.id} className="rounded-lg border border-line">
              <details>
                <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-sm">
                  <Icon size={14} className="shrink-0 text-ink-faint" />
                  <span className="text-ink-faint">{EVIDENCE_TYPE_LABEL[e.evidence_type] ?? e.evidence_type}</span>
                  <span className="min-w-0 break-all text-ink">{e.title}</span>
                  {e.via_finding_ref && <span className="text-xs text-ink-faint">via {e.via_finding_ref}</span>}
                  <EvidenceFlags restricted={e.restricted} masked={e.masked} />
                  <span className="ml-auto text-xs text-ink-faint">
                    {e.size_bytes != null && `${formatBytes(e.size_bytes)} · `}
                    {fmtRelative(e.created_at)}
                  </span>
                </summary>
                <div className="border-t border-line px-3 py-2">
                  <EvidenceBody e={e} />
                  <div className="mt-2 flex flex-wrap gap-3 text-xs">
                    <Link to={`/evidence/${e.id}`} className="inline-flex items-center gap-1 text-accent hover:underline">
                      <ExternalLink size={12} /> Open
                    </Link>
                    {e.import_id && (
                      <Link to={`/imports/${e.import_id}`} className="text-accent hover:underline">
                        From this import
                      </Link>
                    )}
                  </div>
                </div>
              </details>
            </li>
          );
        })}
      </ul>
      {v.evidence_count > v.evidence.length && (
        <p className="mt-3 text-xs text-ink-faint">
          Showing the newest {v.evidence.length} of {fmtNumber(v.evidence_count)}.{" "}
          <Link to={library} className="text-accent hover:underline">
            See all in the Evidence Library
          </Link>
          .
        </p>
      )}
      {adding && (
        <UploadDialog
          open
          assessmentId={v.assessment_id}
          finding={{ id: v.id, label: `${v.finding_ref} · ${v.title}` }}
          onClose={() => setAdding(false)}
          onSaved={(d) => {
            setAdding(false);
            navigate(`/evidence/${d.id}`);
          }}
        />
      )}
    </Card>
  );
}
