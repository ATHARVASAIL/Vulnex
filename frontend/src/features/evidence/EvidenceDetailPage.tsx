import { Download, Eye, EyeOff, History, Link2, MessageSquare, Pencil, ShieldAlert, Trash2, Unlink, Upload } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { attackGraph, evidence } from "../../api/endpoints";
import type { EvidenceDetail, EvidenceRevision } from "../../api/types";
import { Button, Card, ErrorState, Pill, Skeleton, ValidationBadge } from "../../components/ui";
import { Dialog, Field, TextArea } from "../../components/ui/form";
import { Pagination, SearchInput } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtDate, fmtRelative } from "../../lib/format";
import { EVIDENCE_TYPE_LABEL } from "../../lib/labels";
import { ConfirmDialog } from "../attack-graph/dialogs";
import { formatBytes } from "../imports/guess";
import { ContentDialog, EditDialog, ErrorBanner } from "./dialogs";
import { KIND_LABEL } from "./evidenceMeta";
import { EvidenceFlags, ImagePreview, RestrictedNotice } from "./shared";

const COMMENT_MAX = 5000;

export function EvidenceDetailPage() {
  const { id = "" } = useParams();
  const res = useApi(`evidence:${id}`, (s) => evidence.get(id, s));
  const [override, setOverride] = useState<EvidenceDetail>();
  const item = override && override.id === id ? override : res.data;
  const [dialog, setDialog] = useState<"edit" | "content" | "delete" | "link" | null>(null);
  const [flash, setFlash] = useState<string>();
  const navigate = useNavigate();
  const del = useAction();
  /** Re-read after a change made elsewhere (links, comments). */
  const refresh = async () => {
    try {
      setOverride(await evidence.get(id));
    } catch {
      setOverride(undefined);
      res.reload();
    }
  };

  if (res.error && !item) {
    return (
      <div className="space-y-4">
        <Link to="/evidence" className="text-xs text-ink-muted hover:text-ink">
          ← Evidence Library
        </Link>
        <ErrorState message={res.error.status === 404 ? "This evidence doesn't exist or you don't have access to it." : res.error.message} requestId={res.error.requestId} onRetry={res.error.status === 404 ? undefined : res.reload} />
      </div>
    );
  }
  if (!item) return <Skeleton className="h-96" />;

  const saved = (d: EvidenceDetail, message: string) => {
    setOverride(d);
    setDialog(null);
    setFlash(message);
  };
  const p = item.permissions;
  const back = `/evidence?assessment=${item.assessment_id}`;

  return (
    <div className="space-y-5">
      <div>
        <Link to={back} className="text-xs text-ink-muted hover:text-ink">
          ← Evidence Library · {item.assessment_name}
        </Link>
        <div className="mt-2 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h1 className="break-words text-xl font-semibold text-ink">{item.title}</h1>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-ink-muted">
              <Pill>{EVIDENCE_TYPE_LABEL[item.evidence_type]}</Pill>
              <span>{KIND_LABEL[item.kind]}</span>
              <span>· version {item.version}</span>
              <span>· {item.source === "import" ? "imported" : "uploaded"}</span>
              <EvidenceFlags restricted={item.restricted} sensitive={item.is_sensitive} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {p.edit && (
              <Button size="sm" onClick={() => setDialog("edit")}>
                <Pencil size={13} /> Edit
              </Button>
            )}
            {p.replace_content && (
              <Button size="sm" onClick={() => setDialog("content")}>
                <Upload size={13} /> New version
              </Button>
            )}
            {p.delete && (
              <Button size="sm" variant="ghost" className="text-sev-critical" onClick={() => setDialog("delete")}>
                <Trash2 size={13} /> Delete
              </Button>
            )}
          </div>
        </div>
      </div>

      {flash && (
        <p role="status" className="rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink">
          {flash}
        </p>
      )}

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <PreviewCard item={item} />
          {item.description && (
            <Card title="Description">
              <p className="whitespace-pre-wrap text-sm text-ink">{item.description}</p>
            </Card>
          )}
          <RevisionsCard item={item} />
          <CommentsCard item={item} onChanged={refresh} />
        </div>
        <div className="space-y-5">
          <DetailsCard item={item} />
          <RelationshipsCard item={item} onLink={() => setDialog("link")} onChanged={refresh} />
        </div>
      </div>

      {dialog === "edit" && <EditDialog open item={item} onClose={() => setDialog(null)} onSaved={(d) => saved(d, "Saved. The previous state is in the history.")} />}
      {dialog === "content" && (
        <ContentDialog open item={item} onClose={() => setDialog(null)} onSaved={(d) => saved(d, `Version ${d.version} uploaded. Earlier versions are kept below.`)} />
      )}
      {dialog === "link" && (
        <LinkDialog
          item={item}
          onClose={() => setDialog(null)}
          onLinked={(n) => {
            setDialog(null);
            setFlash(`Linked to ${n} relationship${n === 1 ? "" : "s"}.`);
            void refresh();
          }}
        />
      )}
      <ConfirmDialog
        open={dialog === "delete"}
        title="Delete evidence"
        confirmLabel="Delete evidence"
        pending={del.pending}
        error={del.error?.message}
        onClose={() => {
          del.clearError();
          setDialog(null);
        }}
        onConfirm={async () => {
          const ok = await del.run(async () => {
            await evidence.remove(item.id);
            return true;
          });
          if (ok) navigate(back);
        }}
      >
        “{item.title}”, all {item.version} version{item.version === 1 ? "" : "s"}, its comments and stored files will be removed. This can't be undone.
        Evidence that supports a graph relationship can't be deleted until it's unlinked.
      </ConfirmDialog>
    </div>
  );
}

function PreviewCard({ item }: { item: EvidenceDetail }) {
  const reveal = useAction();
  const [revealed, setRevealed] = useState<{ version: number; text: string }>();
  const unmasked = revealed && revealed.version === item.version ? revealed.text : undefined;
  const pv = item.preview;
  const p = item.permissions;
  const actions = (
    <>
      {item.kind === "text" && !pv.hidden && (
        <a href={evidence.textUrl(item.id)} className="inline-flex items-center gap-1 text-xs text-accent hover:underline">
          <Download size={13} /> Masked text
        </a>
      )}
      {item.has_file && p.reveal && (
        <a
          href={evidence.fileUrl(item.id)}
          className="inline-flex items-center gap-1 text-xs text-accent hover:underline"
          title={item.kind === "text" || item.restricted ? "Unmasked original; opening it is recorded in the audit log" : undefined}
        >
          <Download size={13} /> Original file
        </a>
      )}
      {item.has_file && !p.reveal && item.kind !== "text" && !item.restricted && (
        <a href={evidence.fileUrl(item.id)} className="inline-flex items-center gap-1 text-xs text-accent hover:underline">
          <Download size={13} /> Download
        </a>
      )}
    </>
  );
  return (
    <Card title="Preview" actions={actions}>
      {pv.hidden ? (
        <RestrictedNotice />
      ) : item.kind === "image" ? (
        <ImagePreview id={item.id} title={item.title} restricted={item.restricted} />
      ) : item.kind === "pdf" ? (
        <p className="text-sm text-ink-muted">PDFs aren't shown in the browser here; download the file to open it.</p>
      ) : (
        <div className="space-y-2">
          {pv.masked && !unmasked && (
            <p className="flex items-start gap-1.5 text-xs text-ink-muted">
              <EyeOff size={13} className="mt-0.5 shrink-0" /> Cookies, tokens, passwords and authorization headers are masked for display. The
              stored evidence is unchanged.
            </p>
          )}
          {unmasked !== undefined && (
            <p className="flex items-start gap-1.5 text-xs text-sev-high">
              <ShieldAlert size={13} className="mt-0.5 shrink-0" /> Unmasked. This viewing was recorded in the audit log.
            </p>
          )}
          <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-navy-950 p-3 font-mono text-xs text-ink">
            {unmasked ?? pv.text ?? ""}
          </pre>
          {pv.truncated && !unmasked && (
            <p className="text-xs text-ink-faint">Showing the first 20,000 of {pv.chars.toLocaleString()} characters. Download the text for all of it.</p>
          )}
          {reveal.error && <ErrorBanner message={reveal.error.message} />}
          {p.reveal && (pv.masked || unmasked !== undefined) && (
            <div className="flex gap-2">
              {unmasked === undefined ? (
                <Button
                  size="sm"
                  disabled={reveal.pending}
                  onClick={async () => {
                    const out = await reveal.run(() => evidence.reveal(item.id));
                    if (out) setRevealed({ version: out.version, text: out.text });
                  }}
                >
                  <Eye size={13} /> {reveal.pending ? "Revealing…" : "Reveal unmasked"}
                </Button>
              ) : (
                <Button size="sm" variant="ghost" onClick={() => setRevealed(undefined)}>
                  <EyeOff size={13} /> Mask again
                </Button>
              )}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function DetailsCard({ item }: { item: EvidenceDetail }) {
  const rows: [string, ReactNode][] = [
    [
      "Finding",
      item.finding ? (
        <Link to={`/vulnerabilities/${item.finding.id}`} className="text-accent hover:underline">
          {item.finding.finding_ref} · {item.finding.title}
        </Link>
      ) : (
        <span className="text-ink-faint">Not attached to a finding</span>
      ),
    ],
    [
      "Source",
      item.source === "import" ? (
        item.import_id ? (
          <Link to={`/imports/${item.import_id}`} className="text-accent hover:underline">
            Imported from {item.import_file_name ?? "a scanner file"}
          </Link>
        ) : (
          "Imported"
        )
      ) : (
        "Uploaded by an analyst"
      ),
    ],
  ];
  if (item.original_filename) rows.push(["File", item.original_filename]);
  if (item.size_bytes != null) rows.push(["Size", `${formatBytes(item.size_bytes)}${item.mime_type ? ` · ${item.mime_type}` : ""}`]);
  if (item.sha256) rows.push(["SHA-256", <span className="break-all font-mono text-[11px]">{item.sha256}</span>]);
  if (item.captured_at) rows.push(["Captured", fmtDate(item.captured_at, { dateStyle: "medium", timeStyle: "short" })]);
  rows.push(["Added", `${fmtDate(item.created_at, { dateStyle: "medium", timeStyle: "short" })}${item.created_by ? ` by ${item.created_by}` : ""}`]);
  if (item.version > 1 || item.updated_by) {
    rows.push(["Last changed", `${fmtRelative(item.updated_at)}${item.updated_by ? ` by ${item.updated_by}` : ""}`]);
  }
  return (
    <Card title="Details">
      <dl className="space-y-2.5">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs text-ink-faint">{k}</dt>
            <dd className="break-words text-sm text-ink">{v}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

function RelationshipsCard({ item, onLink, onChanged }: { item: EvidenceDetail; onLink: () => void; onChanged: () => Promise<void> }) {
  const unlink = useAction();
  return (
    <Card
      title={`Attack-graph relationships (${item.linked_relationships.length})`}
      actions={
        item.permissions.link_graph && (
          <Button size="sm" onClick={onLink}>
            <Link2 size={13} /> Link
          </Button>
        )
      }
    >
      {unlink.error && <ErrorBanner message={unlink.error.message} />}
      {item.linked_relationships.length === 0 ? (
        <p className="text-sm text-ink-muted">
          Not linked to any relationship. Linking evidence to a relationship is what lets an analyst mark it evidence-confirmed.
        </p>
      ) : (
        <ul className="space-y-2.5">
          {item.linked_relationships.map((r) => (
            <li key={r.id} className="text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 break-words text-ink">{r.label}</span>
                <ValidationBadge status={r.validation_status} />
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-ink-faint">
                {r.linked_by && <span>Linked by {r.linked_by}</span>}
                {r.linked_at && <span>{fmtRelative(r.linked_at)}</span>}
                <Link to={`/attack-graph?assessment=${item.assessment_id}`} className="text-accent hover:underline">
                  Open graph
                </Link>
                {item.permissions.link_graph && (
                  <button
                    type="button"
                    className="inline-flex items-center gap-1 text-ink-muted hover:text-ink disabled:opacity-50"
                    disabled={unlink.pending}
                    onClick={async () => {
                      const out = await unlink.run(() => attackGraph.unlinkEvidence(r.id, item.id));
                      if (out) await onChanged();
                    }}
                  >
                    <Unlink size={12} /> Unlink
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="mt-3 text-xs text-ink-faint">
        Evidence that supports a relationship can't be deleted; unlinking it may change the relationship's validation status.
      </p>
    </Card>
  );
}

function LinkDialog({ item, onClose, onLinked }: { item: EvidenceDetail; onClose: () => void; onLinked: (n: number) => void }) {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [ids, setIds] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const action = useAction();
  const res = useApi(`ev-rel-options:${item.id}:${q}:${page}`, (s) =>
    evidence.relationshipOptions(item.assessment_id, { q: q || undefined, evidence_id: item.id, page, page_size: 10 }, s),
  );
  const submit = async () => {
    let done = 0;
    for (const rel of ids) {
      const out = await action.run(() => attackGraph.linkEvidence(rel, [item.id], note.trim() || undefined));
      if (!out) break;
      done += 1;
    }
    if (done === ids.length) onLinked(done);
  };
  return (
    <Dialog open title="Link to attack-graph relationships" onClose={onClose}>
      <div className="space-y-3">
        <p className="text-sm text-ink-muted">Choose the relationships this evidence supports. Linking does not change a relationship's validation status.</p>
        <ErrorBanner message={action.error?.message} />
        <SearchInput
          value={q}
          onChange={(v) => {
            setQ(v);
            setPage(1);
          }}
          label="Search relationships"
          placeholder="Search by node label"
        />
        {res.error && <ErrorBanner message={res.error.message} />}
        <ul className="max-h-64 divide-y divide-line/60 overflow-y-auto rounded-lg border border-line" aria-busy={res.loading}>
          {res.data?.items.length === 0 && (
            <li className="px-3 py-3 text-sm text-ink-muted">
              {q ? "No relationship matches." : "This assessment's attack graph has no relationships yet."}
            </li>
          )}
          {res.data?.items.map((o) => (
            <li key={o.id} className="px-3 py-2">
              <label className="flex items-start gap-2 text-sm text-ink">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  disabled={o.linked}
                  checked={o.linked || ids.includes(o.id)}
                  onChange={(e) => setIds(e.target.checked ? [...ids, o.id] : ids.filter((x) => x !== o.id))}
                />
                <span className="min-w-0">
                  <span className="block break-words">{o.label}</span>
                  <span className="flex items-center gap-2 text-xs text-ink-faint">
                    <ValidationBadge status={o.validation_status} />
                    {o.linked && "already linked"}
                  </span>
                </span>
              </label>
            </li>
          ))}
        </ul>
        {res.data && <Pagination page={page} pageSize={10} total={res.data.total} onPage={setPage} />}
        <Field label="Note (optional)" htmlFor="ev-link-note">
          <input
            id="ev-link-note"
            className="w-full rounded-lg border border-line bg-navy-850 px-3 py-2 text-sm text-ink"
            value={note}
            maxLength={500}
            onChange={(e) => setNote(e.target.value)}
          />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!ids.length || action.pending} onClick={submit}>
            {action.pending ? "Linking…" : `Link ${ids.length || ""}`.trim()}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

function RevisionsCard({ item }: { item: EvidenceDetail }) {
  const [open, setOpen] = useState<EvidenceRevision>();
  if (!item.revisions.length) {
    return (
      <Card title="History">
        <p className="text-sm text-ink-muted">Version 1 — no changes since it was added.</p>
      </Card>
    );
  }
  return (
    <Card title={`History (${item.revisions.length} earlier version${item.revisions.length === 1 ? "" : "s"})`}>
      <ol className="space-y-3">
        <li className="text-sm">
          <span className="font-medium text-ink">Version {item.version}</span> <span className="text-xs text-ink-faint">· current</span>
        </li>
        {item.revisions.map((r) => (
          <li key={r.version} className="border-t border-line/60 pt-3 text-sm">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="font-medium text-ink">Version {r.version}</span>
              <span className="text-xs text-ink-faint">
                replaced {fmtRelative(r.changed_at)}
                {r.changed_by && ` by ${r.changed_by}`}
              </span>
            </div>
            {r.change_note && <p className="text-xs text-ink-muted">“{r.change_note}”</p>}
            <p className="text-xs text-ink-faint">
              {[
                r.title && `Title: ${r.title}`,
                r.evidence_type && EVIDENCE_TYPE_LABEL[r.evidence_type],
                r.finding_ref ? `Finding ${r.finding_ref}` : "No finding",
                r.original_filename,
                r.size_bytes != null && formatBytes(r.size_bytes),
                r.restricted && "restricted",
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
            {(r.has_text || r.has_file) && !item.preview.hidden && (
              <Button size="sm" variant="ghost" className="mt-1" onClick={() => setOpen(r)}>
                <History size={13} /> View version {r.version}
              </Button>
            )}
          </li>
        ))}
      </ol>
      {open && <VersionDialog item={item} rev={open} onClose={() => setOpen(undefined)} />}
    </Card>
  );
}

function VersionDialog({ item, rev, onClose }: { item: EvidenceDetail; rev: EvidenceRevision; onClose: () => void }) {
  const kind = rev.kind ?? item.kind;
  const preview = useApi(kind === "text" ? `ev-preview:${item.id}:${rev.version}` : null, (s) => evidence.preview(item.id, rev.version, s));
  const reveal = useAction();
  const [unmasked, setUnmasked] = useState<string>();
  return (
    <Dialog open title={`Version ${rev.version}`} onClose={onClose}>
      <div className="space-y-3">
        {kind === "image" ? (
          <ImagePreview id={item.id} version={rev.version} title={`${item.title} (version ${rev.version})`} restricted={!!rev.restricted || item.restricted} />
        ) : kind === "pdf" ? (
          <p className="text-sm text-ink-muted">Download the file to open this version.</p>
        ) : (
          <>
            {preview.error && <ErrorBanner message={preview.error.message} />}
            {!preview.data && !preview.error && <Skeleton className="h-32" />}
            {preview.data?.hidden && <RestrictedNotice />}
            {preview.data && !preview.data.hidden && (
              <>
                {unmasked === undefined && preview.data.masked && <p className="text-xs text-ink-muted">Credentials are masked.</p>}
                {unmasked !== undefined && <p className="text-xs text-sev-high">Unmasked. This viewing was recorded in the audit log.</p>}
                <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-navy-950 p-3 font-mono text-xs text-ink">
                  {unmasked ?? preview.data.text}
                </pre>
                {reveal.error && <ErrorBanner message={reveal.error.message} />}
                {item.permissions.reveal && preview.data.masked && unmasked === undefined && (
                  <Button
                    size="sm"
                    disabled={reveal.pending}
                    onClick={async () => {
                      const out = await reveal.run(() => evidence.reveal(item.id, rev.version));
                      if (out) setUnmasked(out.text);
                    }}
                  >
                    <Eye size={13} /> {reveal.pending ? "Revealing…" : "Reveal unmasked"}
                  </Button>
                )}
              </>
            )}
          </>
        )}
        <div className="flex flex-wrap justify-end gap-3 text-xs">
          {kind === "text" && (
            <a className="text-accent hover:underline" href={evidence.textUrl(item.id, rev.version)}>
              <Download size={12} className="mr-1 inline" />
              Masked text
            </a>
          )}
          {rev.has_file && (item.permissions.reveal || (kind !== "text" && !rev.restricted && !item.restricted)) && (
            <a className="text-accent hover:underline" href={evidence.fileUrl(item.id, rev.version)}>
              <Download size={12} className="mr-1 inline" />
              Original file
            </a>
          )}
        </div>
      </div>
    </Dialog>
  );
}

function CommentsCard({ item, onChanged }: { item: EvidenceDetail; onChanged: () => Promise<void> }) {
  const [body, setBody] = useState("");
  const add = useAction();
  const remove = useAction();
  const refresh = onChanged;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!body.trim()) return;
    const out = await add.run(() => evidence.addComment(item.id, body.trim()));
    if (out) {
      setBody("");
      await refresh();
    }
  };
  return (
    <Card title={`Comments (${item.comments})`}>
      {item.preview.hidden ? (
        item.comments > 0 && <p className="mb-3 text-sm text-ink-muted">Comments on restricted evidence are hidden with its content.</p>
      ) : (
        item.comments_list.length === 0 && <p className="mb-3 text-sm text-ink-muted">No comments yet.</p>
      )}
      {item.comments > item.comments_list.length && !item.preview.hidden && (
        <p className="mb-3 text-xs text-ink-faint">Showing the first {item.comments_list.length} of {item.comments}.</p>
      )}
      <ul className="mb-3 space-y-3">
        {item.comments_list.map((c) => (
          <li key={c.id} className="text-sm">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="font-medium text-ink">{c.author ?? "Former user"}</span>
              <span className="flex items-center gap-2 text-xs text-ink-faint">
                {fmtRelative(c.created_at)}
                {c.can_delete && (
                  <button
                    type="button"
                    aria-label="Delete comment"
                    className="rounded p-0.5 hover:text-ink disabled:opacity-50"
                    disabled={remove.pending}
                    onClick={async () => {
                      const ok = await remove.run(async () => {
                        await evidence.deleteComment(c.id);
                        return true;
                      });
                      if (ok) await refresh();
                    }}
                  >
                    <Trash2 size={12} />
                  </button>
                )}
              </span>
            </div>
            <p className="whitespace-pre-wrap break-words text-ink-muted">{c.body}</p>
          </li>
        ))}
      </ul>
      {remove.error && <ErrorBanner message={remove.error.message} />}
      {item.permissions.comment && (
        <form onSubmit={submit} className="space-y-2" noValidate>
          <Field label="Add a comment" htmlFor="ev-comment" error={add.error?.fieldErrors.body ?? add.error?.message}>
            <TextArea id="ev-comment" rows={3} maxLength={COMMENT_MAX} value={body} onChange={(e) => setBody(e.target.value)} />
          </Field>
          <div className="flex justify-end">
            <Button type="submit" size="sm" variant="primary" disabled={add.pending || !body.trim()}>
              <MessageSquare size={13} /> {add.pending ? "Posting…" : "Comment"}
            </Button>
          </div>
        </form>
      )}
    </Card>
  );
}
