import { MessageSquare, Pencil, Send, Trash2, X } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ApiError } from "../../api/client";
import { comments } from "../../api/endpoints";
import type { FindingComment, VulnerabilityDetail } from "../../api/types";
import { Button, Card, ErrorState, Pill, Skeleton } from "../../components/ui";
import { TextArea } from "../../components/ui/form";
import { Pagination } from "../../components/ui/listing";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";

const MAX = 5000;

/** Analyst discussion on a finding (Phase 11). Newest first. */
export function CommentsCard({ v }: { v: VulnerabilityDetail }) {
  const [page, setPage] = useState(1);
  const list = useApi(`comments:${v.id}:${page}`, (s) => comments.list(v.id, page, s), { keepPrevious: true });
  const canComment = list.data?.can_comment ?? !!v.permissions.comment;
  return (
    <Card
      title="Comments"
      subtitle="Discussion between the people working on this finding. Credentials are masked for observers."
      actions={list.data ? <span className="text-xs text-ink-faint">{list.data.total}</span> : undefined}
    >
      {canComment && <Composer v={v} onPosted={() => (setPage(1), list.reload())} />}
      {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
      {!list.data && !list.error && <Skeleton className="h-16" />}
      {list.data && list.data.total === 0 && (
        <p className="flex items-center gap-2 py-2 text-sm text-ink-muted">
          <MessageSquare size={14} className="text-ink-faint" /> No comments yet.
        </p>
      )}
      <ul className="divide-y divide-line/60">
        {list.data?.items.map((c) => (
          <CommentItem key={c.id} c={c} onChanged={list.reload} />
        ))}
      </ul>
      {list.data && <Pagination page={page} pageSize={list.data.page_size} total={list.data.total} onPage={setPage} />}
    </Card>
  );
}

function Composer({ v, onPosted }: { v: VulnerabilityDetail; onPosted: () => void }) {
  const [body, setBody] = useState("");
  const [notify, setNotify] = useState<string[]>([]);
  const [picking, setPicking] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();
  const people = useApi(picking ? `mention:${v.assessment_id}` : null, (s) => comments.candidates(v.assessment_id, s));
  const chosen = (people.data ?? []).filter((p) => notify.includes(p.id));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!body.trim()) return;
    setPending(true);
    setError(undefined);
    try {
      await comments.add(v.id, body.trim(), notify);
      setBody("");
      setNotify([]);
      setPicking(false);
      onPosted();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The comment wasn't saved.");
    } finally {
      setPending(false);
    }
  };
  return (
    <form onSubmit={submit} className="mb-3 space-y-2">
      <label htmlFor={`comment-${v.id}`} className="sr-only">
        New comment
      </label>
      <TextArea
        id={`comment-${v.id}`}
        placeholder="Add a comment for the team…"
        value={body}
        maxLength={MAX}
        onChange={(e) => setBody(e.target.value)}
        className="min-h-[4.5rem]"
      />
      {picking && (
        <fieldset className="rounded-lg border border-line p-2">
          <legend className="px-1 text-xs text-ink-faint">Notify (people on this assessment)</legend>
          {people.error && <ErrorState message={people.error.message} onRetry={people.reload} />}
          {!people.data && !people.error && <Skeleton className="h-8" />}
          <div className="flex max-h-40 flex-wrap gap-x-4 gap-y-1 overflow-y-auto">
            {people.data?.map((p) => (
              <label key={p.id} className="flex items-center gap-1.5 text-xs text-ink">
                <input
                  type="checkbox"
                  checked={notify.includes(p.id)}
                  disabled={!notify.includes(p.id) && notify.length >= 10}
                  onChange={(e) => setNotify((n) => (e.target.checked ? [...n, p.id] : n.filter((x) => x !== p.id)))}
                />
                {p.name}
              </label>
            ))}
          </div>
        </fieldset>
      )}
      {error && (
        <p role="alert" className="text-xs text-sev-critical">
          {error}
        </p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1 text-xs text-ink-faint">
          {!picking ? (
            <button type="button" onClick={() => setPicking(true)} className="text-accent hover:underline">
              Notify someone
            </button>
          ) : (
            chosen.map((p) => (
              <Pill key={p.id}>
                {p.name}
                <button type="button" aria-label={`Don't notify ${p.name}`} onClick={() => setNotify((n) => n.filter((x) => x !== p.id))}>
                  <X size={11} />
                </button>
              </Pill>
            ))
          )}
          {body.length > MAX - 200 && <span>{MAX - body.length} characters left</span>}
        </div>
        <Button type="submit" size="sm" variant="primary" disabled={pending || !body.trim()}>
          <Send size={13} /> {pending ? "Posting…" : "Comment"}
        </Button>
      </div>
    </form>
  );
}

function CommentItem({ c, onChanged }: { c: FindingComment; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [text, setText] = useState(c.body);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();
  const run = async (fn: () => Promise<unknown>) => {
    setPending(true);
    setError(undefined);
    try {
      await fn();
      setEditing(false);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That didn't work.");
    } finally {
      setPending(false);
    }
  };
  return (
    <li className="py-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-ink-muted">
          <span className="font-medium text-ink">{c.author?.name ?? "Former user"}</span> · {fmtRelative(c.created_at)}
          {c.edited_at && <span title={c.edited_at}> · edited</span>}
          {c.masked && <span className="ml-1 text-ink-faint">· credentials masked</span>}
        </span>
        {confirming ? (
          <span className="flex items-center gap-1 text-xs">
            <span className="text-ink-muted">Delete this comment?</span>
            <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>
              Keep
            </Button>
            <Button size="sm" disabled={pending} onClick={() => void run(() => comments.remove(c.id))}>
              Delete
            </Button>
          </span>
        ) : (
          !editing && (
            <span className="flex gap-1">
              {c.can_edit && (
                <button
                  type="button"
                  aria-label="Edit comment"
                  className="rounded p-1 text-ink-faint hover:text-ink"
                  onClick={() => (setText(c.body), setEditing(true))}
                >
                  <Pencil size={13} />
                </button>
              )}
              {c.can_delete && (
                <button
                  type="button"
                  aria-label="Delete comment"
                  className="rounded p-1 text-ink-faint hover:text-sev-critical"
                  disabled={pending}
                  onClick={() => setConfirming(true)}
                >
                  <Trash2 size={13} />
                </button>
              )}
            </span>
          )
        )}
      </div>
      {editing ? (
        <div className="mt-2 space-y-2">
          <TextArea aria-label="Edit comment text" value={text} maxLength={MAX} onChange={(e) => setText(e.target.value)} />
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="primary"
              disabled={pending || !text.trim()}
              onClick={() => void run(() => comments.edit(c.id, text.trim()))}
            >
              Save
            </Button>
          </div>
        </div>
      ) : (
        <p className="mt-1 whitespace-pre-wrap break-words text-sm text-ink">{c.body}</p>
      )}
      {error && (
        <p role="alert" className="mt-1 text-xs text-sev-critical">
          {error}
        </p>
      )}
    </li>
  );
}
