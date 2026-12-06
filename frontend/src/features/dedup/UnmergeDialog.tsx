import { useState, type FormEvent } from "react";

import { vulnerabilities as api } from "../../api/endpoints";
import type { VulnerabilityDetail } from "../../api/types";
import { Button, ErrorState } from "../../components/ui";
import { Dialog, Field, TextArea } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";

/** Separate a merged duplicate from the finding it was merged into. */
export function UnmergeDialog({
  open,
  duplicate,
  keptRef,
  onClose,
  onDone,
}: {
  open: boolean;
  duplicate: { id: string; finding_ref: string };
  keptRef: string;
  onClose: () => void;
  onDone: (d: VulnerabilityDetail) => void;
}) {
  const [note, setNote] = useState("");
  const [dismiss, setDismiss] = useState(true);
  const act = useAction();
  const close = () => {
    setNote("");
    setDismiss(true);
    act.clearError();
    onClose();
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const out = await act.run(() => api.unmerge(duplicate.id, dismiss, note.trim()));
    if (out) {
      close();
      onDone(out);
    }
  };
  return (
    <Dialog open={open} title={`Unmerge ${duplicate.finding_ref}`} onClose={close}>
      <form onSubmit={submit} className="space-y-4 text-sm">
        <p className="text-ink-muted">
          {duplicate.finding_ref} becomes a separate finding again: it returns to lists and counts, and its sources and evidence stop showing on {keptRef}.
          Neither finding is otherwise changed.
        </p>
        <label className="flex items-start gap-2 text-ink">
          <input type="checkbox" className="mt-1" checked={dismiss} onChange={(e) => setDismiss(e.target.checked)} />
          <span>
            Mark them as not duplicates
            <span className="block text-xs text-ink-faint">So the pair isn't suggested again. You can undo this under Not duplicates.</span>
          </span>
        </label>
        <Field label="Note" htmlFor="unmerge-note" hint="Optional. Saved in both findings' history." error={act.error?.fieldErrors.note}>
          <TextArea id="unmerge-note" rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {act.error && !act.error.fieldErrors.note && <ErrorState message={act.error.message} requestId={act.error.requestId} />}
        <div className="flex justify-end gap-2">
          <Button onClick={close}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={act.pending}>
            {act.pending ? "Unmerging…" : "Unmerge"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
